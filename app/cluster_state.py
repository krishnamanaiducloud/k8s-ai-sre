"""
cluster_state.py — Centralized cluster-state cache (Phase 1).

Single source of truth for K8s cluster data with per-resource TTL.
All reads go through `kubectl_tool.run` so they inherit the cross-platform
fixes (POSIX redirect strip, UTF-8 decoding) and the same context the rest
of the platform uses.

Design goals
------------
1.  Eliminate redundant `kubectl get ...` calls scattered across modules.
2.  Backward-compatible: existing modules keep working unchanged. New code
    opts in by calling `cluster_state.get_*()` instead of running kubectl.
3.  Thread-safe: per-key fetch locks prevent thundering herds; the global
    cache lock is held only while reading/writing the dict.
4.  All-namespace caches subsume namespace-scoped reads automatically — one
    `kubectl get pods -A` serves N namespace consumers until the entry expires.
5.  Observable: `stats()` exposes hit/miss/error counts, last fetch latency,
    cache size. Wire into `/api/state/stats` (Phase 3 of the rollout).
6.  Optional background warmer (off by default) for hot resources.

Non-goals (deferred to later phases)
------------------------------------
- Cross-process / cross-pod cache (Redis): overkill for current scale; the
  kubectl API server already deduplicates list ops via etcd watch.
- Watch-based incremental updates: would require k8s python client + a
  rewrite of the producers. The TTL-poll model lands real value today.

Public API
----------
    import cluster_state

    # Typed accessors (hot path)
    pods         = cluster_state.get_pods(namespace=None, max_age_s=30)
    events       = cluster_state.get_events(namespace="default")
    nodes        = cluster_state.get_nodes()
    deployments  = cluster_state.get_deployments(namespace="kube-system")

    # Generic accessor for any resource (CRDs, custom kinds, ...)
    vs           = cluster_state.get_resources("virtualservices.networking.istio.io")

    # Indexed lookups
    pod          = cluster_state.find_pod("default", "reviews-v1-abc")
    matched      = cluster_state.get_pods_by_label({"app": "reviews"}, namespace="default")

    # Cache control / observability
    cluster_state.invalidate("pods")
    cluster_state.invalidate_all()
    stats        = cluster_state.stats()

    # Optional warmer
    cluster_state.start_warmer(["pods", "events", "services"], interval_s=30)
    cluster_state.stop_warmer()
"""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:  # pragma: no cover — safety net for partial installs
    _kubectl_run = None  # type: ignore[assignment]

log = logging.getLogger(__name__)


# Cacheentry


@dataclass
class _Entry:
    """One cached fetch + diagnostics."""

    data: Optional[Dict]
    fetched_at: float
    fetch_ms: float
    err: Optional[str] = None

    @property
    def age_s(self) -> float:
        return time.time() - self.fetched_at


# DefaultTTLs per resource (seconds)
# Tuned for typical SRE workloads: events refresh fastest (alerts mustn't be
# stale), namespace metadata slowest. Override per-call with max_age_s=N.

_DEFAULT_TTL: Dict[str, int] = {
    "pods": 30,
    "events": 15,
    "services": 60,
    "endpoints": 60,
    "endpointslices": 60,
    "nodes": 60,
    "deployments": 60,
    "replicasets": 90,
    "statefulsets": 90,
    "daemonsets": 90,
    "namespaces": 300,
    "configmaps": 120,
    "secrets": 300,
    "ingresses": 120,
    "hpa": 60,
    "pvc": 120,
    "pv": 120,
    "networkpolicies": 180,
    "crds": 600,
    "jobs": 60,
    "cronjobs": 180,
}
_FALLBACK_TTL = 60


# Cachestate

_cache: Dict[str, _Entry] = {}
_locks: Dict[str, threading.Lock] = {}
_global_lock = threading.Lock()

_stats: Dict[str, Any] = {
    "hits": 0,
    "misses": 0,
    "errors": 0,
    "stale_serves": 0,  # times we returned a stale entry because refresh failed
    "by_resource": {},  # resource_key → {hits, misses, errors, last_fetch_ms}
    "started_at": time.time(),
}


def _key(resource: str, namespace: Optional[str]) -> str:
    """Cache key: resource + namespace scope."""
    return f"{resource}:{namespace or '_all_'}"


def _get_lock(cache_key: str) -> threading.Lock:
    """Per-key fetch lock; created lazily under the global lock."""
    with _global_lock:
        lk = _locks.get(cache_key)
        if lk is None:
            lk = threading.Lock()
            _locks[cache_key] = lk
        return lk


def _bump(resource: str, field: str, value: float = 1.0) -> None:
    """Increment a stats counter; thread-safe."""
    with _global_lock:
        bucket = _stats["by_resource"].setdefault(
            resource,
            {"hits": 0, "misses": 0, "errors": 0, "last_fetch_ms": 0.0},
        )
        if field == "last_fetch_ms":
            bucket["last_fetch_ms"] = value
        else:
            bucket[field] = bucket.get(field, 0) + 1
            _stats[field] = _stats.get(field, 0) + 1


# Corefetcher


def _fetch(resource: str, namespace: Optional[str], extra_args: str = "") -> Dict:
    """Execute a kubectl JSON fetch and return the parsed dict."""
    if _kubectl_run is None:
        raise RuntimeError("kubectl_tool not available — cluster_state cannot fetch")

    scope = f"-n {namespace}" if namespace else "-A"
    cmd = f"kubectl get {resource} {scope} -o json {extra_args}".strip()
    raw = _kubectl_run(cmd, timeout=30, max_output=0)

    if not raw or raw.startswith("COMMAND:") or raw.strip() == "(no output)":
        snippet = (raw or "")[:200]
        raise RuntimeError(f"kubectl failed for {resource}: {snippet}")

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"non-JSON kubectl output for {resource}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise RuntimeError(f"unexpected kubectl JSON shape for {resource}: {type(parsed).__name__}")
    return parsed


def _get_cached(
    resource: str,
    namespace: Optional[str] = None,
    max_age_s: Optional[int] = None,
    extra_args: str = "",
) -> Tuple[Optional[Dict], _Entry]:
    """Return (parsed_json, entry). Refreshes if stale; serves stale on fetch failure."""
    cache_key = _key(resource, namespace)
    ttl = max_age_s if max_age_s is not None else _DEFAULT_TTL.get(resource, _FALLBACK_TTL)

    # Fast path: read under global lock briefly
    with _global_lock:
        entry = _cache.get(cache_key)
    if entry and entry.age_s < ttl and entry.err is None and entry.data is not None:
        _bump(resource, "hits")
        return entry.data, entry

    # Slow path: per-key lock so only one fetch runs even under load
    lk = _get_lock(cache_key)
    with lk:
        # Re-check under per-key lock (another thread may have refreshed)
        with _global_lock:
            entry = _cache.get(cache_key)
        if entry and entry.age_s < ttl and entry.err is None and entry.data is not None:
            _bump(resource, "hits")
            return entry.data, entry

        t0 = time.time()
        try:
            data = _fetch(resource, namespace, extra_args)
            fetch_ms = (time.time() - t0) * 1000
            new_entry = _Entry(data=data, fetched_at=time.time(), fetch_ms=fetch_ms)
            with _global_lock:
                _cache[cache_key] = new_entry
            _bump(resource, "misses")
            _bump(resource, "last_fetch_ms", fetch_ms)
            return data, new_entry
        except Exception as exc:
            log.warning("cluster_state: fetch failed for %s: %s", cache_key, exc)
            _bump(resource, "errors")
            # Serve stale entry if we have one — better than nothing
            if entry and entry.data is not None:
                with _global_lock:
                    _stats["stale_serves"] += 1
                return entry.data, entry
            err_entry = _Entry(data=None, fetched_at=time.time(), fetch_ms=0, err=str(exc))
            with _global_lock:
                _cache[cache_key] = err_entry
            return None, err_entry


# Publictyped accessors


def get_resources(
    resource: str,
    namespace: Optional[str] = None,
    max_age_s: Optional[int] = None,
    extra_args: str = "",
) -> List[Dict]:
    """Generic accessor. Returns the .items list from the cached JSON.

    Optimization: if a namespace is requested AND the all-namespaces cache
    is fresh AND no extra args are supplied, filter from the all-namespaces
    cache instead of issuing a per-namespace kubectl call. This collapses
    N namespace-scoped reads to one cluster-wide read per TTL window.
    """
    # All-namespaces cache hit path
    if namespace and not extra_args:
        try:
            all_data, all_entry = _get_cached(resource, None, max_age_s, "")
            if all_data is not None and all_entry.err is None:
                items = all_data.get("items", [])
                return [i for i in items if i.get("metadata", {}).get("namespace") == namespace]
        except Exception:
            pass  # Fall through to direct fetch

    data, entry = _get_cached(resource, namespace, max_age_s, extra_args)
    if data is None:
        return []
    return data.get("items", []) if isinstance(data, dict) else []


def get_pods(namespace: Optional[str] = None, max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("pods", namespace, max_age_s)


def get_events(namespace: Optional[str] = None, max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("events", namespace, max_age_s)


def get_services(namespace: Optional[str] = None, max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("services", namespace, max_age_s)


def get_endpoints(namespace: Optional[str] = None, max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("endpoints", namespace, max_age_s)


def get_endpointslices(namespace: Optional[str] = None, max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("endpointslices", namespace, max_age_s)


def get_nodes(max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("nodes", None, max_age_s)


def get_deployments(namespace: Optional[str] = None, max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("deployments", namespace, max_age_s)


def get_replicasets(namespace: Optional[str] = None, max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("replicasets", namespace, max_age_s)


def get_statefulsets(namespace: Optional[str] = None, max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("statefulsets", namespace, max_age_s)


def get_daemonsets(namespace: Optional[str] = None, max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("daemonsets", namespace, max_age_s)


def get_namespaces(max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("namespaces", None, max_age_s)


def get_configmaps(namespace: Optional[str] = None, max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("configmaps", namespace, max_age_s)


def get_ingresses(namespace: Optional[str] = None, max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("ingresses", namespace, max_age_s)


def get_hpas(namespace: Optional[str] = None, max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("hpa", namespace, max_age_s)


def get_pvcs(namespace: Optional[str] = None, max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("pvc", namespace, max_age_s)


def get_pvs(max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("pv", None, max_age_s)


def get_crds(max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("crds", None, max_age_s)


def get_networkpolicies(namespace: Optional[str] = None, max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("networkpolicies", namespace, max_age_s)


def get_jobs(namespace: Optional[str] = None, max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("jobs", namespace, max_age_s)


def get_cronjobs(namespace: Optional[str] = None, max_age_s: Optional[int] = None) -> List[Dict]:
    return get_resources("cronjobs", namespace, max_age_s)


# Indexedlookups


def find_pod(namespace: str, name: str, max_age_s: Optional[int] = None) -> Optional[Dict]:
    """Find a pod by namespace+name. Cheap read from the cache."""
    for p in get_pods(namespace, max_age_s):
        if p.get("metadata", {}).get("name") == name:
            return p
    return None


def find_service(namespace: str, name: str, max_age_s: Optional[int] = None) -> Optional[Dict]:
    for s in get_services(namespace, max_age_s):
        if s.get("metadata", {}).get("name") == name:
            return s
    return None


def find_deployment(namespace: str, name: str, max_age_s: Optional[int] = None) -> Optional[Dict]:
    for d in get_deployments(namespace, max_age_s):
        if d.get("metadata", {}).get("name") == name:
            return d
    return None


def get_pods_by_label(
    label_selector: Dict[str, str],
    namespace: Optional[str] = None,
    max_age_s: Optional[int] = None,
) -> List[Dict]:
    """Filter pods by label match (AND semantics across keys)."""
    out: List[Dict] = []
    for p in get_pods(namespace, max_age_s):
        labels = p.get("metadata", {}).get("labels", {}) or {}
        if all(labels.get(k) == v for k, v in label_selector.items()):
            out.append(p)
    return out


def get_pods_for_service(
    namespace: str,
    svc_name: str,
    max_age_s: Optional[int] = None,
) -> List[Dict]:
    """Resolve a service's selector and return matching pods."""
    svc = find_service(namespace, svc_name, max_age_s)
    if not svc:
        return []
    selector = svc.get("spec", {}).get("selector") or {}
    if not selector:
        return []
    return get_pods_by_label(selector, namespace, max_age_s)


def list_namespaces(max_age_s: Optional[int] = None) -> List[str]:
    """Return just namespace names (convenience)."""
    return [
        n.get("metadata", {}).get("name", "") for n in get_namespaces(max_age_s) if n.get("metadata", {}).get("name")
    ]


def find_resource_namespaces(
    resource: str,
    name: str,
    max_age_s: Optional[int] = None,
) -> List[str]:
    """Return every namespace that contains a resource with the given name.

    Replaces `kubectl get <resource> -A --field-selector metadata.name=NAME`
    with a single cached cluster-wide read + Python filter. Order is
    deterministic (sorted) so callers can rely on stable output.
    """
    if not name:
        return []
    items = get_resources(resource, namespace=None, max_age_s=max_age_s)
    out: List[str] = []
    for item in items:
        meta = item.get("metadata", {}) or {}
        if meta.get("name") == name:
            ns = meta.get("namespace") or ""
            if ns and ns not in out:
                out.append(ns)
    out.sort()
    return out


# Cachecontrol


def invalidate(resource: str, namespace: Optional[str] = None) -> None:
    """Drop one cache entry. Next read forces a fresh fetch."""
    cache_key = _key(resource, namespace)
    with _global_lock:
        _cache.pop(cache_key, None)


def invalidate_all() -> None:
    """Clear the entire cache. Safe to call any time."""
    with _global_lock:
        _cache.clear()


def stats() -> Dict[str, Any]:
    """Snapshot of cache stats. Cheap to call frequently."""
    with _global_lock:
        return {
            "hits": _stats["hits"],
            "misses": _stats["misses"],
            "errors": _stats["errors"],
            "stale_serves": _stats["stale_serves"],
            "entries": len(_cache),
            "uptime_s": round(time.time() - _stats["started_at"], 1),
            "by_resource": {k: dict(v) for k, v in _stats["by_resource"].items()},
        }


# Backgroundwarmer (optional)

_warmer_thread: Optional[threading.Thread] = None
_warmer_stop: threading.Event = threading.Event()


def _warmer_loop(resources: List[str], interval_s: int) -> None:
    while not _warmer_stop.is_set():
        for r in resources:
            try:
                _get_cached(r, None, max_age_s=0)  # force refresh
            except Exception as exc:
                log.debug("cluster_state.warmer: %s failed: %s", r, exc)
        # Wait with early-exit on stop
        if _warmer_stop.wait(interval_s):
            return


def start_warmer(resources: Optional[List[str]] = None, interval_s: int = 30) -> bool:
    """Start a background thread that pre-refreshes hot resources.

    Idempotent: a second call replaces the previous warmer.
    Default resources cover the most-common SRE reads.
    """
    global _warmer_thread
    stop_warmer()
    _warmer_stop.clear()
    res = resources or ["pods", "events", "services", "deployments", "nodes"]
    _warmer_thread = threading.Thread(
        target=_warmer_loop,
        args=(res, interval_s),
        daemon=True,
        name="cluster-state-warmer",
    )
    _warmer_thread.start()
    log.info("cluster_state: warmer started for %s every %ds", res, interval_s)
    return True


def stop_warmer() -> bool:
    """Stop the background warmer if running."""
    global _warmer_thread
    if _warmer_thread and _warmer_thread.is_alive():
        _warmer_stop.set()
        _warmer_thread.join(timeout=5)
    _warmer_thread = None
    return True


# Customfetcher hook
# Some resources need a non-standard kubectl invocation (e.g., `kubectl top
# nodes`). Modules can register a custom fetcher under a unique key.

_custom_fetchers: Dict[str, Callable[[Optional[str]], Dict]] = {}


def register_fetcher(key: str, fetcher: Callable[[Optional[str]], Dict]) -> None:
    """Register a custom fetcher.

    The fetcher receives an optional namespace and must return a dict shaped
    like a kubectl JSON list response: {"items": [...]} (other keys allowed).
    The result is cached just like a normal resource.
    """
    _custom_fetchers[key] = fetcher


def get_custom(
    key: str,
    namespace: Optional[str] = None,
    max_age_s: Optional[int] = None,
) -> List[Dict]:
    """Read from a custom fetcher (registered via register_fetcher())."""
    fetcher = _custom_fetchers.get(key)
    if not fetcher:
        return []
    cache_key = _key(f"_custom_{key}", namespace)
    ttl = max_age_s if max_age_s is not None else _FALLBACK_TTL

    with _global_lock:
        entry = _cache.get(cache_key)
    if entry and entry.age_s < ttl and entry.err is None and entry.data is not None:
        _bump(f"_custom_{key}", "hits")
        return entry.data.get("items", []) if isinstance(entry.data, dict) else []

    lk = _get_lock(cache_key)
    with lk:
        with _global_lock:
            entry = _cache.get(cache_key)
        if entry and entry.age_s < ttl and entry.err is None and entry.data is not None:
            _bump(f"_custom_{key}", "hits")
            return entry.data.get("items", []) if isinstance(entry.data, dict) else []
        t0 = time.time()
        try:
            data = fetcher(namespace) or {"items": []}
            fetch_ms = (time.time() - t0) * 1000
            with _global_lock:
                _cache[cache_key] = _Entry(data=data, fetched_at=time.time(), fetch_ms=fetch_ms)
            _bump(f"_custom_{key}", "misses")
            _bump(f"_custom_{key}", "last_fetch_ms", fetch_ms)
            return data.get("items", []) if isinstance(data, dict) else []
        except Exception as exc:
            log.warning("cluster_state custom fetcher %s failed: %s", key, exc)
            _bump(f"_custom_{key}", "errors")
            return []
