"""
Production workload right-sizing - built-in, zero external config.

This module computes VPA-shaped request and limit recommendations directly
from observed Kubernetes usage, without requiring the Vertical Pod Autoscaler
(VPA) to be installed, without a separate controller, and without labelling
namespaces.

How it works
------------
The recommendations follow the same shape as Kubernetes VPA output, but add a
production safety policy so short low-usage windows do not produce dangerous
downsizing:

  1. Discover workloads (Deployments / StatefulSets / DaemonSets and,
     optionally, the controllers behind Jobs/CronJobs) and their current
     container requests/limits — straight from the Kubernetes API.
  2. Pull historical container CPU & memory usage from Prometheus and
     compute usage percentiles per container over a configurable look-back
     window.
  3. If Prometheus is unavailable, fall back to a single live sample from
     metrics-server (``kubectl top``) — clearly flagged as low confidence.
  4. Aggregate per-pod percentiles up to the owning controller and emit
     VPA-shaped recommendations: ``lowerBound`` / ``target`` /
     ``upperBound`` / ``uncappedTarget`` plus ready-to-apply presets:

        Guaranteed QoS  ->  requests == limits == target
        Production QoS  ->  requests == target, limits == upperBound
        Burstable QoS   ->  requests == lowerBound, limits == upperBound

Everything is passive and read-only; no writes are ever made to the
cluster.  The output includes copy-paste ``kubectl set resources``
commands and a patch snippet so the operator stays in control.

Configuration (all optional — sensible defaults baked in)
---------------------------------------------------------
  PROMETHEUS_URL                   (shared with prometheus_query)
  RIGHTSIZING_WINDOW               look-back window, default "2d"
  RIGHTSIZING_STEP                 sub-query resolution, default "10m"
  RIGHTSIZING_TARGET_QUANTILE      default 0.95
  RIGHTSIZING_LOWER_QUANTILE       default 0.50
  RIGHTSIZING_UPPER_QUANTILE       default 0.99
  RIGHTSIZING_CPU_MARGIN           safety margin on CPU target, default 0.25
  RIGHTSIZING_MEM_MARGIN           safety margin on memory target, default 0.30
  RIGHTSIZING_MIN_CPU_M            floor for CPU target (millicores), default 50
  RIGHTSIZING_MIN_MEM_MI           floor for memory target (MiB), default 128
  RIGHTSIZING_MAX_CPU_REDUCTION_PCT max single recommendation CPU downsize, default 50
  RIGHTSIZING_MAX_MEM_REDUCTION_PCT max single recommendation memory downsize, default 50
  RIGHTSIZING_INCLUDE_NAMESPACES   comma-separated namespace allow-list
  RIGHTSIZING_EXCLUDE_NAMESPACES   comma-separated namespace deny-list
  RIGHTSIZING_EXCLUDE_CONTAINERS   comma-separated container names to hide
  RIGHTSIZING_CPU_USD_PER_CORE_HOUR rough cost for savings estimate, default 0.031
  RIGHTSIZING_MEM_USD_PER_GB_HOUR  rough cost for savings estimate, default 0.004
"""

from __future__ import annotations

import json
import logging
import math
import os
import subprocess
from typing import Dict, List, Optional, Tuple

log = logging.getLogger(__name__)

try:  # reuse the shared Prometheus client (URL/token/timeout) when present
    import prometheus_query as _prom
except Exception:  # pragma: no cover - prometheus_query is part of the app
    _prom = None


# ── Configuration ──────────────────────────────────────────────────────────

WINDOW = os.environ.get("RIGHTSIZING_WINDOW", "2d")
STEP = os.environ.get("RIGHTSIZING_STEP", "10m")
TARGET_Q = float(os.environ.get("RIGHTSIZING_TARGET_QUANTILE", "0.95"))
LOWER_Q = float(os.environ.get("RIGHTSIZING_LOWER_QUANTILE", "0.50"))
UPPER_Q = float(os.environ.get("RIGHTSIZING_UPPER_QUANTILE", "0.99"))
CPU_MARGIN = float(os.environ.get("RIGHTSIZING_CPU_MARGIN", "0.25"))
MEM_MARGIN = float(os.environ.get("RIGHTSIZING_MEM_MARGIN", "0.30"))
MIN_CPU_M = float(os.environ.get("RIGHTSIZING_MIN_CPU_M", "50"))
MIN_MEM_MI = float(os.environ.get("RIGHTSIZING_MIN_MEM_MI", "128"))
MAX_CPU_REDUCTION_PCT = float(os.environ.get("RIGHTSIZING_MAX_CPU_REDUCTION_PCT", "50"))
MAX_MEM_REDUCTION_PCT = float(os.environ.get("RIGHTSIZING_MAX_MEM_REDUCTION_PCT", "50"))
LOW_CONFIDENCE_MAX_REDUCTION_PCT = float(os.environ.get("RIGHTSIZING_LOW_CONFIDENCE_MAX_REDUCTION_PCT", "25"))
MIN_CPU_DOWNSIZE_FLOOR_M = float(os.environ.get("RIGHTSIZING_MIN_CPU_DOWNSIZE_FLOOR_M", "50"))
MIN_MEM_DOWNSIZE_FLOOR_MI = float(os.environ.get("RIGHTSIZING_MIN_MEM_DOWNSIZE_FLOOR_MI", "128"))
CPU_ROUND_M = float(os.environ.get("RIGHTSIZING_CPU_ROUND_M", "5"))
MEM_ROUND_MI = float(os.environ.get("RIGHTSIZING_MEM_ROUND_MI", "16"))
CPU_LIMIT_MULTIPLIER = float(os.environ.get("RIGHTSIZING_CPU_LIMIT_MULTIPLIER", "2.0"))
MEM_LIMIT_MULTIPLIER = float(os.environ.get("RIGHTSIZING_MEM_LIMIT_MULTIPLIER", "1.25"))
NAMESPACE_LABEL = os.environ.get("RIGHTSIZING_NAMESPACE_LABEL", "sre.ai/right-sizing-enabled")
CPU_USD_PER_CORE_HOUR = float(os.environ.get("RIGHTSIZING_CPU_USD_PER_CORE_HOUR", "0.031"))
MEM_USD_PER_GB_HOUR = float(os.environ.get("RIGHTSIZING_MEM_USD_PER_GB_HOUR", "0.004"))
HOURS_PER_MONTH = 730.0

SYSTEM_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease"}
PLATFORM_NAMESPACES = {
    "argocd",
    "cert-manager",
    "default",
    "ingress-nginx",
    "istio-system",
    "linkerd",
    "local-path-storage",
    "metallb-system",
    "monitoring",
    "observability",
    "operators",
    "tekton-pipelines",
}
SYSTEM_NAMESPACE_PREFIXES = (
    "kube-",
    "openshift-",
    "istio-",
    "linkerd-",
    "cattle-",
    "gke-",
    "aks-",
    "aws-",
    "azure-",
    "amazon-",
    "calico-",
    "tigera-",
)
WORKLOAD_KINDS = ("Deployment", "StatefulSet", "DaemonSet")


def _csv_set(value: str) -> set:
    return {part.strip() for part in str(value or "").split(",") if part.strip()}


INCLUDE_NAMESPACES = _csv_set(os.environ.get("RIGHTSIZING_INCLUDE_NAMESPACES", ""))
EXCLUDE_NAMESPACES = _csv_set(os.environ.get("RIGHTSIZING_EXCLUDE_NAMESPACES", ""))
EXCLUDE_CONTAINERS = _csv_set(os.environ.get("RIGHTSIZING_EXCLUDE_CONTAINERS", ""))


# ── CPU / memory parsing & formatting ────────────────────────────────────────


def _parse_cpu_m(val) -> float:
    """Parse a Kubernetes CPU quantity into millicores."""
    if val is None:
        return 0.0
    s = str(val).strip()
    if not s or s == "<unknown>":
        return 0.0
    try:
        if s.endswith("m"):
            return float(s[:-1])
        if s.endswith("n"):  # nanocores (metrics API)
            return float(s[:-1]) / 1_000_000.0
        if s.endswith("u"):  # microcores
            return float(s[:-1]) / 1_000.0
        return float(s) * 1000.0
    except (ValueError, TypeError):
        return 0.0


_MEM_UNITS = {
    "Ki": 1 / 1024,
    "Mi": 1,
    "Gi": 1024,
    "Ti": 1024 * 1024,
    "Pi": 1024**3,
    "k": 1000 / (1024 * 1024),
    "M": 1000**2 / (1024 * 1024),
    "G": 1000**3 / (1024 * 1024),
    "T": 1000**4 / (1024 * 1024),
    "K": 1000 / (1024 * 1024),
}


def _parse_mem_mi(val) -> float:
    """Parse a Kubernetes memory quantity into MiB."""
    if val is None:
        return 0.0
    s = str(val).strip()
    if not s or s == "<unknown>":
        return 0.0
    for suffix, factor in _MEM_UNITS.items():
        if s.endswith(suffix):
            try:
                return float(s[: -len(suffix)]) * factor
            except (ValueError, TypeError):
                return 0.0
    try:  # bare bytes
        return float(s) / (1024 * 1024)
    except (ValueError, TypeError):
        return 0.0


def _fmt_cpu(m: float) -> str:
    """Format millicores as a tidy Kubernetes CPU string."""
    if m <= 0:
        return "0"
    m = math.ceil(m / 5.0) * 5 if m >= 10 else math.ceil(m)
    return f"{int(m)}m"


def _fmt_mem(mi: float) -> str:
    """Format MiB as a tidy Kubernetes memory string."""
    if mi <= 0:
        return "0"
    mi = math.ceil(mi)
    if mi >= 1024 and mi % 1024 == 0:
        return f"{int(mi // 1024)}Gi"
    if mi >= 1024:
        return f"{round(mi / 1024, 1)}Gi"
    return f"{int(mi)}Mi"


# ── kubectl helpers ──────────────────────────────────────────────────────────


def _kubectl_json(args: List[str], timeout: int = 25) -> Optional[Dict]:
    try:
        r = subprocess.run(
            ["kubectl"] + args + ["-o", "json"],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        if r.returncode == 0 and r.stdout.strip():
            return json.loads(r.stdout)
    except Exception as exc:  # pragma: no cover - depends on cluster access
        log.debug("kubectl %s failed: %s", " ".join(args), exc)
    return None


def _kubectl(args: List[str], timeout: int = 20) -> str:
    try:
        r = subprocess.run(["kubectl"] + args, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip() if r.returncode == 0 else ""
    except Exception:  # pragma: no cover
        return ""


def _ns_flag(namespace: str) -> List[str]:
    return ["-n", namespace] if namespace else ["--all-namespaces"]


# ── Availability ─────────────────────────────────────────────────────────────


def prometheus_available() -> bool:
    return bool(_prom and _prom.is_available())


def metrics_server_available() -> bool:
    return bool(_kubectl(["top", "pods", "--all-namespaces", "--no-headers"], timeout=12))


def kube_available() -> bool:
    # Bound the process instead of overriding client-go's in-cluster defaults.
    # A nonzero --request-timeout can make kubectl target localhost:8080.
    return (
        bool(_kubectl(["get", "--raw=/version"], timeout=12))
        or _kubectl_json(["get", "namespaces"], timeout=12) is not None
    )


# ── Workload discovery ───────────────────────────────────────────────────────


def _labeled_namespaces() -> List[str]:
    """Namespaces opted in via the optional right-sizing label."""
    data = _kubectl_json(["get", "namespaces", "-l", f"{NAMESPACE_LABEL}=true"])
    if not data:
        return []
    return [i.get("metadata", {}).get("name", "") for i in data.get("items", [])]


def _is_platform_namespace(namespace: str) -> bool:
    ns = (namespace or "").strip()
    return (
        ns in SYSTEM_NAMESPACES
        or ns in PLATFORM_NAMESPACES
        or any(ns.startswith(prefix) for prefix in SYSTEM_NAMESPACE_PREFIXES)
    )


def _containers_from_spec(pod_spec: Dict) -> List[Dict]:
    out = []
    for c in pod_spec.get("containers", []):
        name = c.get("name", "")
        if name in EXCLUDE_CONTAINERS:
            continue
        res = c.get("resources", {}) or {}
        req = res.get("requests", {}) or {}
        lim = res.get("limits", {}) or {}
        out.append(
            {
                "name": name,
                "cpu_request": req.get("cpu", ""),
                "cpu_limit": lim.get("cpu", ""),
                "mem_request": req.get("memory", ""),
                "mem_limit": lim.get("memory", ""),
                "cpu_request_m": _parse_cpu_m(req.get("cpu", "")),
                "cpu_limit_m": _parse_cpu_m(lim.get("cpu", "")),
                "mem_request_mi": _parse_mem_mi(req.get("memory", "")),
                "mem_limit_mi": _parse_mem_mi(lim.get("memory", "")),
            }
        )
    return out


def discover_controllers(
    namespace: str = "",
    only_labeled: bool = False,
    include_system: bool = True,
) -> Dict[Tuple[str, str, str], Dict]:
    """Return {(namespace, kind, name): controller-info} for all workloads."""
    allowed_ns: Optional[set] = None
    if only_labeled:
        allowed_ns = set(_labeled_namespaces())

    controllers: Dict[Tuple[str, str, str], Dict] = {}
    blocked_namespaces = set(EXCLUDE_NAMESPACES)
    for kind, resource in (
        ("Deployment", "deployments"),
        ("StatefulSet", "statefulsets"),
        ("DaemonSet", "daemonsets"),
    ):
        data = _kubectl_json(["get", resource] + _ns_flag(namespace))
        if not data:
            continue
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            ns = meta.get("namespace", "")
            name = meta.get("name", "")
            if not ns or not name:
                continue
            if allowed_ns is not None and ns not in allowed_ns:
                continue
            if INCLUDE_NAMESPACES and ns not in INCLUDE_NAMESPACES:
                continue
            if ns in blocked_namespaces:
                continue
            if not include_system and _is_platform_namespace(ns):
                continue
            spec = item.get("spec", {})
            pod_spec = spec.get("template", {}).get("spec", {})
            replicas = spec.get("replicas", 1 if kind != "DaemonSet" else 0)
            if kind == "DaemonSet":
                replicas = item.get("status", {}).get("desiredNumberScheduled", 0)
            controllers[(ns, kind, name)] = {
                "namespace": ns,
                "kind": kind,
                "name": name,
                "replicas": replicas,
                "labels": meta.get("labels", {}) or {},
                "match_labels": (spec.get("selector", {}) or {}).get("matchLabels", {}) or {},
                "containers": _containers_from_spec(pod_spec),
            }
    return controllers


# ── Pod -> owning controller index ───────────────────────────────────────────


def _replicaset_owner_map(namespace: str) -> Dict[Tuple[str, str], Tuple[str, str]]:
    """Map (namespace, replicaset-name) -> (owner-kind, owner-name)."""
    out: Dict[Tuple[str, str], Tuple[str, str]] = {}
    data = _kubectl_json(["get", "replicasets"] + _ns_flag(namespace))
    if not data:
        return out
    for item in data.get("items", []):
        meta = item.get("metadata", {})
        ns = meta.get("namespace", "")
        rs = meta.get("name", "")
        for owner in meta.get("ownerReferences", []) or []:
            if owner.get("controller"):
                out[(ns, rs)] = (owner.get("kind", ""), owner.get("name", ""))
                break
    return out


def _job_owner_map(namespace: str) -> Dict[Tuple[str, str], Tuple[str, str]]:
    out: Dict[Tuple[str, str], Tuple[str, str]] = {}
    data = _kubectl_json(["get", "jobs"] + _ns_flag(namespace))
    if not data:
        return out
    for item in data.get("items", []):
        meta = item.get("metadata", {})
        ns = meta.get("namespace", "")
        job = meta.get("name", "")
        for owner in meta.get("ownerReferences", []) or []:
            if owner.get("controller"):
                out[(ns, job)] = (owner.get("kind", ""), owner.get("name", ""))
                break
    return out


def build_pod_owner_index(namespace: str = "") -> Dict[Tuple[str, str], Tuple[str, str]]:
    """Map (namespace, pod) -> (controller-kind, controller-name).

    Resolves ReplicaSet -> Deployment and Job -> CronJob so usage rolls up to
    the controller the operator actually edits.
    """
    rs_map = _replicaset_owner_map(namespace)
    job_map = _job_owner_map(namespace)
    index: Dict[Tuple[str, str], Tuple[str, str]] = {}

    data = _kubectl_json(["get", "pods"] + _ns_flag(namespace))
    if not data:
        return index
    for item in data.get("items", []):
        meta = item.get("metadata", {})
        ns = meta.get("namespace", "")
        pod = meta.get("name", "")
        owners = meta.get("ownerReferences", []) or []
        controller = None
        for owner in owners:
            if not owner.get("controller"):
                continue
            okind, oname = owner.get("kind", ""), owner.get("name", "")
            if okind == "ReplicaSet":
                controller = rs_map.get((ns, oname), ("Deployment", oname))
            elif okind == "Job":
                controller = job_map.get((ns, oname), ("Job", oname))
            else:
                controller = (okind, oname)
            break
        if controller and controller[0] in WORKLOAD_KINDS:
            index[(ns, pod)] = controller
    return index


# ── Prometheus usage percentiles ─────────────────────────────────────────────


def _prom_quantile(metric_expr: str, q: float, window: str, step: str) -> Dict[Tuple[str, str, str], float]:
    """Run quantile_over_time over a sub-query, keyed by (ns, pod, container)."""
    if not _prom:
        return {}
    promql = f"quantile_over_time({q}, ({metric_expr})[{window}:{step}])"
    result = _prom._instant(promql)  # noqa: SLF001 - shared internal helper
    out: Dict[Tuple[str, str, str], float] = {}
    if not result:
        return out
    for series in result:
        m = series.get("metric", {})
        ns = m.get("namespace", "")
        pod = m.get("pod", m.get("pod_name", ""))
        container = m.get("container", m.get("container_name", ""))
        if not (ns and pod and container) or container == "POD":
            continue
        try:
            val = float(series.get("value", [None, "nan"])[1])
        except (ValueError, TypeError, IndexError):
            continue
        if math.isnan(val):
            continue
        out[(ns, pod, container)] = val
    return out


def fetch_usage_percentiles(window: str = WINDOW, step: str = STEP) -> Dict[Tuple[str, str, str], Dict[str, float]]:
    """Per (ns, pod, container) CPU(millicores) & memory(MiB) percentiles."""
    cpu_expr = (
        'sum by (namespace,pod,container) (rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m]))'
    )
    mem_expr = 'sum by (namespace,pod,container) (container_memory_working_set_bytes{container!="",container!="POD"})'

    cpu_lower = _prom_quantile(cpu_expr, LOWER_Q, window, step)
    cpu_target = _prom_quantile(cpu_expr, TARGET_Q, window, step)
    cpu_upper = _prom_quantile(cpu_expr, UPPER_Q, window, step)
    mem_lower = _prom_quantile(mem_expr, LOWER_Q, window, step)
    mem_target = _prom_quantile(mem_expr, TARGET_Q, window, step)
    mem_upper = _prom_quantile(mem_expr, UPPER_Q, window, step)

    keys = set(cpu_target) | set(mem_target) | set(cpu_upper) | set(mem_upper)
    out: Dict[Tuple[str, str, str], Dict[str, float]] = {}
    for k in keys:
        out[k] = {
            # CPU cores -> millicores
            "cpu_lower_m": cpu_lower.get(k, 0.0) * 1000.0,
            "cpu_target_m": cpu_target.get(k, 0.0) * 1000.0,
            "cpu_upper_m": cpu_upper.get(k, 0.0) * 1000.0,
            # memory bytes -> MiB
            "mem_lower_mi": mem_lower.get(k, 0.0) / (1024 * 1024),
            "mem_target_mi": mem_target.get(k, 0.0) / (1024 * 1024),
            "mem_upper_mi": mem_upper.get(k, 0.0) / (1024 * 1024),
        }
    return out


# ── metrics-server fallback (single live sample) ─────────────────────────────


def fetch_live_usage(namespace: str = "") -> Dict[Tuple[str, str], Dict[str, float]]:
    """Per (ns, pod) live CPU(millicores)/memory(MiB) from `kubectl top`."""
    out: Dict[Tuple[str, str], Dict[str, float]] = {}
    raw = _kubectl(["top", "pods"] + _ns_flag(namespace) + ["--no-headers"])
    for line in raw.splitlines():
        parts = line.split()
        # With --all-namespaces: NS NAME CPU MEM ; with -n: NAME CPU MEM
        if namespace and len(parts) >= 3:
            ns, name, cpu, mem = namespace, parts[0], parts[1], parts[2]
        elif len(parts) >= 4:
            ns, name, cpu, mem = parts[0], parts[1], parts[2], parts[3]
        else:
            continue
        out[(ns, name)] = {"cpu_m": _parse_cpu_m(cpu), "mem_mi": _parse_mem_mi(mem)}
    return out


# ── Recommendation math ──────────────────────────────────────────────────────


def _round_up_to(value: float, base: float) -> float:
    if base <= 0:
        return value
    return math.ceil(value / base) * base


def _policy_config() -> Dict:
    return {
        "mode": "production_safe",
        "target_quantile": TARGET_Q,
        "upper_quantile": UPPER_Q,
        "cpu_margin": CPU_MARGIN,
        "mem_margin": MEM_MARGIN,
        "min_cpu_m": MIN_CPU_M,
        "min_mem_mi": MIN_MEM_MI,
        "max_cpu_reduction_pct": MAX_CPU_REDUCTION_PCT,
        "max_mem_reduction_pct": MAX_MEM_REDUCTION_PCT,
        "low_confidence_max_reduction_pct": LOW_CONFIDENCE_MAX_REDUCTION_PCT,
        "min_cpu_downsize_floor_m": MIN_CPU_DOWNSIZE_FLOOR_M,
        "min_mem_downsize_floor_mi": MIN_MEM_DOWNSIZE_FLOOR_MI,
        "cpu_round_m": CPU_ROUND_M,
        "mem_round_mi": MEM_ROUND_MI,
        "cpu_limit_multiplier": CPU_LIMIT_MULTIPLIER,
        "mem_limit_multiplier": MEM_LIMIT_MULTIPLIER,
    }


def _safe_downsize_target(
    raw_target: float,
    current_request: float,
    max_reduction_pct: float,
    floor: float,
    round_to: float,
    notes: List[str],
    resource: str,
) -> float:
    if raw_target <= 0:
        return 0.0
    target = max(raw_target, floor)
    if current_request > 0 and target < current_request:
        min_allowed = current_request * max(0.0, 1.0 - (max_reduction_pct / 100.0))
        if target < min_allowed:
            target = min_allowed
            notes.append(f"{resource}_downsize_capped")
    return _round_up_to(target, round_to)


def _build_recommendation(
    cpu: Dict[str, float],
    mem: Dict[str, float],
    samples: int,
    source: str,
    current_cpu_request_m: float = 0.0,
    current_mem_request_mi: float = 0.0,
) -> Dict:
    """Turn aggregated percentiles into a production-safe recommendation block."""
    cpu_uncapped = cpu.get("target_m", 0.0)
    mem_uncapped = mem.get("target_mi", 0.0)
    cpu_peak = cpu.get("upper_m", 0.0)
    mem_peak = mem.get("upper_mi", 0.0)

    cpu_reduction_cap = MAX_CPU_REDUCTION_PCT
    mem_reduction_cap = MAX_MEM_REDUCTION_PCT
    policy_notes: List[str] = []
    if source != "prometheus":
        cpu_reduction_cap = min(cpu_reduction_cap, LOW_CONFIDENCE_MAX_REDUCTION_PCT)
        mem_reduction_cap = min(mem_reduction_cap, LOW_CONFIDENCE_MAX_REDUCTION_PCT)
        policy_notes.append("low_confidence_downsize_cap")

    cpu_raw_target = 0.0
    if cpu_uncapped > 0 or cpu_peak > 0:
        cpu_raw_target = max(
            cpu_uncapped * (1 + CPU_MARGIN),
            cpu_peak * (1 + (CPU_MARGIN / 2.0)),
            MIN_CPU_M,
        )
    mem_raw_target = 0.0
    if mem_uncapped > 0 or mem_peak > 0:
        mem_raw_target = max(
            mem_uncapped * (1 + MEM_MARGIN),
            mem_peak * (1 + (MEM_MARGIN / 2.0)),
            MIN_MEM_MI,
        )

    if cpu_raw_target > 0:
        cpu_target = _safe_downsize_target(
            cpu_raw_target,
            current_cpu_request_m,
            cpu_reduction_cap,
            MIN_CPU_DOWNSIZE_FLOOR_M,
            CPU_ROUND_M,
            policy_notes,
            "cpu",
        )
    elif mem_raw_target > 0:
        cpu_target = _round_up_to(max(current_cpu_request_m, MIN_CPU_M), CPU_ROUND_M)
        policy_notes.append("cpu_preserved_no_data" if current_cpu_request_m > 0 else "cpu_floor_no_data")
    else:
        cpu_target = 0.0

    if mem_raw_target > 0:
        mem_target = _safe_downsize_target(
            mem_raw_target,
            current_mem_request_mi,
            mem_reduction_cap,
            MIN_MEM_DOWNSIZE_FLOOR_MI,
            MEM_ROUND_MI,
            policy_notes,
            "memory",
        )
    elif cpu_raw_target > 0:
        mem_target = _round_up_to(max(current_mem_request_mi, MIN_MEM_MI), MEM_ROUND_MI)
        policy_notes.append("memory_preserved_no_data" if current_mem_request_mi > 0 else "memory_floor_no_data")
    else:
        mem_target = 0.0

    cpu_lower = max(cpu.get("lower_m", 0.0) * (1 + CPU_MARGIN / 2.0), MIN_CPU_M if cpu_target > 0 else 0.0)
    mem_lower = max(mem.get("lower_mi", 0.0) * (1 + MEM_MARGIN / 2.0), MIN_MEM_MI if mem_target > 0 else 0.0)
    if current_cpu_request_m > 0 and cpu_target < current_cpu_request_m:
        cpu_lower = max(cpu_lower, cpu_target * 0.75)
    if current_mem_request_mi > 0 and mem_target < current_mem_request_mi:
        mem_lower = max(mem_lower, mem_target * 0.75)
    cpu_lower = min(_round_up_to(cpu_lower, CPU_ROUND_M), cpu_target) if cpu_target > 0 else 0.0
    mem_lower = min(_round_up_to(mem_lower, MEM_ROUND_MI), mem_target) if mem_target > 0 else 0.0

    cpu_upper = 0.0
    if cpu_target > 0:
        cpu_upper = max(cpu_peak * (1 + CPU_MARGIN), cpu_target * CPU_LIMIT_MULTIPLIER)
        cpu_upper = _round_up_to(cpu_upper, CPU_ROUND_M)
    mem_upper = 0.0
    if mem_target > 0:
        mem_upper = max(mem_peak * (1 + MEM_MARGIN), mem_target * MEM_LIMIT_MULTIPLIER)
        mem_upper = _round_up_to(mem_upper, MEM_ROUND_MI)

    policy = _policy_config()
    policy.update(
        {
            "source": source,
            "effective_cpu_reduction_pct": cpu_reduction_cap,
            "effective_mem_reduction_pct": mem_reduction_cap,
            "adjusted": bool(policy_notes),
            "notes": sorted(set(policy_notes)),
        }
    )

    return {
        "lower_bound": {
            "cpu": _fmt_cpu(cpu_lower),
            "memory": _fmt_mem(mem_lower),
            "cpu_m": round(cpu_lower, 1),
            "mem_mi": round(mem_lower, 1),
        },
        "target": {
            "cpu": _fmt_cpu(cpu_target),
            "memory": _fmt_mem(mem_target),
            "cpu_m": round(cpu_target, 1),
            "mem_mi": round(mem_target, 1),
        },
        "upper_bound": {
            "cpu": _fmt_cpu(cpu_upper),
            "memory": _fmt_mem(mem_upper),
            "cpu_m": round(cpu_upper, 1),
            "mem_mi": round(mem_upper, 1),
        },
        "uncapped_target": {
            "cpu": _fmt_cpu(cpu_uncapped),
            "memory": _fmt_mem(mem_uncapped),
            "cpu_m": round(cpu_uncapped, 1),
            "mem_mi": round(mem_uncapped, 1),
        },
        "guaranteed": {
            "requests": {"cpu": _fmt_cpu(cpu_target), "memory": _fmt_mem(mem_target)},
            "limits": {"cpu": _fmt_cpu(cpu_target), "memory": _fmt_mem(mem_target)},
        },
        "production": {
            "requests": {"cpu": _fmt_cpu(cpu_target), "memory": _fmt_mem(mem_target)},
            "limits": {"cpu": _fmt_cpu(cpu_upper), "memory": _fmt_mem(mem_upper)},
        },
        "burstable": {
            "requests": {"cpu": _fmt_cpu(cpu_lower or cpu_target), "memory": _fmt_mem(mem_lower or mem_target)},
            "limits": {"cpu": _fmt_cpu(cpu_upper), "memory": _fmt_mem(mem_upper)},
        },
        "samples": samples,
        "source": source,
        "policy": policy,
    }


def _verdict(current_m: float, target_m: float) -> Dict:
    """Classify a single resource dimension (cpu or memory)."""
    if target_m <= 0:
        return {"status": "no_data", "ratio": 0.0, "delta_pct": 0.0}
    if current_m <= 0:
        return {"status": "unset", "ratio": 0.0, "delta_pct": 0.0}
    ratio = current_m / target_m
    delta_pct = round((current_m - target_m) / current_m * 100, 1)
    if ratio >= 1.25:
        status = "over_provisioned"
    elif ratio <= 0.8:
        status = "under_provisioned"
    else:
        status = "ok"
    return {"status": status, "ratio": round(ratio, 2), "delta_pct": delta_pct}


def _patch_yaml(container: str, rec: Dict, qos: str = "production") -> str:
    preset = rec[qos]
    return (
        "    - name: " + container + "\n"
        "      resources:\n"
        "        requests:\n"
        f"          cpu: {preset['requests']['cpu']}\n"
        f"          memory: {preset['requests']['memory']}\n"
        "        limits:\n"
        f"          cpu: {preset['limits']['cpu']}\n"
        f"          memory: {preset['limits']['memory']}\n"
    )


def _kubectl_cmd(kind: str, name: str, ns: str, container: str, rec: Dict, qos: str = "production") -> str:
    preset = rec[qos]
    target = f"{kind.lower()}/{name}"
    return (
        f"kubectl set resources {target} -n {ns} "
        f"--containers={container} "
        f"--requests=cpu={preset['requests']['cpu']},memory={preset['requests']['memory']} "
        f"--limits=cpu={preset['limits']['cpu']},memory={preset['limits']['memory']}"
    )


def _median(vals: List[float]) -> float:
    vals = sorted(v for v in vals if v is not None)
    if not vals:
        return 0.0
    n = len(vals)
    mid = n // 2
    return vals[mid] if n % 2 else (vals[mid - 1] + vals[mid]) / 2.0


# ── Aggregation: per-pod percentiles -> per-controller container recs ─────────


def aggregate_to_controllers(
    percentiles: Dict[Tuple[str, str, str], Dict[str, float]],
    owner_index: Dict[Tuple[str, str], Tuple[str, str]],
) -> Dict[Tuple[str, str, str], Dict[str, Dict]]:
    """Roll per-(pod,container) percentiles up to (ns, kind, name) -> container.

    target/upper take the max across replicas (cover the busiest pod, like the
    VPA's aggregated histogram); lower uses the median across replicas.
    """
    acc: Dict[Tuple[str, str, str, str], Dict] = {}
    for (ns, pod, container), p in percentiles.items():
        owner = owner_index.get((ns, pod))
        if not owner:
            continue
        kind, name = owner
        d = acc.setdefault(
            (ns, kind, name, container),
            {
                "cpu_lower": [],
                "cpu_target": [],
                "cpu_upper": [],
                "mem_lower": [],
                "mem_target": [],
                "mem_upper": [],
                "pods": set(),
            },
        )
        d["cpu_lower"].append(p["cpu_lower_m"])
        d["cpu_target"].append(p["cpu_target_m"])
        d["cpu_upper"].append(p["cpu_upper_m"])
        d["mem_lower"].append(p["mem_lower_mi"])
        d["mem_target"].append(p["mem_target_mi"])
        d["mem_upper"].append(p["mem_upper_mi"])
        d["pods"].add(pod)

    out: Dict[Tuple[str, str, str], Dict[str, Dict]] = {}
    for (ns, kind, name, container), d in acc.items():
        cpu = {
            "lower_m": _median(d["cpu_lower"]),
            "target_m": max(d["cpu_target"] or [0.0]),
            "upper_m": max(d["cpu_upper"] or [0.0]),
        }
        mem = {
            "lower_mi": _median(d["mem_lower"]),
            "target_mi": max(d["mem_target"] or [0.0]),
            "upper_mi": max(d["mem_upper"] or [0.0]),
        }
        out.setdefault((ns, kind, name), {})[container] = {
            "cpu": cpu,
            "mem": mem,
            "samples": len(d["pods"]),
        }
    return out


def _live_controller_usage(
    owner_index: Dict[Tuple[str, str], Tuple[str, str]],
    live: Dict[Tuple[str, str], Dict[str, float]],
) -> Dict[Tuple[str, str, str], Dict[str, float]]:
    """Aggregate single-sample pod usage to the owning controller."""
    acc: Dict[Tuple[str, str, str], Dict[str, List[float]]] = {}
    for (ns, pod), (kind, name) in owner_index.items():
        u = live.get((ns, pod))
        if not u:
            continue
        d = acc.setdefault((ns, kind, name), {"cpu": [], "mem": []})
        d["cpu"].append(u["cpu_m"])
        d["mem"].append(u["mem_mi"])
    out: Dict[Tuple[str, str, str], Dict[str, float]] = {}
    for k, d in acc.items():
        if not d["cpu"]:
            continue
        out[k] = {
            "cpu_avg_m": sum(d["cpu"]) / len(d["cpu"]),
            "cpu_max_m": max(d["cpu"]),
            "mem_avg_mi": sum(d["mem"]) / len(d["mem"]),
            "mem_max_mi": max(d["mem"]),
            "pods": len(d["cpu"]),
        }
    return out


def _request_shares(containers: List[Dict]) -> Dict[str, Tuple[float, float]]:
    """Split a pod's usage across containers by request share (else equally)."""
    cpu_tot = sum(c["cpu_request_m"] for c in containers)
    mem_tot = sum(c["mem_request_mi"] for c in containers)
    n = len(containers) or 1
    shares: Dict[str, Tuple[float, float]] = {}
    for c in containers:
        cs = (c["cpu_request_m"] / cpu_tot) if cpu_tot > 0 else 1.0 / n
        ms = (c["mem_request_mi"] / mem_tot) if mem_tot > 0 else 1.0 / n
        shares[c["name"]] = (cs, ms)
    return shares


# ── Top-level computation ────────────────────────────────────────────────────


def _compute_workloads(
    namespace: str = "",
    only_labeled: bool = False,
    include_system: bool = True,
    window: str = WINDOW,
    step: str = STEP,
) -> Tuple[List[Dict], Dict]:
    controllers = discover_controllers(namespace, only_labeled, include_system)
    owner_index = build_pod_owner_index(namespace)

    prom_ok = prometheus_available()
    agg: Dict[Tuple[str, str, str], Dict[str, Dict]] = {}
    queried_series = 0
    if prom_ok:
        percentiles = fetch_usage_percentiles(window, step)
        queried_series = len(percentiles)
        agg = aggregate_to_controllers(percentiles, owner_index)

    # Fallback to a single live sample if Prometheus gave us nothing.
    live_ctrl: Dict[Tuple[str, str, str], Dict[str, float]] = {}
    used_fallback = False
    if not agg:
        live = fetch_live_usage(namespace)
        if live:
            live_ctrl = _live_controller_usage(owner_index, live)
            used_fallback = bool(live_ctrl)

    if agg:
        source = "prometheus"
    elif used_fallback:
        source = "metrics-server"
    else:
        source = "prometheus-empty" if prom_ok else "unavailable"

    workloads: List[Dict] = []
    for (ns, kind, name), info in sorted(controllers.items()):
        shares = _request_shares(info["containers"]) if info["containers"] else {}
        reps = info.get("replicas") or 0
        try:
            reps = int(reps)
        except (ValueError, TypeError):
            reps = 0
        scale = reps if reps > 0 else 1

        containers_out: List[Dict] = []
        wl_cpu_save = wl_mem_save = 0.0
        worst = "no_data"
        for c in info["containers"]:
            cname = c["name"]
            rec = None
            rec_source = "none"
            cagg = agg.get((ns, kind, name), {}).get(cname)
            if cagg and (cagg["cpu"]["target_m"] > 0 or cagg["mem"]["target_mi"] > 0):
                rec = _build_recommendation(
                    cagg["cpu"],
                    cagg["mem"],
                    cagg["samples"],
                    "prometheus",
                    current_cpu_request_m=c["cpu_request_m"],
                    current_mem_request_mi=c["mem_request_mi"],
                )
                rec_source = "prometheus"
            elif live_ctrl.get((ns, kind, name)):
                lc = live_ctrl[(ns, kind, name)]
                cs, ms = shares.get(cname, (1.0, 1.0))
                cpu_t = lc["cpu_max_m"] * cs
                mem_t = lc["mem_max_mi"] * ms
                if cpu_t > 0 or mem_t > 0:
                    cpu = {"lower_m": lc["cpu_avg_m"] * cs, "target_m": cpu_t, "upper_m": cpu_t * 1.4}
                    mem = {"lower_mi": lc["mem_avg_mi"] * ms, "target_mi": mem_t, "upper_mi": mem_t * 1.4}
                    rec = _build_recommendation(
                        cpu,
                        mem,
                        lc["pods"],
                        "metrics-server",
                        current_cpu_request_m=c["cpu_request_m"],
                        current_mem_request_mi=c["mem_request_mi"],
                    )
                    rec_source = "metrics-server"

            current = {
                "cpu_request": c["cpu_request"] or "(unset)",
                "cpu_limit": c["cpu_limit"] or "(unset)",
                "mem_request": c["mem_request"] or "(unset)",
                "mem_limit": c["mem_limit"] or "(unset)",
                "cpu_request_m": round(c["cpu_request_m"], 1),
                "mem_request_mi": round(c["mem_request_mi"], 1),
            }
            cont: Dict = {"name": cname, "current": current, "recommendation": rec, "source": rec_source}
            if rec:
                cv = _verdict(c["cpu_request_m"], rec["target"]["cpu_m"])
                mv = _verdict(c["mem_request_mi"], rec["target"]["mem_mi"])
                cont["cpu_verdict"] = cv
                cont["mem_verdict"] = mv
                cont["guaranteed_patch"] = _patch_yaml(cname, rec, "guaranteed")
                cont["production_patch"] = _patch_yaml(cname, rec, "production")
                cont["burstable_patch"] = _patch_yaml(cname, rec, "burstable")
                cont["kubectl"] = _kubectl_cmd(kind, name, ns, cname, rec, "production")
                cpu_save = max(c["cpu_request_m"] - rec["target"]["cpu_m"], 0.0) * scale
                mem_save = max(c["mem_request_mi"] - rec["target"]["mem_mi"], 0.0) * scale
                cont["cpu_save_m"] = round(cpu_save, 1)
                cont["mem_save_mi"] = round(mem_save, 1)
                wl_cpu_save += cpu_save
                wl_mem_save += mem_save
                worst = _worse(worst, cv["status"], mv["status"])
            containers_out.append(cont)

        workloads.append(
            {
                "namespace": ns,
                "kind": kind,
                "name": name,
                "replicas": reps,
                "containers": containers_out,
                "verdict": worst,
                "cpu_save_m": round(wl_cpu_save, 1),
                "mem_save_mi": round(wl_mem_save, 1),
                "analyzed": any(c.get("recommendation") for c in containers_out),
            }
        )

    meta = {
        "source": source,
        "prometheus_available": prom_ok,
        "metrics_server_used": used_fallback,
        "window": window,
        "step": step,
        "queried_series": queried_series,
        "mapped_pods": len(owner_index),
        "quantiles": {"lower": LOWER_Q, "target": TARGET_Q, "upper": UPPER_Q},
        "margins": {"cpu": CPU_MARGIN, "mem": MEM_MARGIN},
        "policy": _policy_config(),
    }
    return workloads, meta


_VERDICT_RANK = {"no_data": 0, "ok": 1, "unset": 2, "over_provisioned": 3, "under_provisioned": 4}


def _worse(*statuses: str) -> str:
    best = "no_data"
    for s in statuses:
        if _VERDICT_RANK.get(s, 0) > _VERDICT_RANK.get(best, 0):
            best = s
    return best


def summary(
    namespace: str = "",
    only_labeled: bool = False,
    include_system: bool = True,
    window: str = WINDOW,
    step: str = STEP,
) -> Dict:
    """Right-sizing dashboard payload grouped by namespace."""
    workloads, meta = _compute_workloads(namespace, only_labeled, include_system, window, step)

    by_ns: Dict[str, Dict] = {}
    total_cpu_save = total_mem_save = 0.0
    over = under = unset = ok = analyzed = 0
    for w in workloads:
        grp = by_ns.setdefault(
            w["namespace"],
            {
                "namespace": w["namespace"],
                "workloads": [],
                "cpu_save_m": 0.0,
                "mem_save_mi": 0.0,
            },
        )
        grp["workloads"].append(w)
        grp["cpu_save_m"] += w["cpu_save_m"]
        grp["mem_save_mi"] += w["mem_save_mi"]
        total_cpu_save += w["cpu_save_m"]
        total_mem_save += w["mem_save_mi"]
        if w["analyzed"]:
            analyzed += 1
        if w["verdict"] == "over_provisioned":
            over += 1
        elif w["verdict"] == "under_provisioned":
            under += 1
        elif w["verdict"] == "unset":
            unset += 1
        elif w["verdict"] == "ok":
            ok += 1

    namespaces = []
    for grp in by_ns.values():
        grp["cpu_save_m"] = round(grp["cpu_save_m"], 1)
        grp["mem_save_mi"] = round(grp["mem_save_mi"], 1)
        grp["workloads"].sort(key=lambda x: x["cpu_save_m"] + x["mem_save_mi"], reverse=True)
        namespaces.append(grp)
    namespaces.sort(key=lambda g: g["cpu_save_m"] + g["mem_save_mi"], reverse=True)

    est_monthly = round(
        (total_cpu_save / 1000.0) * CPU_USD_PER_CORE_HOUR * HOURS_PER_MONTH
        + (total_mem_save / 1024.0) * MEM_USD_PER_GB_HOUR * HOURS_PER_MONTH,
        2,
    )

    return {
        "available": meta["source"] not in ("unavailable",),
        "namespaces": namespaces,
        "totals": {
            "workloads": len(workloads),
            "analyzed": analyzed,
            "namespaces": len(namespaces),
            "over_provisioned": over,
            "under_provisioned": under,
            "unset_requests": unset,
            "right_sized": ok,
            "cpu_save_m": round(total_cpu_save, 1),
            "mem_save_mi": round(total_mem_save, 1),
            "cpu_save_cores": round(total_cpu_save / 1000.0, 2),
            "mem_save_gib": round(total_mem_save / 1024.0, 2),
            "estimated_monthly_savings_usd": est_monthly,
        },
        "meta": meta,
        "scope": namespace or "cluster-wide",
        "only_labeled": only_labeled,
        "include_system": include_system,
    }


def workload_detail(namespace: str, kind: str, name: str, window: str = WINDOW, step: str = STEP) -> Dict:
    """Single-workload recommendation detail."""
    workloads, meta = _compute_workloads(namespace, False, True, window, step)
    for w in workloads:
        if w["namespace"] == namespace and w["kind"].lower() == kind.lower() and w["name"] == name:
            return {"workload": w, "meta": meta}
    return {"workload": None, "meta": meta, "error": "workload not found"}


def diagnostics() -> Dict:
    """Report data-source availability and effective configuration."""
    prom_ok = prometheus_available()
    return {
        "prometheus_available": prom_ok,
        "prometheus_url": getattr(_prom, "PROMETHEUS_URL", "") if _prom else "",
        "metrics_server_available": metrics_server_available(),
        "kube_available": kube_available(),
        "recommended_source": "prometheus" if prom_ok else "metrics-server",
        "config": {
            "window": WINDOW,
            "step": STEP,
            "target_quantile": TARGET_Q,
            "lower_quantile": LOWER_Q,
            "upper_quantile": UPPER_Q,
            "cpu_margin": CPU_MARGIN,
            "mem_margin": MEM_MARGIN,
            "min_cpu_m": MIN_CPU_M,
            "min_mem_mi": MIN_MEM_MI,
            "policy": _policy_config(),
            "namespace_label": NAMESPACE_LABEL,
            "include_namespaces": sorted(INCLUDE_NAMESPACES),
            "exclude_namespaces": sorted(EXCLUDE_NAMESPACES),
            "exclude_containers": sorted(EXCLUDE_CONTAINERS),
            "platform_namespaces": sorted(PLATFORM_NAMESPACES),
            "system_namespace_prefixes": list(SYSTEM_NAMESPACE_PREFIXES),
        },
        "requires_vpa": False,
        "requires_namespace_labels": False,
    }


def build_llm_summary(namespace: str = "") -> str:
    """Concise right-sizing summary for LLM context injection."""
    try:
        data = summary(namespace=namespace)
    except Exception as exc:  # pragma: no cover
        return f"Right-sizing data unavailable: {exc}"
    t = data["totals"]
    lines = [
        f"RIGHT-SIZING ({data['meta']['source']}): {t['analyzed']}/{t['workloads']} workloads analyzed across {t['namespaces']} namespaces.",
        f"Over-provisioned: {t['over_provisioned']} | Under-provisioned: {t['under_provisioned']} | Missing requests: {t['unset_requests']}.",
        f"Reclaimable: {t['cpu_save_cores']} CPU cores, {t['mem_save_gib']} GiB (~${t['estimated_monthly_savings_usd']}/mo).",
    ]
    top = []
    for grp in data["namespaces"][:3]:
        for w in grp["workloads"][:3]:
            if w["verdict"] in ("over_provisioned", "under_provisioned"):
                top.append(
                    f"  {w['namespace']}/{w['kind']}/{w['name']}: {w['verdict']} "
                    f"(save {round(w['cpu_save_m'])}m CPU / {round(w['mem_save_mi'])}Mi)"
                )
    if top:
        lines.append("Top candidates:")
        lines.extend(top[:8])
    return "\n".join(lines)
