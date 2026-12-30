"""
Loki log analytics client — queries Grafana Loki HTTP API for historical logs.

Passive: if LOKI_URL is not set, all functions return empty results silently.
"""

import json
import logging
import os
import subprocess
import time
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

LOKI_URL = os.environ.get("LOKI_URL", "")  # e.g. http://loki.monitoring:3100
LOKI_USER = os.environ.get("LOKI_USER", "")
LOKI_PASS = os.environ.get("LOKI_PASS", "")

_TIMEOUT = 30
_DISCOVERY_TTL = 120
_DISCOVERED_URL = ""
_LAST_DISCOVERY = 0.0
_LAST_STATUS: Dict = {}


def is_available() -> bool:
    return bool(_loki_url())


def _auth() -> Optional[tuple]:
    if LOKI_USER and LOKI_PASS:
        return (LOKI_USER, LOKI_PASS)
    return None


def _base_url(url: str) -> str:
    return (url or "").strip().rstrip("/")


def _configured_url() -> str:
    return _base_url(os.environ.get("LOKI_URL", LOKI_URL))


def _candidate_urls() -> List[str]:
    """Return explicit, common, and cluster-discovered Loki HTTP endpoints."""
    candidates: List[str] = []
    configured = _configured_url()
    if configured:
        candidates.append(configured)

    candidates.extend(
        [
            "http://loki.logging.svc.cluster.local:3100",
            "http://loki-gateway.logging.svc.cluster.local",
            "http://loki.monitoring.svc.cluster.local:3100",
            "http://loki.observability.svc.cluster.local:3100",
        ]
    )

    try:
        proc = subprocess.run(
            ["kubectl", "get", "svc", "-A", "-o", "json"],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout:
            data = json.loads(proc.stdout)
            for item in data.get("items", []):
                meta = item.get("metadata", {})
                spec = item.get("spec", {})
                name = meta.get("name", "")
                ns = meta.get("namespace", "")
                if not name or not ns or "loki" not in name.lower():
                    continue
                for port in spec.get("ports", []) or []:
                    port_num = port.get("port") or 3100
                    candidates.append(f"http://{name}.{ns}.svc.cluster.local:{port_num}")
    except Exception as exc:
        log.debug("loki_client service discovery skipped: %s", exc)

    seen = set()
    result = []
    for url in candidates:
        normalized = _base_url(url)
        if normalized and normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
    return result


def _probe(url: str) -> Dict:
    """Probe Loki with tolerant endpoints. Some deployments do not expose /ready."""
    if not url:
        return {"available": False, "reason": "empty url"}
    try:
        import requests

        last = {"available": False, "url": url}
        for path in ("/ready", "/loki/api/v1/status/buildinfo", "/loki/api/v1/labels"):
            endpoint = f"{url}{path}"
            try:
                resp = requests.get(endpoint, auth=_auth(), timeout=8)
                if resp.status_code in (200, 204):
                    return {
                        "available": True,
                        "url": url,
                        "status_code": resp.status_code,
                        "endpoint": endpoint,
                    }
                if resp.status_code in (401, 403):
                    return {
                        "available": False,
                        "url": url,
                        "status_code": resp.status_code,
                        "endpoint": endpoint,
                        "reason": "authentication required",
                    }
                last = {"available": False, "url": url, "status_code": resp.status_code, "endpoint": endpoint}
            except Exception as exc:
                last = {"available": False, "url": url, "reason": str(exc), "endpoint": endpoint}
        return last
    except Exception as exc:
        return {"available": False, "url": url, "reason": str(exc)}


def _resolve_url(force: bool = False) -> str:
    global _DISCOVERED_URL, _LAST_DISCOVERY, _LAST_STATUS

    now = time.time()
    if not force and _DISCOVERED_URL and (now - _LAST_DISCOVERY) < _DISCOVERY_TTL:
        return _DISCOVERED_URL

    statuses = []
    for url in _candidate_urls():
        status = _probe(url)
        statuses.append(status)
        if status.get("available"):
            _DISCOVERED_URL = url
            _LAST_DISCOVERY = now
            _LAST_STATUS = status
            return url

    configured = _configured_url()
    _DISCOVERED_URL = ""
    _LAST_DISCOVERY = now
    _LAST_STATUS = (
        statuses[0]
        if statuses
        else {
            "available": False,
            "reason": "LOKI_URL not set and no Loki service discovered",
        }
    )
    return configured


def _loki_url() -> str:
    return _resolve_url(False)


# ---------------------------------------------------------------------------
# Core query helpers
# ---------------------------------------------------------------------------


def _query_range(
    logql: str,
    start: datetime,
    end: Optional[datetime] = None,
    limit: int = 200,
) -> List[Dict]:
    """
    Run a Loki range query and return parsed log lines as list of dicts.
    Each dict: {ts, stream_labels, line}
    """
    base = _loki_url()
    if not base:
        return []

    try:
        import requests

        end = end or datetime.now(timezone.utc)
        params = {
            "query": logql,
            "start": int(start.timestamp() * 1e9),  # nanoseconds
            "end": int(end.timestamp() * 1e9),
            "limit": limit,
            "direction": "backward",
        }
        resp = requests.get(
            f"{base}/loki/api/v1/query_range",
            params=params,
            auth=_auth(),
            timeout=_TIMEOUT,
        )
        resp.raise_for_status()
        data = resp.json()
        results = data.get("data", {}).get("result", [])
        lines: List[Dict] = []
        for stream in results:
            labels = stream.get("stream", {})
            for ts_ns, line in stream.get("values", []):
                ts_dt = datetime.fromtimestamp(int(ts_ns) / 1e9, tz=timezone.utc)
                lines.append(
                    {
                        "ts": ts_dt.isoformat(),
                        "stream_labels": labels,
                        "line": line,
                    }
                )
        lines.sort(key=lambda x: x["ts"], reverse=True)
        return lines[:limit]
    except Exception as exc:
        log.debug("loki_client._query_range error: %s", exc)
        return []


def _query_instant(logql: str, limit: int = 50) -> List[Dict]:
    """Run a Loki instant query (last minute)."""
    base = _loki_url()
    if not base:
        return []
    try:
        import requests

        resp = requests.get(
            f"{base}/loki/api/v1/query",
            params={"query": logql, "limit": limit},
            auth=_auth(),
            timeout=_TIMEOUT,
        )
        resp.raise_for_status()
        data = resp.json()
        results = data.get("data", {}).get("result", [])
        lines: List[Dict] = []
        for stream in results:
            labels = stream.get("stream", {})
            for ts_ns, line in stream.get("values", []):
                ts_dt = datetime.fromtimestamp(int(ts_ns) / 1e9, tz=timezone.utc)
                lines.append({"ts": ts_dt.isoformat(), "stream_labels": labels, "line": line})
        return lines
    except Exception as exc:
        log.debug("loki_client._query_instant error: %s", exc)
        return []


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def query_pod_logs(
    namespace: str,
    pod: str,
    hours: int = 1,
    limit: int = 200,
    level_filter: Optional[str] = None,
) -> List[Dict]:
    """
    Fetch logs for a specific pod from Loki.
    level_filter: 'error', 'warn', 'info' — filters by log level pattern.
    """
    logql = f'{{namespace="{namespace}", pod="{pod}"}}'
    if level_filter:
        logql += f' |~ "(?i){level_filter}"'
    start = datetime.now(timezone.utc) - timedelta(hours=hours)
    return _query_range(logql, start, limit=limit)


def query_namespace_errors(
    namespace: str,
    hours: int = 1,
    limit: int = 300,
) -> List[Dict]:
    """Fetch error/exception logs across an entire namespace."""
    logql = f'{{namespace="{namespace}"}} |~ "(?i)(error|exception|fatal|panic|oom|killed|crash|failed|traceback)"'
    start = datetime.now(timezone.utc) - timedelta(hours=hours)
    return _query_range(logql, start, limit=limit)


def query_cluster_errors(hours: int = 1, limit: int = 300) -> List[Dict]:
    """Fetch high-severity log lines across the entire cluster."""
    logql = '{job=~".+"} |~ "(?i)(panic|fatal|oom killed|out of memory|segfault|crashloop)"'
    start = datetime.now(timezone.utc) - timedelta(hours=hours)
    return _query_range(logql, start, limit=limit)


def query_by_label(
    label: str,
    value: str,
    hours: int = 1,
    limit: int = 200,
) -> List[Dict]:
    """Generic label-based query."""
    logql = f'{{{label}="{value}"}}'
    start = datetime.now(timezone.utc) - timedelta(hours=hours)
    return _query_range(logql, start, limit=limit)


def search_logs(
    query_str: str,
    namespace: Optional[str] = None,
    hours: int = 1,
    limit: int = 200,
) -> List[Dict]:
    """
    Free-text log search across the cluster or a specific namespace.
    query_str is used as a case-insensitive regex filter.
    """
    if namespace:
        logql = f'{{namespace="{namespace}"}} |~ "(?i){query_str}"'
    else:
        logql = f'{{job=~".+"}} |~ "(?i){query_str}"'
    start = datetime.now(timezone.utc) - timedelta(hours=hours)
    return _query_range(logql, start, limit=limit)


def get_error_rate(namespace: str, window_minutes: int = 30) -> Optional[float]:
    """
    Returns approximate error rate (errors/min) for a namespace over the window.
    Uses Loki metric query.
    """
    base = _loki_url()
    if not base:
        return None
    try:
        import requests

        logql = f'sum(rate({{namespace="{namespace}"}} |~ "(?i)(error|exception|fatal)" [{window_minutes}m]))'
        resp = requests.get(
            f"{base}/loki/api/v1/query",
            params={"query": logql},
            auth=_auth(),
            timeout=_TIMEOUT,
        )
        resp.raise_for_status()
        result = resp.json().get("data", {}).get("result", [])
        if result:
            return float(result[0].get("value", [0, 0])[1])
    except Exception as exc:
        log.debug("loki_client.get_error_rate error: %s", exc)
    return None


def get_labels() -> List[str]:
    """Return all available Loki label names (for UI autocomplete)."""
    base = _loki_url()
    if not base:
        return []
    try:
        import requests

        resp = requests.get(
            f"{base}/loki/api/v1/labels",
            auth=_auth(),
            timeout=_TIMEOUT,
        )
        resp.raise_for_status()
        return resp.json().get("data", [])
    except Exception:
        return []


def test_connection() -> Dict:
    """Check Loki connectivity. Returns status dict."""
    global _DISCOVERED_URL, _LAST_DISCOVERY, _LAST_STATUS
    base = _resolve_url(True)
    if not base:
        status = dict(_LAST_STATUS) if _LAST_STATUS else {}
        status.setdefault("available", False)
        status.setdefault("reason", "LOKI_URL not set and no Loki service discovered")
        return status
    status = _probe(base)
    status.setdefault("url", base)
    if status.get("available"):
        _DISCOVERED_URL = base
        _LAST_DISCOVERY = time.time()
        _LAST_STATUS = status
    return status


# ---------------------------------------------------------------------------
# LLM summary builder
# ---------------------------------------------------------------------------


def build_loki_summary(lines: List[Dict], label: str = "") -> str:
    """
    Convert Loki log lines into a concise block for LLM injection.
    Groups by pod/container, truncates long lines, keeps unique errors.
    """
    if not lines:
        return ""

    seen: set = set()
    blocks: List[str] = []
    header = f"Loki logs ({label})  [{len(lines)} lines]:" if label else f"Loki logs [{len(lines)} lines]:"
    blocks.append(header)

    for entry in lines[:50]:
        line = entry["line"].strip()[:300]
        if line in seen:
            continue
        seen.add(line)
        labels = entry.get("stream_labels", {})
        pod = labels.get("pod", labels.get("container", ""))
        ts = entry.get("ts", "")[:19]
        blocks.append(f"  [{ts}] {pod}  {line}")

    return "\n".join(blocks)


def fetch_for_failing_pods(failing_pods: List[Dict], hours: int = 1) -> Dict[str, List[Dict]]:
    """
    Fetch Loki logs for a list of failing pod dicts (each with namespace + pod_name keys).
    Returns {pod_name: [log_lines]}.
    """
    if not is_available():
        return {}
    results = {}
    for pod_info in failing_pods[:5]:
        ns = pod_info.get("namespace", "")
        pod = pod_info.get("pod_name", "")
        if ns and pod:
            try:
                results[pod] = query_pod_logs(ns, pod, hours=hours, limit=100, level_filter="error")
            except Exception:
                pass
    return results
