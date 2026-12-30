"""
Splunk log analytics client — queries Splunk via the REST Search API.

Passive: if SPLUNK_URL is not set, all functions return empty results silently.

Env vars:
  SPLUNK_URL        e.g. https://splunk:8089  (required to enable)
  SPLUNK_TOKEN      Splunk auth token (Bearer) — preferred
  SPLUNK_USER       Username (alternative to token)
  SPLUNK_PASS       Password (alternative to token)
  SPLUNK_INDEX      Index to search (default: main)
  SPLUNK_VERIFY_SSL Set to 'false' to skip TLS verification (default: true)

The client uses the /services/search/jobs/export endpoint for one-shot
streaming search (no polling required, works with free and enterprise licences).
"""

import json
import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

SPLUNK_URL = os.environ.get("SPLUNK_URL", "").rstrip("/")
SPLUNK_TOKEN = os.environ.get("SPLUNK_TOKEN", "")
SPLUNK_USER = os.environ.get("SPLUNK_USER", "")
SPLUNK_PASS = os.environ.get("SPLUNK_PASS", "")
SPLUNK_INDEX = os.environ.get("SPLUNK_INDEX", "main")
SPLUNK_VERIFY_SSL = os.environ.get("SPLUNK_VERIFY_SSL", "true").lower() != "false"

_TIMEOUT = 60


def is_available() -> bool:
    return bool(SPLUNK_URL)


def _auth():
    if SPLUNK_TOKEN:
        return None  # handled via header
    if SPLUNK_USER and SPLUNK_PASS:
        return (SPLUNK_USER, SPLUNK_PASS)
    return None


def _headers() -> Dict[str, str]:
    h = {}
    if SPLUNK_TOKEN:
        h["Authorization"] = f"Bearer {SPLUNK_TOKEN}"
    return h


def _spl_time_range(hours: int) -> Dict[str, str]:
    """Return earliest/latest params for the Splunk search job export API."""
    return {
        "earliest_time": f"-{hours}h",
        "latest_time": "now",
    }


def _run_spl(spl: str, hours: int = 1, limit: int = 200) -> List[Dict]:
    """
    Execute a SPL search via /services/search/jobs/export (streaming, JSON).
    Returns normalised log dicts: {ts, pod, namespace, level, line}.
    """
    if not is_available():
        return []

    url = f"{SPLUNK_URL}/services/search/jobs/export"
    params = {
        "search": spl if spl.startswith("search ") else f"search {spl}",
        "output_mode": "json",
        "count": limit,
        **_spl_time_range(hours),
    }

    try:
        import requests as _r

        resp = _r.post(
            url,
            data=params,
            headers=_headers(),
            auth=_auth(),
            timeout=_TIMEOUT,
            verify=SPLUNK_VERIFY_SSL,
            stream=True,
        )
        resp.raise_for_status()

        lines: List[Dict] = []
        for raw_line in resp.iter_lines():
            if not raw_line:
                continue
            try:
                obj = json.loads(raw_line)
            except Exception:
                continue
            result = obj.get("result") or obj.get("results", [None])[0]
            if not result:
                continue
            ts_raw = result.get("_time", result.get("timestamp", ""))
            pod = result.get("pod") or result.get("pod_name") or result.get("k8s.pod.name") or result.get("host", "")
            namespace = (
                result.get("namespace") or result.get("k8s.namespace.name") or result.get("kubernetes_namespace", "")
            )
            level = result.get("log_level") or result.get("level") or result.get("severity", "")
            msg = result.get("_raw") or result.get("message") or result.get("msg") or ""
            lines.append(
                {
                    "ts": str(ts_raw)[:19],
                    "pod": str(pod),
                    "namespace": str(namespace),
                    "level": str(level),
                    "line": str(msg)[:500],
                }
            )
            if len(lines) >= limit:
                break
        return lines
    except Exception as exc:
        log.debug("splunk_client._run_spl error: %s", exc)
        return []


# ---------------------------------------------------------------------------
# Public API  (mirrors loki_client / elastic_client surface)
# ---------------------------------------------------------------------------


def query_pod_logs(
    namespace: str,
    pod: str,
    hours: int = 1,
    limit: int = 200,
    level_filter: Optional[str] = None,
) -> List[Dict]:
    """Fetch logs for a specific pod from Splunk."""
    idx = SPLUNK_INDEX
    clauses = [f"index={idx}"]
    if namespace:
        clauses.append(
            f'(namespace="{namespace}" OR k8s.namespace.name="{namespace}" OR kubernetes_namespace="{namespace}")'
        )
    if pod:
        clauses.append(f'(pod="{pod}" OR pod_name="{pod}" OR k8s.pod.name="{pod}" OR host="{pod}")')
    if level_filter:
        clauses.append(f'"{level_filter}"')
    spl = " ".join(clauses) + f" | sort -_time | head {limit}"
    return _run_spl(spl, hours=hours, limit=limit)


def query_namespace_errors(
    namespace: str,
    hours: int = 1,
    limit: int = 300,
) -> List[Dict]:
    """Fetch error/exception logs across an entire namespace."""
    idx = SPLUNK_INDEX
    ns_filter = f'(namespace="{namespace}" OR k8s.namespace.name="{namespace}" OR kubernetes_namespace="{namespace}")'
    err_filter = "(error OR exception OR fatal OR panic OR oom OR killed OR crash OR traceback)"
    spl = f"index={idx} {ns_filter} {err_filter} | sort -_time | head {limit}"
    return _run_spl(spl, hours=hours, limit=limit)


def search_logs(
    query_str: str,
    namespace: Optional[str] = None,
    hours: int = 1,
    limit: int = 200,
) -> List[Dict]:
    """Free-text search across log messages."""
    idx = SPLUNK_INDEX
    clauses = [f"index={idx}", f'"{query_str}"']
    if namespace:
        clauses.append(f'(namespace="{namespace}" OR k8s.namespace.name="{namespace}")')
    spl = " ".join(clauses) + f" | sort -_time | head {limit}"
    return _run_spl(spl, hours=hours, limit=limit)


def test_connection() -> Dict:
    """Check Splunk REST API connectivity."""
    if not is_available():
        return {"available": False, "reason": "SPLUNK_URL not set"}
    try:
        import requests as _r

        resp = _r.get(
            f"{SPLUNK_URL}/services/server/info",
            params={"output_mode": "json"},
            headers=_headers(),
            auth=_auth(),
            timeout=10,
            verify=SPLUNK_VERIFY_SSL,
        )
        if resp.status_code == 200:
            info = resp.json().get("entry", [{}])[0].get("content", {})
            return {
                "available": True,
                "version": info.get("version", ""),
                "build": info.get("build", ""),
                "server": info.get("serverName", ""),
            }
        return {"available": False, "status_code": resp.status_code}
    except Exception as exc:
        return {"available": False, "reason": str(exc)}


# ---------------------------------------------------------------------------
# LLM summary builder
# ---------------------------------------------------------------------------


def build_splunk_summary(lines: List[Dict], label: str = "") -> str:
    """Convert Splunk log lines into a concise block for LLM injection."""
    if not lines:
        return ""

    seen: set = set()
    blocks: List[str] = []
    header = f"Splunk logs ({label})  [{len(lines)} lines]:" if label else f"Splunk logs [{len(lines)} lines]:"
    blocks.append(header)

    for entry in lines[:50]:
        line = entry.get("line", "").strip()[:300]
        if line in seen:
            continue
        seen.add(line)
        pod = entry.get("pod", "")
        ts = entry.get("ts", "")[:19]
        lvl = entry.get("level", "")
        prefix = f"[{lvl.upper()}] " if lvl else ""
        blocks.append(f"  [{ts}] {pod}  {prefix}{line}")

    return "\n".join(blocks)


def fetch_for_failing_pods(failing_pods: List[Dict], hours: int = 1) -> Dict[str, List[Dict]]:
    """Fetch Splunk logs for a list of failing pod dicts."""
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
