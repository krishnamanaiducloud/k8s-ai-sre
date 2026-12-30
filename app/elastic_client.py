"""
Elasticsearch log analytics client — queries ES via REST API.

Passive: if ELASTIC_URL is not set, all functions return empty results silently.

Env vars:
  ELASTIC_URL       e.g. https://elasticsearch:9200  (required to enable)
  ELASTIC_USER      HTTP Basic auth username
  ELASTIC_PASS      HTTP Basic auth password
  ELASTIC_API_KEY   Base64 API key (alternative to user/pass)
  ELASTIC_INDEX     Index pattern to query (default: logs-*,filebeat-*,k8s-*)
  ELASTIC_VERIFY_SSL  Set to 'false' to skip TLS verification (default: true)
"""

import logging
import os
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

ELASTIC_URL = os.environ.get("ELASTIC_URL", "").rstrip("/")
ELASTIC_USER = os.environ.get("ELASTIC_USER", "")
ELASTIC_PASS = os.environ.get("ELASTIC_PASS", "")
ELASTIC_API_KEY = os.environ.get("ELASTIC_API_KEY", "")
ELASTIC_INDEX = os.environ.get("ELASTIC_INDEX", "logs-*,filebeat-*,k8s-*")
ELASTIC_VERIFY_SSL = os.environ.get("ELASTIC_VERIFY_SSL", "true").lower() != "false"

_TIMEOUT = 30


def is_available() -> bool:
    return bool(ELASTIC_URL)


def _headers() -> Dict[str, str]:
    h = {"Content-Type": "application/json"}
    if ELASTIC_API_KEY:
        h["Authorization"] = f"ApiKey {ELASTIC_API_KEY}"
    return h


def _auth() -> Optional[tuple]:
    if ELASTIC_USER and ELASTIC_PASS and not ELASTIC_API_KEY:
        return (ELASTIC_USER, ELASTIC_PASS)
    return None


def _search(query: Dict, index: str = "", size: int = 200) -> List[Dict]:
    """
    Execute an ES _search request and return normalised log line dicts.
    Each dict: {ts, pod, namespace, level, line}
    """
    if not is_available():
        return []

    idx = index or ELASTIC_INDEX
    url = f"{ELASTIC_URL}/{idx}/_search"

    try:
        import requests as _r

        resp = _r.post(
            url,
            json={**query, "size": size},
            headers=_headers(),
            auth=_auth(),
            timeout=_TIMEOUT,
            verify=ELASTIC_VERIFY_SSL,
        )
        resp.raise_for_status()
        hits = resp.json().get("hits", {}).get("hits", [])
        lines: List[Dict] = []
        for hit in hits:
            src = hit.get("_source", {})
            # Support both ECS (Elastic Common Schema) and Filebeat/Fluentd layouts
            ts_raw = src.get("@timestamp") or src.get("timestamp") or src.get("time") or ""
            pod = (
                (src.get("kubernetes") or {}).get("pod", {}).get("name")
                or src.get("pod")
                or src.get("pod_name")
                or (src.get("kubernetes") or {}).get("pod_name")
                or src.get("host", {}).get("name", "")
                if isinstance(src.get("host"), dict)
                else src.get("host", "") or ""
            )
            namespace = (
                (src.get("kubernetes") or {}).get("namespace")
                or src.get("namespace")
                or src.get("kubernetes_namespace")
                or ""
            )
            level = (
                (src.get("log") or {}).get("level")
                or src.get("level")
                or src.get("log_level")
                or src.get("severity")
                or ""
            )
            msg = src.get("message") or src.get("msg") or src.get("log") or str(src)
            lines.append(
                {
                    "ts": ts_raw[:19] if ts_raw else "",
                    "pod": pod,
                    "namespace": namespace,
                    "level": level,
                    "line": str(msg)[:500],
                }
            )
        return lines
    except Exception as exc:
        log.debug("elastic_client._search error: %s", exc)
        return []


# ---------------------------------------------------------------------------
# Public API  (mirrors loki_client surface)
# ---------------------------------------------------------------------------


def query_pod_logs(
    namespace: str,
    pod: str,
    hours: int = 1,
    limit: int = 200,
    level_filter: Optional[str] = None,
) -> List[Dict]:
    """Fetch logs for a specific pod from Elasticsearch."""
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    must = [
        {"range": {"@timestamp": {"gte": since}}},
    ]
    # Match pod name — try common field paths
    must.append(
        {
            "bool": {
                "should": [
                    {"term": {"kubernetes.pod.name": pod}},
                    {"term": {"pod_name": pod}},
                    {"term": {"pod": pod}},
                    {"wildcard": {"kubernetes.pod.name": f"*{pod}*"}},
                ],
                "minimum_should_match": 1,
            }
        }
    )
    if namespace:
        must.append(
            {
                "bool": {
                    "should": [
                        {"term": {"kubernetes.namespace": namespace}},
                        {"term": {"namespace": namespace}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        )
    if level_filter:
        must.append(
            {
                "multi_match": {
                    "query": level_filter,
                    "fields": ["message", "log", "msg"],
                }
            }
        )
    query = {"query": {"bool": {"must": must}}, "sort": [{"@timestamp": {"order": "desc"}}]}
    return _search(query, size=limit)


def query_namespace_errors(
    namespace: str,
    hours: int = 1,
    limit: int = 300,
) -> List[Dict]:
    """Fetch error/exception logs across an entire namespace."""
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    ns_filter: Dict = {
        "bool": {
            "should": [
                {"term": {"kubernetes.namespace": namespace}},
                {"term": {"namespace": namespace}},
            ],
            "minimum_should_match": 1,
        }
    }
    query = {
        "query": {
            "bool": {
                "must": [
                    {"range": {"@timestamp": {"gte": since}}},
                    ns_filter,
                    {
                        "multi_match": {
                            "query": "error exception fatal panic oom killed crash traceback",
                            "fields": ["message", "log", "msg"],
                            "type": "cross_fields",
                            "operator": "or",
                        }
                    },
                ]
            }
        },
        "sort": [{"@timestamp": {"order": "desc"}}],
    }
    return _search(query, size=limit)


def search_logs(
    query_str: str,
    namespace: Optional[str] = None,
    hours: int = 1,
    limit: int = 200,
) -> List[Dict]:
    """Free-text search across log messages."""
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    must = [
        {"range": {"@timestamp": {"gte": since}}},
        {
            "multi_match": {
                "query": query_str,
                "fields": ["message", "log", "msg"],
            }
        },
    ]
    if namespace:
        must.append(
            {
                "bool": {
                    "should": [
                        {"term": {"kubernetes.namespace": namespace}},
                        {"term": {"namespace": namespace}},
                    ],
                    "minimum_should_match": 1,
                }
            }
        )
    query = {"query": {"bool": {"must": must}}, "sort": [{"@timestamp": {"order": "desc"}}]}
    return _search(query, size=limit)


def test_connection() -> Dict:
    """Check Elasticsearch connectivity."""
    if not is_available():
        return {"available": False, "reason": "ELASTIC_URL not set"}
    try:
        import requests as _r

        resp = _r.get(
            f"{ELASTIC_URL}/_cluster/health",
            headers=_headers(),
            auth=_auth(),
            timeout=10,
            verify=ELASTIC_VERIFY_SSL,
        )
        data = resp.json()
        return {
            "available": resp.status_code == 200,
            "status": data.get("status", "unknown"),
            "cluster": data.get("cluster_name", ""),
        }
    except Exception as exc:
        return {"available": False, "reason": str(exc)}


# ---------------------------------------------------------------------------
# LLM summary builder
# ---------------------------------------------------------------------------


def build_elastic_summary(lines: List[Dict], label: str = "") -> str:
    """Convert Elasticsearch log lines into a concise block for LLM injection."""
    if not lines:
        return ""

    seen: set = set()
    blocks: List[str] = []
    header = (
        f"Elasticsearch logs ({label})  [{len(lines)} lines]:" if label else f"Elasticsearch logs [{len(lines)} lines]:"
    )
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
    """Fetch ES logs for a list of failing pod dicts."""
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
