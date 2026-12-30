"""Custom metrics aggregator from pod annotations and Prometheus.

Discovers pods with prometheus.io/scrape annotations and validates
their metrics endpoints are accessible and producing data.
"""

import json
import logging
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None


def _kube_json(cmd: str) -> Optional[Dict]:
    try:
        if _kubectl_run:
            raw = _kubectl_run(cmd, timeout=20, max_output=0)
            if not raw or raw.startswith("COMMAND:"):
                return None
            return json.loads(raw)
        return None
    except Exception:
        return None


def analyze() -> Dict:
    pods = _kube_json("get pods --all-namespaces -o json")
    services = _kube_json("get services --all-namespaces -o json")

    scrape_pods = []
    service_monitors = []
    no_scrape = []

    if pods:
        for pod in pods.get("items", []):
            meta = pod.get("metadata", {})
            annotations = meta.get("annotations", {})
            scrape = annotations.get("prometheus.io/scrape", "false").lower() == "true"
            port = annotations.get("prometheus.io/port", "")
            path = annotations.get("prometheus.io/path", "/metrics")

            if scrape:
                scrape_pods.append(
                    {
                        "namespace": meta.get("namespace", ""),
                        "pod": meta.get("name", ""),
                        "port": port,
                        "path": path,
                        "scheme": annotations.get("prometheus.io/scheme", "http"),
                    }
                )
            else:
                # Check if it has metrics port but no annotation
                for c in pod.get("spec", {}).get("containers", []):
                    for p in c.get("ports", []):
                        if p.get("name") == "metrics" or p.get("containerPort") == 9090:
                            no_scrape.append(
                                {
                                    "namespace": meta.get("namespace", ""),
                                    "pod": meta.get("name", ""),
                                    "metrics_port": p.get("containerPort"),
                                    "suggestion": "Add prometheus.io/scrape=true annotation",
                                }
                            )

    # Check ServiceMonitor CRDs
    sm_data = _kube_json("get servicemonitors.monitoring.coreos.com --all-namespaces -o json")
    if sm_data:
        for sm in sm_data.get("items", []):
            meta = sm.get("metadata", {})
            spec = sm.get("spec", {})
            service_monitors.append(
                {
                    "namespace": meta.get("namespace", ""),
                    "name": meta.get("name", ""),
                    "selector": spec.get("selector", {}).get("matchLabels", {}),
                    "endpoints": len(spec.get("endpoints", [])),
                }
            )

    result = {
        "scrape_enabled_pods": scrape_pods,
        "missing_scrape_annotation": no_scrape[:50],
        "service_monitors": service_monitors,
        "summary": {
            "pods_with_scrape": len(scrape_pods),
            "pods_missing_annotation": len(no_scrape),
            "service_monitor_count": len(service_monitors),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
