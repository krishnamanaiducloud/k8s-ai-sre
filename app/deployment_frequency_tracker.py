"""Deployment frequency tracker — DORA metrics visualization.

Tracks deployment events over time and produces timeline data suitable
for bar charts, sparklines, and DORA frequency scoring.
"""

import json
import logging
import threading
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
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
    deploys = _kube_json("get deployments --all-namespaces -o json")
    rs_data = _kube_json("get replicasets --all-namespaces -o json")

    if not deploys:
        return {"timeline": [], "summary": {}}

    now = datetime.now(timezone.utc)
    daily_counts = Counter()
    ns_counts = Counter()
    recent_deploys = []

    # Use ReplicaSet creation times as deployment events
    if rs_data:
        for rs in rs_data.get("items", []):
            meta = rs.get("metadata", {})
            ns = meta.get("namespace", "")
            created = meta.get("creationTimestamp", "")
            owners = meta.get("ownerReferences", [])
            revision = meta.get("annotations", {}).get("deployment.kubernetes.io/revision", "")

            if not owners or owners[0].get("kind") != "Deployment":
                continue

            deploy_name = owners[0].get("name", "")

            if created:
                try:
                    ct = datetime.fromisoformat(created.replace("Z", "+00:00"))
                    age_days = (now - ct).days
                    if age_days <= 30:
                        day_key = ct.strftime("%Y-%m-%d")
                        daily_counts[day_key] += 1
                        ns_counts[ns] += 1
                        if age_days <= 7:
                            recent_deploys.append(
                                {
                                    "namespace": ns,
                                    "deployment": deploy_name,
                                    "revision": revision,
                                    "timestamp": created,
                                    "age_hours": round((now - ct).total_seconds() / 3600, 1),
                                }
                            )
                except (ValueError, TypeError):
                    pass

    # Build timeline (last 30 days)
    timeline = []
    for i in range(30):
        day = (now - timedelta(days=29 - i)).strftime("%Y-%m-%d")
        timeline.append({"date": day, "deployments": daily_counts.get(day, 0)})

    # DORA frequency classification
    total_30d = sum(daily_counts.values())
    if total_30d >= 30:
        dora_level = "elite"
    elif total_30d >= 7:
        dora_level = "high"
    elif total_30d >= 1:
        dora_level = "medium"
    else:
        dora_level = "low"

    # Bar chart: top deploying namespaces
    ns_chart = [{"namespace": ns, "count": c} for ns, c in ns_counts.most_common(10)]

    recent_deploys.sort(key=lambda d: d.get("timestamp", ""), reverse=True)

    result = {
        "timeline": timeline,
        "chart_type": "bar",
        "ns_breakdown": ns_chart,
        "recent_deployments": recent_deploys[:30],
        "dora": {
            "frequency_level": dora_level,
            "deploys_30d": total_30d,
            "deploys_7d": sum(1 for d in recent_deploys if d.get("age_hours", 999) <= 168),
            "daily_avg": round(total_30d / 30, 1),
        },
        "summary": {
            "total_30d": total_30d,
            "peak_day": max(timeline, key=lambda t: t["deployments"])["date"] if timeline else "",
            "peak_count": max(t["deployments"] for t in timeline) if timeline else 0,
            "active_namespaces": len(ns_counts),
            "dora_level": dora_level,
        },
        "analyzed_at": now.isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_timeline() -> List[Dict]:
    with _lock:
        return _last.get("timeline", []) if _last else []


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
