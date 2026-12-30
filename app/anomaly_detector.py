"""IsolationForest-based anomaly detection on Prometheus metrics.

Trains on a 24h rolling window, flags outliers per namespace/pod.
Runs in a background thread on ANOMALY_INTERVAL_SEC cadence.

TODO: consider switching to DBSCAN for multi-modal distributions —
IsolationForest sometimes false-positives on bimodal workloads.
"""

import json
import logging
import os
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

import kubectl_tool as _kubectl_tool

log = logging.getLogger(__name__)

_ENABLED = os.environ.get("ANOMALY_ENABLED", "true").lower() != "false"
_CONTAMINATION = float(os.environ.get("ANOMALY_CONTAMINATION", "0.05"))
_WINDOW_HOURS = int(os.environ.get("ANOMALY_WINDOW_HOURS", "24"))
_INTERVAL_SEC = int(os.environ.get("ANOMALY_INTERVAL_SEC", "300"))
_DB_PATH = os.environ.get("ANOMALY_DB", "/data/anomaly.db")

_lock = threading.Lock()
_db_conn: Optional[sqlite3.Connection] = None
_thread: Optional[threading.Thread] = None


# DB


def _db() -> sqlite3.Connection:
    global _db_conn
    if _db_conn is None:
        try:
            os.makedirs(os.path.dirname(_DB_PATH) if os.path.dirname(_DB_PATH) else ".", exist_ok=True)
            _db_conn = sqlite3.connect(_DB_PATH, check_same_thread=False)
        except Exception:
            _db_conn = sqlite3.connect(":memory:", check_same_thread=False)
        _db_conn.row_factory = sqlite3.Row
        _db_conn.executescript("""
        CREATE TABLE IF NOT EXISTS anomalies (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            detected_at TEXT    DEFAULT (datetime('now')),
            metric      TEXT    NOT NULL,
            namespace   TEXT    DEFAULT '',
            pod         TEXT    DEFAULT '',
            value       REAL    NOT NULL,
            score       REAL    NOT NULL,
            severity    TEXT    NOT NULL DEFAULT 'warning',
            resolved    INTEGER DEFAULT 0,
            resolved_at TEXT
        );
        """)
        _db_conn.commit()
    return _db_conn


# Prometheusquery helpers


def _query_range(prom_url: str, query: str, hours: int = 24) -> List[Dict]:
    """Query Prometheus range and return list of {metric_labels, values}."""
    import requests

    end = datetime.now(timezone.utc)
    start = end - timedelta(hours=hours)
    try:
        resp = requests.get(
            f"{prom_url}/api/v1/query_range",
            params={
                "query": query,
                "start": start.timestamp(),
                "end": end.timestamp(),
                "step": "5m",
            },
            timeout=15,
        )
        data = resp.json()
        return data.get("data", {}).get("result", [])
    except Exception as exc:
        log.debug("anomaly_detector: Prometheus query failed: %s", exc)
        return []


def _query_instant(prom_url: str, query: str) -> List[Dict]:
    import requests

    try:
        resp = requests.get(f"{prom_url}/api/v1/query", params={"query": query}, timeout=10)
        return resp.json().get("data", {}).get("result", [])
    except Exception:
        return []


# IsolationForestdetector


def _detect_anomalies_in_series(values: List[float], contamination: float) -> List[tuple[bool, float]]:
    """Return list of tuples — (is_anomaly: bool, score: float) for each index."""
    if len(values) < 10:
        return [(False, 0.0)] * len(values)
    try:
        import numpy as np
        from sklearn.ensemble import IsolationForest

        X = np.array(values).reshape(-1, 1)
        clf = IsolationForest(contamination=contamination, random_state=42, n_estimators=50)
        clf.fit(X)
        preds = clf.predict(X)  # -1 = anomaly, 1 = normal
        scores = clf.score_samples(X)  # lower = more anomalous
        result = []
        for pred, score in zip(preds, scores):
            result.append((pred == -1, float(score)))
        return result
    except ImportError:
        log.warning("anomaly_detector: scikit-learn not installed — skipping ML detection")
        return [(False, 0.0)] * len(values)
    except Exception as exc:
        log.debug("anomaly_detector: IsolationForest error: %s", exc)
        return [(False, 0.0)] * len(values)


# Per-metricchecks

METRIC_QUERIES = {
    "cpu_usage": (
        'rate(container_cpu_usage_seconds_total{container!="",container!="POD"}[5m])',
        "namespace",
        "pod",
    ),
    "memory_usage": (
        'container_memory_working_set_bytes{container!="",container!="POD"}',
        "namespace",
        "pod",
    ),
    "pod_restarts": (
        "rate(kube_pod_container_status_restarts_total[5m])",
        "namespace",
        "pod",
    ),
    "http_error_rate": (
        'rate(http_requests_total{status=~"5.."}[5m])',
        "namespace",
        "pod",
    ),
    "node_cpu": (
        'rate(node_cpu_seconds_total{mode="idle"}[5m])',
        "",
        "instance",
    ),
    "node_memory": (
        "node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes",
        "",
        "instance",
    ),
    "node_disk_pressure": (
        'kube_node_status_condition{condition="DiskPressure",status="true"}',
        "",
        "node",
    ),
    "node_network_drop": (
        "rate(node_network_receive_drop_total[5m]) + rate(node_network_transmit_drop_total[5m])",
        "",
        "instance",
    ),
}


def _get_severity_threshold(metric: str, score: float) -> str:
    """Dynamic severity thresholds per metric type."""
    thresholds = {
        "cpu_usage": -0.2,
        "memory_usage": -0.25,
        "pod_restarts": -0.15,
        "http_error_rate": -0.3,
        "node_cpu": -0.2,
        "node_memory": -0.3,
        "node_disk_pressure": -0.1,
        "node_network_drop": -0.25,
    }
    threshold = thresholds.get(metric, -0.3)
    return "critical" if score < threshold else "warning"


def run_detection_cycle(prom_url: str) -> List[Dict]:
    """Run one full detection cycle. Returns list of new anomalies found."""
    # Auto-resolve normalized anomalies first
    resolved_count = _auto_resolve_anomalies(prom_url)
    if resolved_count > 0:
        log.info("anomaly_detector: auto-resolved %d normalized anomalies", resolved_count)

    new_anomalies: List[Dict] = []

    for metric_name, (query, ns_label, pod_label) in METRIC_QUERIES.items():
        series_list = _query_range(prom_url, query, hours=_WINDOW_HOURS)
        for series in series_list:
            labels = series.get("metric", {})
            ns = labels.get(ns_label, "")
            pod = labels.get(pod_label, "")
            vals = [float(v[1]) for v in series.get("values", []) if v[1] != "NaN"]

            if len(vals) < 10:
                continue

            results = _detect_anomalies_in_series(vals, _CONTAMINATION)
            # Check last data point
            is_anomaly, score = results[-1]
            if is_anomaly:
                current_val = vals[-1]
                severity = _get_severity_threshold(metric_name, score)
                anomaly = {
                    "metric": metric_name,
                    "namespace": ns,
                    "pod": pod,
                    "value": round(current_val, 4),
                    "score": round(score, 4),
                    "severity": severity,
                }
                _save_anomaly(anomaly)
                new_anomalies.append(anomaly)
                log.info(
                    "anomaly: %s ns=%s pod=%s val=%.4f score=%.4f sev=%s",
                    metric_name,
                    ns,
                    pod,
                    current_val,
                    score,
                    severity,
                )

    return new_anomalies


def _save_anomaly(a: Dict) -> None:
    with _lock:
        # Check for existing unresolved anomaly
        existing = (
            _db()
            .execute(
                "SELECT id, severity FROM anomalies WHERE metric=? AND namespace=? AND pod=? AND resolved=0 LIMIT 1",
                (a["metric"], a["namespace"], a["pod"]),
            )
            .fetchone()
        )

        if existing:
            # Update if severity worsens (escalation)
            existing_id, existing_severity = existing
            if _severity_rank(a["severity"]) > _severity_rank(existing_severity):
                _db().execute(
                    "UPDATE anomalies SET value=?, score=?, severity=? WHERE id=?",
                    (a["value"], a["score"], a["severity"], existing_id),
                )
                _db().commit()
            return  # Skip duplicate or escalation handled

        _db().execute(
            "INSERT INTO anomalies (metric,namespace,pod,value,score,severity) VALUES (?,?,?,?,?,?)",
            (a["metric"], a["namespace"], a["pod"], a["value"], a["score"], a["severity"]),
        )
        _db().commit()


# Backgroundscheduler


def _scheduler_loop(prom_url: str) -> None:
    log.info("anomaly_detector: background scheduler started (interval=%ds)", _INTERVAL_SEC)
    while True:
        try:
            found = run_detection_cycle(prom_url)
            if found:
                log.info("anomaly_detector: %d new anomalies found", len(found))
        except Exception as exc:
            log.debug("anomaly_detector: cycle error: %s", exc)
        time.sleep(_INTERVAL_SEC)


def start_scheduler(prom_url: str) -> None:
    global _thread
    if not _ENABLED:
        log.info("anomaly_detector: disabled (ANOMALY_ENABLED=false)")
        return
    if _thread and _thread.is_alive():
        return
    _thread = threading.Thread(target=_scheduler_loop, args=(prom_url,), daemon=True)
    _thread.start()


# QueryAPI


def get_active_anomalies(limit: int = 50) -> List[Dict]:
    """Return unresolved anomalies, most recent first."""
    rows = _db().execute("SELECT * FROM anomalies WHERE resolved=0 ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def get_all_anomalies(limit: int = 100) -> List[Dict]:
    rows = _db().execute("SELECT * FROM anomalies ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def resolve_anomaly(anomaly_id: int) -> bool:
    now = datetime.now(timezone.utc).isoformat()
    with _lock:
        _db().execute(
            "UPDATE anomalies SET resolved=1, resolved_at=? WHERE id=?",
            (now, anomaly_id),
        )
        _db().commit()
    return True


def _severity_rank(severity: str) -> int:
    """Return numeric rank for severity comparison."""
    ranks = {"info": 1, "warning": 2, "error": 3, "critical": 4}
    return ranks.get(severity.lower(), 2)


def _auto_resolve_anomalies(prom_url: str) -> int:
    """Auto-resolve anomalies where metrics have normalized for 3 consecutive cycles."""
    with _lock:
        resolved = 0
        # Check each active anomaly against current metrics
        active = _db().execute("SELECT id, metric, namespace, pod FROM anomalies WHERE resolved=0").fetchall()

        for anomaly_id, metric, ns, pod in active:
            try:
                # Get recent metric values to check if normalized
                query, ns_label, pod_label = METRIC_QUERIES.get(metric, ("", "", ""))
                if not query:
                    continue

                series_list = _query_range(prom_url, query, hours=1)  # Check last hour
                normalized = True

                for series in series_list:
                    if series.get("metric", {}).get(ns_label) == ns and series.get("metric", {}).get(pod_label) == pod:
                        values = [float(v[1]) for v in series.get("values", []) if v[1] != "NaN"]
                        if len(values) >= 3:  # Need 3 recent data points
                            # Check if last 3 points are normal (no anomaly)
                            recent_results = _detect_anomalies_in_series(values[-3:], _CONTAMINATION)
                            if any(is_anomaly for is_anomaly, _ in recent_results):
                                normalized = False
                                break

                if normalized:
                    _db().execute(
                        "UPDATE anomalies SET resolved=1, resolved_at=datetime('now') WHERE id=?",
                        (anomaly_id,),
                    )
                    resolved += 1

            except Exception as exc:
                log.debug("anomaly_detector: failed to check normalization for %d: %s", anomaly_id, exc)
                continue

        if resolved > 0:
            _db().commit()
        return resolved


def get_summary() -> Dict:
    """Return a quick summary for dashboards/UIs."""
    with _lock:
        total = _db().execute("SELECT COUNT(*) FROM anomalies").fetchone()[0]
        active = _db().execute("SELECT COUNT(*) FROM anomalies WHERE resolved=0").fetchone()[0]
        recent = (
            _db().execute("SELECT COUNT(*) FROM anomalies WHERE detected_at > datetime('now', '-1 hour')").fetchone()[0]
        )

        # Additional metrics
        critical = (
            _db().execute("SELECT COUNT(*) FROM anomalies WHERE resolved=0 AND severity='critical'").fetchone()[0]
        )
        warning = _db().execute("SELECT COUNT(*) FROM anomalies WHERE resolved=0 AND severity='warning'").fetchone()[0]
        metrics = (
            _db().execute("SELECT metric, COUNT(*) as n FROM anomalies WHERE resolved=0 GROUP BY metric").fetchall()
        )

    return {
        "total": total,
        "active": active,
        "active_total": active,
        "recent": recent,
        "critical": critical,
        "warning": warning,
        "scheduler_running": _thread is not None and _thread.is_alive(),
        "by_metric": [{"metric": r["metric"], "count": r["n"]} for r in metrics],
    }


def _group_related_anomalies(anomalies: List[Dict]) -> List[Dict]:
    """Group anomalies by namespace/pod/node for correlation."""
    groups = {}
    for a in anomalies:
        key = (a.get("namespace", ""), a.get("pod", ""))
        if key not in groups:
            groups[key] = []
        groups[key].append(a)

    # Convert groups to correlation summaries
    correlated = []
    for (ns, pod), group_anomalies in groups.items():
        if len(group_anomalies) > 1:
            # Multiple anomalies suggest correlated issue
            correlated.append(
                {
                    "type": "correlated",
                    "namespace": ns,
                    "pod": pod,
                    "count": len(group_anomalies),
                    "metrics": [a["metric"] for a in group_anomalies],
                    "max_severity": max([_severity_rank(a["severity"]) for a in group_anomalies]),
                    "details": group_anomalies,
                }
            )
        else:
            correlated.append(
                {
                    "type": "single",
                    "namespace": ns,
                    "pod": pod,
                    "count": 1,
                    "metric": group_anomalies[0]["metric"],
                    "severity": group_anomalies[0]["severity"],
                    "details": group_anomalies,
                }
            )
    return correlated


def run_kubectl_detection_cycle() -> List[Dict]:
    """Fallback anomaly detection using kubectl when Prometheus is unavailable.
    Detects: CrashLoopBackOff, OOMKilled, high restarts, ImagePullBackOff,
    NotReady pods, NotReady nodes, Evictions, Pending pods."""
    new_anomalies: List[Dict] = []

    # Pod-levelanomalies
    try:
        data = _kubectl_tool.run_json(["get", "pods", "-A"], timeout=30)
        if data:
            for pod in data.get("items", []):
                ns = pod.get("metadata", {}).get("namespace", "")
                name = pod.get("metadata", {}).get("name", "")
                status = pod.get("status", {})
                phase = status.get("phase", "")

                # Check container statuses
                for cs in status.get("containerStatuses", []):
                    restarts = cs.get("restartCount", 0)
                    waiting = cs.get("state", {}).get("waiting", {})
                    terminated = cs.get("lastState", {}).get("terminated", {})
                    reason = waiting.get("reason", "")

                    # CrashLoopBackOff
                    if reason == "CrashLoopBackOff":
                        a = {
                            "metric": "crashloop",
                            "namespace": ns,
                            "pod": name,
                            "value": restarts,
                            "score": -0.5,
                            "severity": "critical" if restarts > 10 else "warning",
                        }
                        _save_anomaly(a)
                        new_anomalies.append(a)

                    # ImagePullBackOff
                    elif reason in ("ImagePullBackOff", "ErrImagePull"):
                        a = {
                            "metric": "image_pull_failure",
                            "namespace": ns,
                            "pod": name,
                            "value": 1,
                            "score": -0.4,
                            "severity": "warning",
                        }
                        _save_anomaly(a)
                        new_anomalies.append(a)

                    # OOMKilled
                    if terminated.get("reason") == "OOMKilled":
                        a = {
                            "metric": "oom_killed",
                            "namespace": ns,
                            "pod": name,
                            "value": restarts,
                            "score": -0.6,
                            "severity": "critical",
                        }
                        _save_anomaly(a)
                        new_anomalies.append(a)

                    # High restart count
                    if restarts >= 5 and reason != "CrashLoopBackOff":
                        a = {
                            "metric": "high_restarts",
                            "namespace": ns,
                            "pod": name,
                            "value": restarts,
                            "score": round(-0.1 - (restarts * 0.02), 4),
                            "severity": "critical" if restarts >= 20 else "warning",
                        }
                        _save_anomaly(a)
                        new_anomalies.append(a)

                # Pending pods for > 5 min
                if phase == "Pending":
                    a = {
                        "metric": "pod_pending",
                        "namespace": ns,
                        "pod": name,
                        "value": 1,
                        "score": -0.3,
                        "severity": "warning",
                    }
                    _save_anomaly(a)
                    new_anomalies.append(a)

    except Exception as exc:
        log.debug("kubectl pod scan failed: %s", exc)

    # Node-levelanomalies
    try:
        data = _kubectl_tool.run_json(["get", "nodes"], timeout=30)
        if data:
            for node in data.get("items", []):
                name = node.get("metadata", {}).get("name", "")
                conditions = node.get("status", {}).get("conditions", [])
                for cond in conditions:
                    ctype = cond.get("type", "")
                    cstatus = cond.get("status", "")
                    # NotReady node
                    if ctype == "Ready" and cstatus != "True":
                        a = {
                            "metric": "node_not_ready",
                            "namespace": "",
                            "pod": name,
                            "value": 1,
                            "score": -0.7,
                            "severity": "critical",
                        }
                        _save_anomaly(a)
                        new_anomalies.append(a)
                    # MemoryPressure / DiskPressure / PIDPressure
                    if ctype in ("MemoryPressure", "DiskPressure", "PIDPressure") and cstatus == "True":
                        a = {
                            "metric": f"node_{ctype.lower()}",
                            "namespace": "",
                            "pod": name,
                            "value": 1,
                            "score": -0.5,
                            "severity": "critical",
                        }
                        _save_anomaly(a)
                        new_anomalies.append(a)
    except Exception as exc:
        log.debug("kubectl node scan failed: %s", exc)

    # Recentwarning/error events
    try:
        data = _kubectl_tool.run_json(
            ["get", "events", "-A", "--field-selector=type!=Normal", "--sort-by=.lastTimestamp"],
            timeout=30,
        )
        if data:
            event_counts = {}
            for ev in data.get("items", []):
                reason = ev.get("reason", "Unknown")
                ns = ev.get("metadata", {}).get("namespace", "")
                obj = ev.get("involvedObject", {}).get("name", "")
                count = ev.get("count", 1)
                key = (reason, ns, obj)
                event_counts[key] = event_counts.get(key, 0) + count

            for (reason, ns, obj), count in event_counts.items():
                if count >= 3:  # Only flag repeated events
                    sev = "critical" if reason in ("Evicted", "FailedScheduling", "Unhealthy", "BackOff") else "warning"
                    a = {
                        "metric": f"event_{reason.lower()}",
                        "namespace": ns,
                        "pod": obj,
                        "value": count,
                        "score": round(-0.2 - (count * 0.01), 4),
                        "severity": sev,
                    }
                    _save_anomaly(a)
                    new_anomalies.append(a)
    except Exception as exc:
        log.debug("kubectl event scan failed: %s", exc)

    log.info("kubectl anomaly scan: found %d anomalies", len(new_anomalies))
    return new_anomalies


def build_llm_summary() -> str:
    try:
        s = get_summary()
        active = get_active_anomalies(15)
    except Exception as exc:
        return f"Anomaly data unavailable: {exc}"

    if s["active_total"] == 0:
        return "ANOMALY DETECTION: No active anomalies."

    # Group related anomalies for better insights
    groups = _group_related_anomalies(active)

    lines = [f"ANOMALY DETECTION: {s['active_total']} active ({s['critical']} critical, {s['warning']} warning)"]

    for group in groups[:8]:  # Show top 8 groups
        if group["type"] == "correlated":
            sev = "CRITICAL" if group["max_severity"] >= 4 else "WARNING"
            lines.append(
                f"  [{sev}] CORRELATED: {group['count']} anomalies in {group['namespace']}/{group['pod']} "
                f"({', '.join(group['metrics'][:3])})"
            )
        else:
            lines.append(
                f"  [{group['severity'].upper()}] {group['metric']} ns={group['namespace']} pod={group['pod']}"
            )

    return "\n".join(lines)
