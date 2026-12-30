"""
Executive Dashboard — HTML/PDF export.

Cluster risk score, top 10 risks, trend over time, remediation velocity.
Per-team/namespace ownership breakdown.
"""

import logging
import threading
from datetime import datetime, timezone
from html import escape
from typing import Any, Dict, List, Optional

import evidence_scoring
import executive_scoring

log = logging.getLogger(__name__)

_lock = threading.Lock()
_trend_history: List[Dict] = []
_MAX_TREND = 30  # keep last 30 snapshots


def _pod_issue(pod: Dict[str, Any]) -> str:
    """Return the most useful issue/status label for a pod."""
    status = pod.get("status") or {}
    for cs in status.get("containerStatuses") or []:
        state = cs.get("state") or {}
        waiting = state.get("waiting") or {}
        terminated = state.get("terminated") or {}
        last_term = (cs.get("lastState") or {}).get("terminated") or {}
        reason = waiting.get("reason") or terminated.get("reason") or last_term.get("reason")
        if reason:
            return str(reason)
    return str(status.get("phase") or "Unknown")


def _merge_live_cluster_snapshot(report: Dict[str, Any]) -> None:
    """Populate executive summary from live kubectl data when feature scans have not run."""
    try:
        import kubectl_tool
    except Exception:
        return

    stats = report.setdefault("summary_stats", {})

    try:
        pod_data = kubectl_tool.run_json(["get", "pods", "-A"], timeout=20) or {}
        pods = pod_data.get("items") or []
        if pods:
            if not stats.get("pods"):
                stats["pods"] = len(pods)
            ns_map: Dict[str, Dict[str, int]] = {}
            incidents = crashloops = oomkilled = 0
            for pod in pods:
                meta = pod.get("metadata") or {}
                ns = meta.get("namespace") or "unknown"
                ns_map.setdefault(ns, {"incidents": 0, "crashloops": 0, "oomkilled": 0})
                issue = _pod_issue(pod)
                phase = str((pod.get("status") or {}).get("phase") or "")
                if issue == "CrashLoopBackOff":
                    crashloops += 1
                    incidents += 1
                    ns_map[ns]["crashloops"] += 1
                    ns_map[ns]["incidents"] += 1
                elif issue == "OOMKilled":
                    oomkilled += 1
                    incidents += 1
                    ns_map[ns]["oomkilled"] += 1
                    ns_map[ns]["incidents"] += 1
                elif phase not in {"Running", "Succeeded"}:
                    incidents += 1
                    ns_map[ns]["incidents"] += 1

            if not stats.get("incidents"):
                stats["incidents"] = incidents
            if not stats.get("crashloops"):
                stats["crashloops"] = crashloops
            if not stats.get("oomkilled"):
                stats["oomkilled"] = oomkilled
            if not report.get("by_namespace"):
                report["by_namespace"] = dict(sorted(ns_map.items()))
    except Exception:
        pass

    try:
        node_data = kubectl_tool.run_json(["get", "nodes"], timeout=15) or {}
        nodes = node_data.get("items") or []
        if nodes:
            not_ready = 0
            for node in nodes:
                conditions = (node.get("status") or {}).get("conditions") or []
                ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in conditions)
                if not ready:
                    not_ready += 1
            if not stats.get("nodes"):
                stats["nodes"] = len(nodes)
            stats["nodes_not_ready"] = not_ready
    except Exception:
        pass

    try:
        top = kubectl_tool.run_text(["top", "nodes", "--no-headers"], timeout=10)
        cpu_vals: List[float] = []
        mem_vals: List[float] = []
        for line in top.splitlines():
            parts = line.split()
            if len(parts) >= 5:
                try:
                    cpu_vals.append(float(parts[2].rstrip("%")))
                    mem_vals.append(float(parts[4].rstrip("%")))
                except ValueError:
                    continue
        if cpu_vals and not stats.get("cpu_used_pct"):
            stats["cpu_used_pct"] = round(sum(cpu_vals) / len(cpu_vals), 1)
        if mem_vals and not stats.get("mem_used_pct"):
            stats["mem_used_pct"] = round(sum(mem_vals) / len(mem_vals), 1)
    except Exception:
        pass


def generate_report() -> Dict:
    """Generate a comprehensive executive report from all modules."""
    try:
        return evidence_scoring.build_report()
    except Exception as exc:
        log.exception("executive report generation failed")
        return evidence_scoring.build_error_report(exc)


def _generate_legacy_report() -> Dict:
    """Previous in-memory executive report implementation kept for compatibility tests."""
    now = datetime.now(timezone.utc).isoformat()
    report = {
        "ts": now,
        "cluster_risk_score": 0,
        "risk_level": "low",
        "top_risks": [],
        "by_namespace": {},
        "remediation_velocity": {},
        "trend": [],
        "summary_stats": {},
    }

    # Collect from incident_runbook
    try:
        import incident_runbook

        ir = incident_runbook.get_summary()
        if ir.get("scanned"):
            report["summary_stats"]["incidents"] = ir.get("total_incidents", 0)
            report["summary_stats"]["crashloops"] = ir.get("crashloop_count", 0)
            report["summary_stats"]["oomkilled"] = ir.get("oomkilled_count", 0)
    except Exception:
        pass

    # Collect from capacity_forecast
    try:
        import capacity_forecast

        cf = capacity_forecast.get_summary()
        if cf.get("scanned"):
            report["summary_stats"]["cpu_used_pct"] = cf.get("cpu_used_pct", 0)
            report["summary_stats"]["mem_used_pct"] = cf.get("mem_used_pct", 0)
            report["summary_stats"]["hpa_at_max"] = cf.get("hpa_at_max", 0)
    except Exception:
        pass

    # Collect from gitops_reconcile
    try:
        import gitops_reconcile

        gr = gitops_reconcile.get_summary()
        if gr.get("scanned"):
            report["summary_stats"]["shadows"] = gr.get("shadow_count", 0)
            report["summary_stats"]["failed_applies"] = gr.get("failed_count", 0)
    except Exception:
        pass

    # Collect from supply_chain
    try:
        import supply_chain

        sc = supply_chain.get_summary()
        if sc.get("scanned"):
            report["summary_stats"]["unsigned_images"] = sc.get("unsigned_count", 0)
            report["summary_stats"]["eol_images"] = sc.get("eol_count", 0)
    except Exception:
        pass

    # Collect from compliance
    try:
        import compliance as _comp

        if hasattr(_comp, "get_summary"):
            cs = _comp.get_summary()
            report["summary_stats"]["compliance_failures"] = cs.get("total_failures", 0)
    except Exception:
        pass

    # Collect from RBAC
    try:
        import rbac_analyzer

        rs = rbac_analyzer.get_summary()
        if rs.get("scanned"):
            report["summary_stats"]["rbac_identities"] = rs.get("identity_count", 0)
            report["summary_stats"]["rbac_overprivileged"] = rs.get("overprivileged", 0)
            report["summary_stats"]["rbac_critical"] = rs.get("critical", 0)
            report["summary_stats"]["rbac_dormant_sas"] = rs.get("dormant_sa_count", 0)
    except Exception:
        pass

    # Collect from drift
    try:
        import drift_detector

        ds = drift_detector.get_summary()
        if ds.get("scanned"):
            report["summary_stats"]["drift_total"] = ds.get("total_drifts", 0)
            report["summary_stats"]["drift_new"] = ds.get("new_drifts", 0)
    except Exception:
        pass

    # Collect from capacity
    try:
        import capacity_forecast

        cs2 = capacity_forecast.get_summary()
        if cs2.get("scanned"):
            report["summary_stats"]["nodes"] = cs2.get("node_count", 0)
            report["summary_stats"]["pods"] = cs2.get("pod_count", 0)
            report["summary_stats"]["hpa_at_max"] = cs2.get("hpa_at_max", 0)
            report["summary_stats"]["quota_warnings"] = cs2.get("quota_warnings", 0)
    except Exception:
        pass

    # Collect from policy engine
    try:
        import policy_engine

        ps = policy_engine.get_summary()
        if ps.get("scanned"):
            report["summary_stats"]["policy_violations"] = ps.get("total_violations", 0)
            report["summary_stats"]["policy_coverage"] = ps.get("coverage_pct", 0)
    except Exception:
        pass

    # Collect from network policy
    try:
        import network_policy

        ns = network_policy.get_summary()
        if ns.get("scanned"):
            report["summary_stats"]["netpol_unprotected"] = ns.get("unprotected_count", 0)
    except Exception:
        pass

    # Collect from multi-cluster
    try:
        import multi_cluster

        ms = multi_cluster.get_summary()
        if ms.get("scanned"):
            report["summary_stats"]["cluster_count"] = ms.get("cluster_count", 0)
            report["summary_stats"]["fleet_risk"] = ms.get("avg_risk_score", 0)
    except Exception:
        pass

    # Collect from service mesh
    try:
        import service_mesh

        sm = service_mesh.get_summary()
        if sm.get("scanned"):
            report["summary_stats"]["mesh_type"] = sm.get("mesh_type", "none")
            report["summary_stats"]["sidecar_coverage"] = sm.get("injection_pct", 0)
    except Exception:
        pass

    _merge_live_cluster_snapshot(report)

    # Compute executive scoring from stats. Keep this centralized so the UI,
    # export, and LLM summary all report the same labels and explanations.
    stats = report["summary_stats"]
    with _lock:
        previous_snapshot = _trend_history[-1] if _trend_history else None
    scored = executive_scoring.buildExecutiveScoring(stats, previous_snapshot, now)
    report["domain_scores"] = scored["domain_scores"]
    report["composite"] = scored["composite"]
    report["composite_score"] = scored["composite"]["score"]
    report["composite_status"] = scored["composite"]["status"]
    report["cluster_risk_score"] = scored["risk"]["score"]
    report["risk_level"] = scored["risk"]["level"]
    report["risk"] = scored["risk"]
    report["top_risks"] = scored["top_risks"]
    report["score_explanations"] = scored["score_explanations"]
    report["executive_diagnosis"] = scored["executive_diagnosis"]
    report["capacity_rca"] = scored["capacity_rca"]
    report["trend_explanation"] = scored["trend_explanation"]

    # Namespace breakdown (from incident data)
    try:
        import incident_runbook

        ir_data = incident_runbook.get_last_analysis()
        if ir_data:
            ns_map = {}
            for inc_list in ["crashloops", "oomkilled", "evictions"]:
                for inc in ir_data.get(inc_list, []):
                    ns = inc.get("namespace", "unknown")
                    if ns not in ns_map:
                        ns_map[ns] = {"incidents": 0, "crashloops": 0, "oomkilled": 0}
                    ns_map[ns]["incidents"] += 1
                    if inc.get("pattern") == "CrashLoopBackOff":
                        ns_map[ns]["crashloops"] += 1
                    elif inc.get("pattern") == "OOMKilled":
                        ns_map[ns]["oomkilled"] += 1
            if ns_map:
                merged = report.get("by_namespace") or {}
                for ns, values in ns_map.items():
                    current = merged.setdefault(ns, {"incidents": 0, "crashloops": 0, "oomkilled": 0})
                    current["incidents"] = max(current.get("incidents", 0), values.get("incidents", 0))
                    current["crashloops"] = max(current.get("crashloops", 0), values.get("crashloops", 0))
                    current["oomkilled"] = max(current.get("oomkilled", 0), values.get("oomkilled", 0))
                report["by_namespace"] = merged
    except Exception:
        pass

    # Track trend with full metrics so future snapshots can explain changes.
    with _lock:
        _trend_history.append(scored["trend_snapshot"])
        if len(_trend_history) > _MAX_TREND:
            _trend_history.pop(0)
        report["trend"] = list(_trend_history)

    return report


def export_html(report: Optional[Dict] = None) -> str:
    """Export executive report as HTML."""
    if not report:
        report = generate_report()

    stats = report.get("summary_stats", {})
    score = report.get("cluster_risk_score", 0)
    level = report.get("risk_level", "low")
    color = {"critical": "#ef4444", "high": "#f97316", "medium": "#eab308", "low": "#22c55e"}.get(level, "#94a3b8")
    diagnosis = report.get("executive_diagnosis") or {}
    composite = report.get("composite") or {}

    top_risks_rows = ""
    for r in report.get("top_risks", []):
        top_risks_rows += (
            "<tr>"
            f"<td>{escape(str(r.get('category', '')))}</td>"
            f"<td>{escape(str(r.get('count', '')))}</td>"
            f"<td>{escape(str(r.get('impact_score', r.get('impact', 0))))}</td>"
            f"<td>{escape(str(r.get('severity', '')))}</td>"
            f"<td>{escape(str(r.get('evidence', '')))}</td>"
            f"<td>{escape(str(r.get('recommended_action', '')))}</td>"
            "</tr>"
        )

    ns_rows = ""
    for ns, data in report.get("by_namespace", {}).items():
        ns_rows += (
            f"<tr><td>{escape(str(ns))}</td>"
            f"<td>{escape(str(data.get('incidents', 0)))}</td>"
            f"<td>{escape(str(data.get('crashloops', 0)))}</td>"
            f"<td>{escape(str(data.get('oomkilled', 0)))}</td></tr>"
        )

    diagnosis_rows = "".join(f"<li>{escape(str(line))}</li>" for line in diagnosis.get("lines", []))
    action = escape(str(diagnosis.get("immediate_action", "")))

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>K8s SRE Executive Report — {report["ts"][:10]}</title>
<style>
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; }}
.header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 24px; }}
h1 {{ font-size: 24px; margin: 0; }}
.score-ring {{ width: 120px; height: 120px; border-radius: 50%; border: 8px solid {color}; display: flex; align-items: center; justify-content: center; flex-direction: column; }}
.score-val {{ font-size: 36px; font-weight: bold; color: {color}; }}
.score-label {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; }}
.grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }}
.card {{ background: #1e293b; border-radius: 8px; padding: 16px; border: 1px solid #334155; }}
.card-label {{ font-size: 12px; color: #94a3b8; }}
.card-val {{ font-size: 24px; font-weight: bold; margin-top: 4px; }}
table {{ width: 100%; border-collapse: collapse; }}
th {{ text-align: left; padding: 8px; border-bottom: 1px solid #334155; color: #94a3b8; font-size: 12px; }}
td {{ padding: 8px; border-bottom: 1px solid #1e293b; font-size: 13px; }}
.section {{ margin-bottom: 24px; }}
.section h2 {{ font-size: 16px; color: #94a3b8; margin-bottom: 8px; border-bottom: 1px solid #334155; padding-bottom: 4px; }}
.timestamp {{ font-size: 11px; color: #64748b; }}
@media print {{ body {{ background: white; color: #1e293b; }} .card {{ border: 1px solid #ddd; }} }}
</style>
</head>
<body>
<div class="header">
  <div><h1>K8s SRE Executive Report</h1><div class="timestamp">Generated: {report["ts"][:19]}</div></div>
  <div class="score-ring"><div class="score-val">{score}</div><div class="score-label">{level}</div></div>
</div>

<div class="grid">
  <div class="card"><div class="card-label">Composite Score</div><div class="card-val" style="color:#e2e8f0">{composite.get("score", report.get("composite_score", 0))}</div><div class="card-label">{escape(str(composite.get("status", report.get("composite_status", ""))))}</div></div>
  <div class="card"><div class="card-label">Incidents</div><div class="card-val" style="color:#ef4444">{stats.get("incidents", 0)}</div></div>
  <div class="card"><div class="card-label">CrashLoops</div><div class="card-val" style="color:#ef4444">{stats.get("crashloops", 0)}</div></div>
  <div class="card"><div class="card-label">OOMKilled</div><div class="card-val" style="color:#a855f7">{stats.get("oomkilled", 0)}</div></div>
  <div class="card"><div class="card-label">Shadow Deploys</div><div class="card-val" style="color:#f97316">{stats.get("shadows", 0)}</div></div>
  <div class="card"><div class="card-label">Failed Applies</div><div class="card-val" style="color:#ef4444">{stats.get("failed_applies", 0)}</div></div>
  <div class="card"><div class="card-label">Unsigned Images</div><div class="card-val" style="color:#eab308">{stats.get("unsigned_images", 0)}</div></div>
  <div class="card"><div class="card-label">EOL Images</div><div class="card-val" style="color:#f97316">{stats.get("eol_images", 0)}</div></div>
  <div class="card"><div class="card-label">CPU Used</div><div class="card-val" style="color:#3b82f6">{stats.get("cpu_used_pct", 0)}%</div></div>
  <div class="card"><div class="card-label">Mem Used</div><div class="card-val" style="color:#8b5cf6">{stats.get("mem_used_pct", 0)}%</div></div>
</div>

<div class="section"><h2>Executive Diagnosis</h2>
<ul>{diagnosis_rows if diagnosis_rows else "<li>No diagnosis available.</li>"}</ul>
<p><strong>Immediate action:</strong> {action}</p>
</div>

<div class="section"><h2>Top 10 Risks</h2>
<table><thead><tr><th>Category</th><th>Count / Value</th><th>Impact Score</th><th>Severity</th><th>Evidence</th><th>Recommended Action</th></tr></thead>
<tbody>{top_risks_rows if top_risks_rows else '<tr><td colspan="6" style="text-align:center;color:#64748b">No risks detected</td></tr>'}</tbody></table>
</div>

<div class="section"><h2>Per-Namespace Breakdown</h2>
<table><thead><tr><th>Namespace</th><th>Incidents</th><th>CrashLoops</th><th>OOMKilled</th></tr></thead>
<tbody>{ns_rows if ns_rows else '<tr><td colspan="4" style="text-align:center;color:#64748b">No namespace data</td></tr>'}</tbody></table>
</div>

<div class="section"><h2>Risk Score History</h2>
<p style="font-size:12px;color:#64748b;margin-top:-4px;">Each bar is the aggregate executive risk score from one report refresh. Taller bars mean more operational, security, or compliance risk.</p>
<div id="trend-chart" style="height:80px;display:flex;align-items:flex-end;gap:4px;">
{_build_trend_bars(report.get("trend", [])[-20:], color)}
</div>
</div>

<div class="timestamp">Report generated by K8s AI SRE Platform</div>
</body>
</html>"""
    return html


def _build_trend_bars(trend: List[Dict], color: str) -> str:
    bars = []
    for t in trend:
        ts = t.get("ts", "")[:10]
        try:
            risk_score = int(t.get("risk_score") or 0)
        except (TypeError, ValueError):
            risk_score = 0
        score = max(risk_score, 2)
        bars.append(
            '<div style="width:20px;background:'
            + color
            + ";height:"
            + str(score)
            + '%;border-radius:2px 2px 0 0;" title="'
            + ts
            + ": "
            + str(risk_score)
            + '"></div>'
        )
    return "".join(bars)


def get_trend() -> List[Dict]:
    try:
        return evidence_scoring.get_trend()
    except Exception:
        log.exception("executive trend lookup failed")
        return []


def build_llm_summary() -> str:
    report = generate_report()
    stats = report.get("summary_stats", {})
    lines = [
        f"EXECUTIVE DASHBOARD — {report['ts'][:16]}",
        f"Cluster Risk Score: {report['cluster_risk_score']}/100 ({report['risk_level']})",
        f"Composite Score: {report.get('composite_score', 0)}/100 ({report.get('composite_status', 'unknown')})",
        "",
    ]
    diagnosis = report.get("executive_diagnosis") or {}
    if diagnosis.get("lines"):
        lines.append("EXECUTIVE DIAGNOSIS:")
        for line in diagnosis.get("lines", []):
            lines.append(f"  {line}")
        if diagnosis.get("immediate_action"):
            lines.append(f"  Immediate action: {diagnosis['immediate_action']}")
        lines.append("")
    for key, val in stats.items():
        lines.append(f"  {key}: {val}")
    if report.get("top_risks"):
        lines.append("\nTOP RISKS:")
        for r in report["top_risks"][:5]:
            lines.append(
                f"  {r.get('category')}: count={r.get('count')} "
                f"impact={r.get('impact_score', r.get('impact'))} severity={r.get('severity')}"
            )
    return "\n".join(lines)
