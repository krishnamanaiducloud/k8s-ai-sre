"""
Deterministic executive scoring for the SRE dashboard.

The helpers in this module deliberately avoid UI concerns and external I/O so
they can be unit-tested with plain metric dictionaries.
"""

from __future__ import annotations

import math
from numbers import Number
from typing import Any, Dict, Iterable, List, Optional, Tuple


DOMAIN_ORDER = [
    "reliability",
    "security",
    "capacity",
    "compliance",
    "supply_chain",
    "operations",
]

DOMAIN_LABELS = {
    "reliability": "Reliability",
    "security": "Security",
    "capacity": "Capacity",
    "compliance": "Compliance",
    "supply_chain": "Supply Chain",
    "operations": "Operations",
}

DOMAIN_ICONS = {
    "reliability": "heart-pulse",
    "security": "shield",
    "capacity": "cpu",
    "compliance": "check-circle",
    "supply_chain": "package",
    "operations": "settings",
}

METRIC_ALIASES = {
    "incidents": ("incidents", "active_incidents", "total_incidents"),
    "crashloops": ("crashloops", "crashloop_count", "crash_loop_count"),
    "oomkilled": ("oomkilled", "oomkilled_count", "oom_killed"),
    "shadows": ("shadows", "shadow_deployments", "shadow_count"),
    "failed_applies": ("failed_applies", "failed_count"),
    "hpa_at_max": ("hpa_at_max", "hpas_at_max", "hpa_maxed"),
    "unsigned_images": ("unsigned_images", "unsigned_count"),
    "eol_images": ("eol_images", "eol_count", "deprecated_images"),
    "rbac_critical": ("rbac_critical", "critical_rbac", "rbac_critical_findings"),
    "rbac_overprivileged": ("rbac_overprivileged", "overprivileged", "overprivileged_accounts"),
    "policy_violations": ("policy_violations", "total_violations"),
    "compliance_failures": ("compliance_failures", "total_failures"),
    "netpol_unprotected": ("netpol_unprotected", "unprotected_namespaces", "unprotected_count"),
    "cpu_used_pct": ("cpu_used_pct", "cpu_utilization", "cpu_pct"),
    "mem_used_pct": ("mem_used_pct", "memory_utilization", "mem_pct"),
    "nodes": ("nodes", "node_count"),
    "nodes_not_ready": ("nodes_not_ready", "not_ready_nodes"),
    "drift_total": ("drift_total", "total_drifts"),
    "drift_new": ("drift_new", "new_drifts"),
    "quota_warnings": ("quota_warnings",),
    "disk_pressure": ("disk_pressure", "nodes_disk_pressure"),
    "memory_pressure": ("memory_pressure", "nodes_memory_pressure"),
    "pid_pressure": ("pid_pressure", "nodes_pid_pressure"),
}

TREND_METRICS = [
    ("incidents", "Active incidents", "reliability"),
    ("crashloops", "CrashLoops", "reliability"),
    ("oomkilled", "OOMKilled", "reliability"),
    ("shadows", "Shadow deployments", "operations"),
    ("failed_applies", "Failed applies", "operations"),
    ("hpa_at_max", "HPA at max", "capacity"),
    ("nodes_not_ready", "Nodes not ready", "capacity"),
    ("rbac_critical", "RBAC critical findings", "security"),
    ("rbac_overprivileged", "Overprivileged accounts", "security"),
    ("unsigned_images", "Unsigned images", "supply_chain"),
    ("eol_images", "EOL images", "supply_chain"),
    ("policy_violations", "Policy violations", "compliance"),
    ("compliance_failures", "Compliance failures", "compliance"),
    ("netpol_unprotected", "Unprotected namespaces", "security"),
    ("cpu_used_pct", "CPU utilization", "capacity"),
    ("mem_used_pct", "Memory utilization", "capacity"),
]


def _source(metrics: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not isinstance(metrics, dict):
        return {}
    nested = metrics.get("summary_stats")
    if isinstance(nested, dict):
        return nested
    return metrics


def _safe_number(value: Any, default: float = 0.0) -> float:
    if isinstance(value, bool):
        return default
    if isinstance(value, Number):
        number = float(value)
    else:
        try:
            number = float(str(value).strip().rstrip("%"))
        except (TypeError, ValueError):
            return default
    if not math.isfinite(number):
        return default
    return number


def _metric(metrics: Dict[str, Any], key: str, default: float = 0.0) -> float:
    data = _source(metrics)
    for alias in METRIC_ALIASES.get(key, (key,)):
        if alias in data and data.get(alias) is not None:
            return _safe_number(data.get(alias), default)
    return default


def _has_metric(snapshot: Optional[Dict[str, Any]], key: str) -> bool:
    if not isinstance(snapshot, dict):
        return False
    data = snapshot.get("metrics")
    if not isinstance(data, dict):
        data = snapshot.get("summary_stats")
    if not isinstance(data, dict):
        data = snapshot
    for alias in METRIC_ALIASES.get(key, (key,)):
        if alias in data and data.get(alias) is not None:
            return True
    return False


def _snapshot_metric(snapshot: Optional[Dict[str, Any]], key: str) -> Tuple[float, bool]:
    if not isinstance(snapshot, dict):
        return 0.0, False
    data = snapshot.get("metrics")
    if not isinstance(data, dict):
        data = snapshot.get("summary_stats")
    if not isinstance(data, dict):
        data = snapshot
    if not _has_metric({"metrics": data}, key):
        return 0.0, False
    return _metric(data, key), True


def normalize_metrics(metrics: Optional[Dict[str, Any]]) -> Dict[str, float]:
    """Return a numeric metrics dictionary with stable keys and safe defaults."""
    return {key: _metric(_source(metrics), key) for key in METRIC_ALIASES}


def _clamp(value: float, low: float = 0.0, high: float = 100.0) -> int:
    return int(round(max(low, min(high, value))))


def _score_status(score: float) -> str:
    score = _clamp(score)
    if score >= 90:
        return "Excellent"
    if score >= 75:
        return "Good"
    if score >= 50:
        return "Degraded"
    if score >= 25:
        return "Poor"
    return "Critical"


def _risk_level_for_score(score: float) -> str:
    score = _clamp(score)
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def _risk_severity(score: float) -> str:
    return _risk_level_for_score(score)


def _join_detail(parts: Iterable[str]) -> str:
    return ", ".join([p for p in parts if p])


def _domain_result(
    key: str,
    score: float,
    primary_drivers: List[str],
    healthy_signals: List[str],
    evidence: List[str],
    recommended_action: str,
    detail: str,
) -> Dict[str, Any]:
    score_i = _clamp(score)
    return {
        "key": key,
        "label": DOMAIN_LABELS[key],
        "icon": DOMAIN_ICONS[key],
        "score": score_i,
        "status": _score_status(score_i),
        "primary_drivers": primary_drivers,
        "healthy_signals": healthy_signals,
        "evidence": evidence,
        "recommended_action": recommended_action,
        "detail": detail,
    }


def _metric_line(label: str, value: Any, suffix: str = "") -> str:
    return f"{label}: {value}{suffix}"


def calculateReliabilityScore(metrics: Dict[str, Any]) -> Dict[str, Any]:
    m = normalize_metrics(metrics)
    incidents = int(m["incidents"])
    crashloops = int(m["crashloops"])
    oomkilled = int(m["oomkilled"])
    penalty = min(100, incidents * 2 + crashloops * 2 + oomkilled * 6)
    drivers = []
    if incidents:
        drivers.append(f"{incidents} active incidents")
    if crashloops:
        drivers.append(f"{crashloops} crashlooping pods")
    if oomkilled:
        drivers.append(f"{oomkilled} OOMKilled pods")
    healthy = []
    if not oomkilled:
        healthy.append("OOMKilled pods: 0")
    if not crashloops:
        healthy.append("CrashLoopBackOff pods: 0")
    if not incidents:
        healthy.append("Active incidents: 0")
    action = (
        "Open RCA for crashlooping workloads and correlate with recent deployments."
        if crashloops or incidents
        else "Maintain current incident monitoring and alert hygiene."
    )
    return _domain_result(
        "reliability",
        100 - penalty,
        drivers,
        healthy,
        [
            _metric_line("Active incidents count", incidents),
            _metric_line("CrashLoop count", crashloops),
            _metric_line("OOMKilled pods", oomkilled),
        ],
        action,
        _join_detail([f"{incidents} incidents", f"{crashloops} crashloops", f"{oomkilled} OOMKilled"]),
    )


def calculateSecurityScore(metrics: Dict[str, Any]) -> Dict[str, Any]:
    m = normalize_metrics(metrics)
    critical = int(m["rbac_critical"])
    overprivileged = int(m["rbac_overprivileged"])
    unprotected = int(m["netpol_unprotected"])
    penalty = min(100, critical * 40 + overprivileged * 8 + unprotected * 8)
    drivers = []
    if critical:
        drivers.append(f"{critical} RBAC critical findings")
    if overprivileged:
        drivers.append(f"{overprivileged} overprivileged accounts")
    if unprotected:
        drivers.append(f"{unprotected} unprotected namespaces")
    healthy = []
    if not critical:
        healthy.append("RBAC critical findings: 0")
    if not overprivileged:
        healthy.append("Overprivileged accounts: 0")
    if not unprotected:
        healthy.append("Unprotected namespaces: 0")
    action = (
        "Prioritize RBAC critical findings and namespace access controls."
        if drivers
        else "Keep RBAC and namespace policy scans on the normal cadence."
    )
    return _domain_result(
        "security",
        100 - penalty,
        drivers,
        healthy,
        [
            _metric_line("RBAC critical findings", critical),
            _metric_line("Overprivileged accounts", overprivileged),
            _metric_line("Unprotected namespaces", unprotected),
        ],
        action,
        _join_detail([f"{critical} critical", f"{overprivileged} overprivileged"]),
    )


def calculateCapacityScore(metrics: Dict[str, Any]) -> Dict[str, Any]:
    m = normalize_metrics(metrics)
    cpu = m["cpu_used_pct"]
    mem = m["mem_used_pct"]
    not_ready = int(m["nodes_not_ready"])
    hpa_at_max = int(m["hpa_at_max"])
    oomkilled = int(m["oomkilled"])
    disk_pressure = int(m["disk_pressure"])
    memory_pressure = int(m["memory_pressure"])
    pid_pressure = int(m["pid_pressure"])

    cpu_penalty = min(30, max(0.0, cpu - 80.0) * 1.5)
    mem_penalty = min(30, max(0.0, mem - 80.0) * 1.5)
    pressure_penalty = (disk_pressure + memory_pressure + pid_pressure) * 20
    penalty = min(100, cpu_penalty + mem_penalty + not_ready * 25 + hpa_at_max * 15 + oomkilled * 8 + pressure_penalty)

    drivers = []
    if cpu > 80:
        drivers.append(f"CPU utilization {cpu:g}% exceeds 80%")
    if mem > 80:
        drivers.append(f"Memory utilization {mem:g}% exceeds 80%")
    if not_ready:
        drivers.append(f"{not_ready} nodes not ready")
    if hpa_at_max:
        drivers.append(f"{hpa_at_max} HPAs at max replicas")
    if oomkilled:
        drivers.append(f"{oomkilled} OOMKilled pods")
    if disk_pressure:
        drivers.append(f"{disk_pressure} disk pressure signals")
    if memory_pressure:
        drivers.append(f"{memory_pressure} memory pressure signals")
    if pid_pressure:
        drivers.append(f"{pid_pressure} PID pressure signals")

    healthy = []
    if cpu <= 80:
        healthy.append(f"CPU utilization: {cpu:g}%")
    if mem <= 80:
        healthy.append(f"Memory utilization: {mem:g}%")
    if not_ready == 0:
        healthy.append("Nodes not ready: 0")
    if hpa_at_max == 0:
        healthy.append("HPA at max: 0")
    if oomkilled == 0:
        healthy.append("OOMKilled pods: 0")

    action = (
        "Investigate capacity pressure before attributing incidents to application defects."
        if drivers
        else "Capacity is not a likely root cause; focus RCA on workload reliability and deployment change."
    )
    return _domain_result(
        "capacity",
        100 - penalty,
        drivers,
        healthy,
        [
            _metric_line("CPU utilization", f"{cpu:g}", "%"),
            _metric_line("Memory utilization", f"{mem:g}", "%"),
            _metric_line("Nodes not ready", not_ready),
            _metric_line("HPA at max", hpa_at_max),
            _metric_line("OOMKilled pods", oomkilled),
        ],
        action,
        _join_detail([f"CPU {cpu:g}%", f"Mem {mem:g}%", f"{not_ready} nodes not ready"]),
    )


def calculateComplianceScore(metrics: Dict[str, Any]) -> Dict[str, Any]:
    m = normalize_metrics(metrics)
    violations = int(m["policy_violations"])
    failures = int(m["compliance_failures"])
    penalty = min(100, violations * 10 + failures * 20)
    drivers = []
    if violations:
        drivers.append(f"{violations} policy violations")
    if failures:
        drivers.append(f"{failures} compliance failures")
    healthy = []
    if not violations:
        healthy.append("Policy violations: 0")
    if not failures:
        healthy.append("Compliance failures: 0")
    action = (
        "Remediate failing controls and re-run policy validation."
        if drivers
        else "Maintain scheduled policy and compliance checks."
    )
    return _domain_result(
        "compliance",
        100 - penalty,
        drivers,
        healthy,
        [
            _metric_line("Policy violations", violations),
            _metric_line("Compliance failures", failures),
        ],
        action,
        _join_detail([f"{violations} violations", f"{failures} failures"]),
    )


def calculateSupplyChainScore(metrics: Dict[str, Any]) -> Dict[str, Any]:
    m = normalize_metrics(metrics)
    unsigned = int(m["unsigned_images"])
    eol = int(m["eol_images"])
    penalty = min(100, unsigned * 15 + eol * 12)
    drivers = []
    if unsigned:
        drivers.append(f"{unsigned} unsigned images")
    if eol:
        drivers.append(f"{eol} EOL or deprecated images")
    healthy = []
    if not unsigned:
        healthy.append("Unsigned images: 0")
    if not eol:
        healthy.append("EOL images: 0")
    action = (
        "Replace unsigned or EOL images before the next production promotion."
        if drivers
        else "Keep image signing and lifecycle checks enforced."
    )
    return _domain_result(
        "supply_chain",
        100 - penalty,
        drivers,
        healthy,
        [
            _metric_line("Unsigned images", unsigned),
            _metric_line("EOL images", eol),
        ],
        action,
        _join_detail([f"{unsigned} unsigned", f"{eol} EOL"]),
    )


def calculateOperationsScore(metrics: Dict[str, Any]) -> Dict[str, Any]:
    m = normalize_metrics(metrics)
    shadows = int(m["shadows"])
    failed = int(m["failed_applies"])
    drift_total = int(m["drift_total"])
    drift_new = int(m["drift_new"])
    quota = int(m["quota_warnings"])
    penalty = min(
        100, min(45, shadows * 3) + min(30, failed * 15) + min(40, drift_new * 8 + drift_total * 3) + min(20, quota * 5)
    )
    drivers = []
    if shadows:
        drivers.append(f"{shadows} shadow deployments")
    if failed:
        drivers.append(f"{failed} failed applies")
    if drift_total:
        drivers.append(f"{drift_total} GitOps drift items")
    if quota:
        drivers.append(f"{quota} quota warnings")
    healthy = []
    if not failed:
        healthy.append("Failed applies: 0")
    if not drift_total:
        healthy.append("GitOps drift: 0")
    if not quota:
        healthy.append("Quota warnings: 0")
    action = (
        "Review shadow deployments and reconcile GitOps drift before further rollout."
        if drivers
        else "Maintain GitOps reconciliation and operational controls."
    )
    return _domain_result(
        "operations",
        100 - penalty,
        drivers,
        healthy,
        [
            _metric_line("Shadow deployments", shadows),
            _metric_line("Failed applies", failed),
            _metric_line("GitOps drift total", drift_total),
            _metric_line("Quota warnings", quota),
        ],
        action,
        _join_detail([f"{shadows} shadows", f"{drift_total} drift"]),
    )


def _status_rank(status: str) -> int:
    return {"Critical": 0, "Poor": 1, "Degraded": 2, "Good": 3, "Excellent": 4}.get(status, 0)


def _rank_status(rank: int) -> str:
    return {0: "Critical", 1: "Poor", 2: "Degraded", 3: "Good", 4: "Excellent"}.get(rank, "Critical")


def classifyComposite(
    score: float, metrics: Dict[str, Any], domain_scores: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:
    m = normalize_metrics(metrics)
    status = _score_status(score)
    caps = []
    reliability = None
    if isinstance(domain_scores, dict):
        rel = domain_scores.get("reliability")
        if isinstance(rel, dict):
            reliability = rel.get("score")
    reliability_score = _safe_number(reliability, 100.0)
    best_allowed_rank = 4
    if reliability_score <= 20:
        best_allowed_rank = min(best_allowed_rank, _status_rank("Degraded"))
        caps.append("Reliability <= 20 caps composite status at Degraded.")
    if reliability_score == 0:
        best_allowed_rank = min(best_allowed_rank, _status_rank("Degraded"))
        caps.append("Reliability = 0 prevents Good or Excellent posture.")
    if m["incidents"] > 20:
        best_allowed_rank = min(best_allowed_rank, _status_rank("Degraded"))
        caps.append("Active incidents > 20 caps composite status at Degraded.")
    final_rank = min(_status_rank(status), best_allowed_rank)
    final_status = _rank_status(final_rank)
    return {
        "score": _clamp(score),
        "status": final_status,
        "uncapped_status": status,
        "hard_caps": caps,
    }


def calculateCompositeScore(domainScores: Dict[str, Dict[str, Any]], metrics: Dict[str, Any]) -> Dict[str, Any]:
    weights = {
        "reliability": 0.25,
        "security": 0.18,
        "capacity": 0.16,
        "compliance": 0.14,
        "supply_chain": 0.14,
        "operations": 0.13,
    }
    raw = 0.0
    for key, weight in weights.items():
        raw += _safe_number((domainScores.get(key) or {}).get("score"), 0.0) * weight
    classified = classifyComposite(raw, metrics, domainScores)
    weak_domains = [
        f"{DOMAIN_LABELS[k]} {int(v.get('score', 0))}"
        for k, v in domainScores.items()
        if _safe_number(v.get("score"), 100) < 75
    ]
    healthy_domains = [
        f"{DOMAIN_LABELS[k]} {int(v.get('score', 0))}"
        for k, v in domainScores.items()
        if _safe_number(v.get("score"), 0) >= 90
    ]
    evidence = [f"Weighted score before hard caps: {_clamp(raw)}"]
    evidence.extend(classified["hard_caps"])
    action = (
        "Restore reliability before treating healthy security or supply chain domains as overall health."
        if _safe_number((domainScores.get("reliability") or {}).get("score"), 100) <= 20
        else "Address the lowest scoring domains first."
    )
    return {
        **classified,
        "primary_drivers": weak_domains or ["No degraded domains detected"],
        "healthy_signals": healthy_domains,
        "evidence": evidence,
        "recommended_action": action,
    }


def classifyRisk(score: float, metrics: Dict[str, Any]) -> Dict[str, Any]:
    m = normalize_metrics(metrics)
    level = _risk_level_for_score(score)
    hard_caps = []
    minimum = {"Low": 0, "Medium": 25, "High": 50, "Critical": 75}

    def require(required_level: str, reason: str) -> None:
        nonlocal score, level
        if minimum[required_level] > minimum[level]:
            level = required_level
        score = max(score, minimum[required_level])
        hard_caps.append(reason)

    if m["rbac_critical"] > 0:
        require("Critical", "RBAC critical findings > 0 require Critical risk.")
    if m["crashloops"] >= 40:
        require("Critical", "CrashLoops >= 40 require Critical risk.")
    elif m["crashloops"] > 10:
        require("High", "CrashLoops > 10 require at least High risk.")
    if m["incidents"] >= 40:
        require("Critical", "Active incidents >= 40 require Critical risk.")
    elif m["incidents"] > 20:
        require("High", "Active incidents > 20 require at least High risk.")
    if m["nodes_not_ready"] > 0:
        require("High", "Nodes not ready > 0 require at least High risk.")
    if m["oomkilled"] > 5:
        require("High", "OOMKilled > 5 require at least High risk.")
    final_score = _clamp(score)
    return {
        "score": final_score,
        "level": _risk_level_for_score(final_score),
        "hard_caps": hard_caps,
    }


def _risk_driver(label: str, value: float, impact: float, evidence: str, action: str, category: str) -> Dict[str, Any]:
    return {
        "label": label,
        "value": value,
        "impact": _clamp(impact),
        "evidence": evidence,
        "recommended_action": action,
        "category": category,
    }


def calculateRiskScore(metrics: Dict[str, Any], previousSnapshot: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    m = normalize_metrics(metrics)
    drivers = [
        _risk_driver(
            "Active incidents",
            m["incidents"],
            min(25, m["incidents"] * 0.75),
            f"{int(m['incidents'])} active incidents are open",
            "Triage incidents by blast radius and service ownership.",
            "reliability",
        ),
        _risk_driver(
            "CrashLoopBackOff workloads",
            m["crashloops"],
            min(30, m["crashloops"] * 0.8),
            f"{int(m['crashloops'])} pods are restarting repeatedly",
            "Run RCA and compare with recent deployment changes.",
            "reliability",
        ),
        _risk_driver(
            "OOMKilled pods",
            m["oomkilled"],
            min(20, m["oomkilled"] * 4),
            f"{int(m['oomkilled'])} pods were OOMKilled",
            "Review memory requests, limits, and recent traffic changes.",
            "capacity",
        ),
        _risk_driver(
            "Shadow deployments",
            m["shadows"],
            min(10, m["shadows"] * 0.5),
            f"{int(m['shadows'])} shadow deployments are present",
            "Reconcile shadow workloads with GitOps source of truth.",
            "operations",
        ),
        _risk_driver(
            "Failed applies",
            m["failed_applies"],
            min(15, m["failed_applies"] * 8),
            f"{int(m['failed_applies'])} failed apply operations are present",
            "Fix failed GitOps/apply operations before further rollout.",
            "operations",
        ),
        _risk_driver(
            "RBAC critical findings",
            m["rbac_critical"],
            min(35, m["rbac_critical"] * 35),
            f"{int(m['rbac_critical'])} critical RBAC findings exist",
            "Contain or remove critical RBAC grants immediately.",
            "security",
        ),
        _risk_driver(
            "Overprivileged accounts",
            m["rbac_overprivileged"],
            min(20, m["rbac_overprivileged"] * 5),
            f"{int(m['rbac_overprivileged'])} overprivileged accounts exist",
            "Review account grants and reduce broad permissions.",
            "security",
        ),
        _risk_driver(
            "Unsigned images",
            m["unsigned_images"],
            min(15, m["unsigned_images"] * 5),
            f"{int(m['unsigned_images'])} unsigned images are running",
            "Replace or sign images before promotion.",
            "supply_chain",
        ),
        _risk_driver(
            "EOL images",
            m["eol_images"],
            min(12, m["eol_images"] * 4),
            f"{int(m['eol_images'])} EOL or deprecated images are running",
            "Upgrade deprecated image bases.",
            "supply_chain",
        ),
        _risk_driver(
            "Policy violations",
            m["policy_violations"],
            min(15, m["policy_violations"] * 4),
            f"{int(m['policy_violations'])} policy violations exist",
            "Remediate violations and rerun policy checks.",
            "compliance",
        ),
        _risk_driver(
            "Compliance failures",
            m["compliance_failures"],
            min(15, m["compliance_failures"] * 6),
            f"{int(m['compliance_failures'])} compliance failures exist",
            "Open compliance remediation work for failing controls.",
            "compliance",
        ),
        _risk_driver(
            "Unprotected namespaces",
            m["netpol_unprotected"],
            min(10, m["netpol_unprotected"] * 3),
            f"{int(m['netpol_unprotected'])} namespaces lack expected protection",
            "Apply namespace network policy or approved exception.",
            "security",
        ),
    ]

    if m["cpu_used_pct"] > 80:
        drivers.append(
            _risk_driver(
                "CPU utilization",
                m["cpu_used_pct"],
                min(10, (m["cpu_used_pct"] - 80) * 0.5),
                f"CPU utilization is {m['cpu_used_pct']:g}%",
                "Check node and workload CPU saturation.",
                "capacity",
            )
        )
    if m["mem_used_pct"] > 80:
        drivers.append(
            _risk_driver(
                "Memory utilization",
                m["mem_used_pct"],
                min(10, (m["mem_used_pct"] - 80) * 0.5),
                f"Memory utilization is {m['mem_used_pct']:g}%",
                "Check node memory pressure and workload requests.",
                "capacity",
            )
        )
    if m["nodes_not_ready"] > 0:
        drivers.append(
            _risk_driver(
                "Node readiness",
                m["nodes_not_ready"],
                min(30, m["nodes_not_ready"] * 20),
                f"{int(m['nodes_not_ready'])} nodes are not ready",
                "Restore node readiness or move workloads away from unhealthy nodes.",
                "capacity",
            )
        )
    if m["hpa_at_max"] > 0:
        drivers.append(
            _risk_driver(
                "HPA at max",
                m["hpa_at_max"],
                min(20, m["hpa_at_max"] * 10),
                f"{int(m['hpa_at_max'])} HPAs are at max replicas",
                "Review HPA ceilings and workload scaling constraints.",
                "capacity",
            )
        )
    if m["disk_pressure"] or m["memory_pressure"] or m["pid_pressure"]:
        pressure = int(m["disk_pressure"] + m["memory_pressure"] + m["pid_pressure"])
        drivers.append(
            _risk_driver(
                "Node pressure",
                pressure,
                min(25, pressure * 12),
                f"{pressure} node pressure signals are active",
                "Resolve node pressure conditions before scheduling more workloads.",
                "capacity",
            )
        )

    active_drivers = [d for d in drivers if d["value"] > 0 and d["impact"] > 0]
    raw_score = sum(d["impact"] for d in active_drivers)
    classified = classifyRisk(raw_score, metrics)
    active_drivers.sort(key=lambda d: d["impact"], reverse=True)
    healthy = []
    if m["rbac_critical"] == 0 and m["rbac_overprivileged"] == 0:
        healthy.append("RBAC critical and overprivileged findings: 0")
    if m["cpu_used_pct"] <= 80 and m["mem_used_pct"] <= 80 and m["nodes_not_ready"] == 0:
        healthy.append(
            f"Capacity pressure absent: CPU {m['cpu_used_pct']:g}%, memory {m['mem_used_pct']:g}%, nodes not ready 0"
        )
    if m["unsigned_images"] == 0 and m["eol_images"] == 0:
        healthy.append("Supply chain image findings: 0")
    return {
        "score": classified["score"],
        "raw_score": _clamp(raw_score),
        "level": classified["level"].lower(),
        "status": classified["level"],
        "hard_caps": classified["hard_caps"],
        "primary_drivers": [d["label"] for d in active_drivers[:5]],
        "driver_details": active_drivers,
        "healthy_signals": healthy,
        "evidence": [d["evidence"] for d in active_drivers[:5]] + classified["hard_caps"],
        "recommended_action": active_drivers[0]["recommended_action"]
        if active_drivers
        else "No immediate risk action required.",
    }


def _risk_row(key: str, category: str, count: Any, impact: float, evidence: str, action: str) -> Dict[str, Any]:
    score = _clamp(impact)
    return {
        "key": key,
        "category": category,
        "count": count,
        "value": count,
        "impact_score": score,
        "impact": score,
        "severity": _risk_severity(score),
        "evidence": evidence,
        "recommended_action": action,
    }


def _capacity_is_risky(m: Dict[str, float]) -> bool:
    return (
        m["cpu_used_pct"] > 80
        or m["mem_used_pct"] > 80
        or m["nodes_not_ready"] > 0
        or m["hpa_at_max"] > 0
        or m["oomkilled"] > 0
        or m["disk_pressure"] > 0
        or m["memory_pressure"] > 0
        or m["pid_pressure"] > 0
    )


def buildTopRisks(metrics: Dict[str, Any], scores: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    m = normalize_metrics(metrics)
    rows: List[Dict[str, Any]] = []
    if m["incidents"] or m["crashloops"] or m["oomkilled"]:
        rows.append(
            _risk_row(
                "reliability_degradation",
                "Reliability degradation",
                int(m["incidents"]),
                max(min(100, m["incidents"] * 2), min(100, m["crashloops"] * 2), min(100, m["oomkilled"] * 20)),
                f"{int(m['incidents'])} active incidents with {int(m['crashloops'])} CrashLoopBackOff pods and {int(m['oomkilled'])} OOMKilled pods",
                "Open an incident RCA and prioritize the workloads with repeated restarts.",
            )
        )
    if m["crashloops"]:
        rows.append(
            _risk_row(
                "crashloops",
                "CrashLoopBackOff workloads",
                int(m["crashloops"]),
                min(100, m["crashloops"] * 2),
                f"{int(m['crashloops'])} pods are restarting repeatedly",
                "Run RCA and compare with recent deployment changes.",
            )
        )
    if m["shadows"] or m["failed_applies"] or m["drift_total"] or m["drift_new"]:
        rows.append(
            _risk_row(
                "gitops_drift",
                "Shadow deployments / GitOps drift",
                int(m["shadows"] + m["drift_total"] + m["failed_applies"]),
                min(100, m["shadows"] * 2 + m["failed_applies"] * 15 + m["drift_total"] * 3 + m["drift_new"] * 8),
                f"{int(m['shadows'])} shadow deployments, {int(m['drift_total'])} drift items, {int(m['failed_applies'])} failed applies",
                "Reconcile shadow workloads and failed applies against GitOps source of truth.",
            )
        )
    if _capacity_is_risky(m):
        evidence_parts = [
            f"CPU {m['cpu_used_pct']:g}%",
            f"memory {m['mem_used_pct']:g}%",
            f"{int(m['nodes_not_ready'])} nodes not ready",
            f"{int(m['hpa_at_max'])} HPAs at max",
            f"{int(m['oomkilled'])} OOMKilled pods",
        ]
        impact = 0
        if m["cpu_used_pct"] > 80:
            impact += (m["cpu_used_pct"] - 80) * 2
        if m["mem_used_pct"] > 80:
            impact += (m["mem_used_pct"] - 80) * 2
        impact += m["nodes_not_ready"] * 30 + m["hpa_at_max"] * 15 + m["oomkilled"] * 8
        impact += (m["disk_pressure"] + m["memory_pressure"] + m["pid_pressure"]) * 20
        rows.append(
            _risk_row(
                "capacity_pressure",
                "Capacity pressure",
                _join_detail(evidence_parts),
                min(100, max(25, impact)),
                _join_detail(evidence_parts),
                "Validate node readiness, HPA ceilings, and memory/CPU pressure before scaling traffic.",
            )
        )
    if m["rbac_critical"] or m["rbac_overprivileged"] or m["netpol_unprotected"]:
        rows.append(
            _risk_row(
                "security_exposure",
                "Security exposure",
                int(m["rbac_critical"] + m["rbac_overprivileged"] + m["netpol_unprotected"]),
                min(100, m["rbac_critical"] * 75 + m["rbac_overprivileged"] * 8 + m["netpol_unprotected"] * 8),
                f"{int(m['rbac_critical'])} RBAC critical, {int(m['rbac_overprivileged'])} overprivileged, {int(m['netpol_unprotected'])} unprotected namespaces",
                "Contain critical grants and reduce overprivileged accounts.",
            )
        )
    if m["policy_violations"] or m["compliance_failures"]:
        rows.append(
            _risk_row(
                "compliance_failures",
                "Compliance failures",
                int(m["policy_violations"] + m["compliance_failures"]),
                min(100, m["policy_violations"] * 10 + m["compliance_failures"] * 25),
                f"{int(m['policy_violations'])} policy violations and {int(m['compliance_failures'])} compliance failures",
                "Remediate failing controls and rerun validation.",
            )
        )
    if m["unsigned_images"] or m["eol_images"]:
        rows.append(
            _risk_row(
                "supply_chain",
                "Supply chain risk",
                int(m["unsigned_images"] + m["eol_images"]),
                min(100, m["unsigned_images"] * 20 + m["eol_images"] * 15),
                f"{int(m['unsigned_images'])} unsigned images and {int(m['eol_images'])} EOL images",
                "Replace unsigned or EOL images before promotion.",
            )
        )
    if m["nodes_not_ready"] or m["disk_pressure"] or m["memory_pressure"] or m["pid_pressure"]:
        rows.append(
            _risk_row(
                "node_health",
                "Node health",
                int(m["nodes_not_ready"] + m["disk_pressure"] + m["memory_pressure"] + m["pid_pressure"]),
                min(
                    100,
                    m["nodes_not_ready"] * 50 + (m["disk_pressure"] + m["memory_pressure"] + m["pid_pressure"]) * 25,
                ),
                f"{int(m['nodes_not_ready'])} nodes not ready; disk/memory/PID pressure signals: {int(m['disk_pressure'] + m['memory_pressure'] + m['pid_pressure'])}",
                "Restore node health and move workloads away from unhealthy nodes if needed.",
            )
        )
    rows.sort(key=lambda row: row["impact_score"], reverse=True)
    return rows


def buildCapacityRcaSignal(metrics: Dict[str, Any]) -> Dict[str, Any]:
    m = normalize_metrics(metrics)
    total_nodes = int(m["nodes"])
    not_ready = int(m["nodes_not_ready"])
    ready = max(0, total_nodes - not_ready)
    risky = _capacity_is_risky(m)
    evidence = [
        f"CPU usage: {m['cpu_used_pct']:g}%",
        f"Memory usage: {m['mem_used_pct']:g}%",
        f"Nodes ready: {ready}/{total_nodes}" if total_nodes else f"Nodes not ready: {not_ready}",
        f"OOMKilled: {int(m['oomkilled'])}",
        f"HPA at max: {int(m['hpa_at_max'])}",
    ]
    pressures = []
    if m["disk_pressure"]:
        pressures.append(f"Disk pressure: {int(m['disk_pressure'])}")
    if m["memory_pressure"]:
        pressures.append(f"Memory pressure: {int(m['memory_pressure'])}")
    if m["pid_pressure"]:
        pressures.append(f"PID pressure: {int(m['pid_pressure'])}")
    evidence.extend(pressures)
    if risky:
        return {
            "status": "Capacity risk present",
            "severity": "High" if not_ready or m["oomkilled"] > 5 else "Medium",
            "evidence": evidence,
            "conclusion": "Current incidents may be capacity-related because one or more capacity thresholds or node health signals are unhealthy.",
            "recommended_action": "Validate node pressure, HPA ceilings, and workload resource limits before ruling out capacity.",
        }
    return {
        "status": "Not capacity-related",
        "severity": "Low",
        "evidence": evidence,
        "conclusion": "Current incidents are unlikely to be caused by CPU, memory, node readiness, HPA ceiling, or OOMKilled conditions.",
        "recommended_action": "Focus RCA on workload reliability, recent deployments, or application configuration.",
    }


def _snapshot_risk_score(snapshot: Optional[Dict[str, Any]]) -> Tuple[int, bool]:
    if not isinstance(snapshot, dict):
        return 0, False
    if snapshot.get("risk_score") is not None:
        return _clamp(_safe_number(snapshot.get("risk_score"))), True
    if snapshot.get("cluster_risk_score") is not None:
        return _clamp(_safe_number(snapshot.get("cluster_risk_score"))), True
    return 0, False


def _trend_metric_is_relevant(key: str, current: float, previous: float, previous_known: bool) -> bool:
    if key in {"cpu_used_pct", "mem_used_pct"}:
        return current > 80 or (previous_known and previous > 80)
    return current > 0 or (previous_known and previous > 0)


def buildTrendSnapshot(
    ts: str, metrics: Dict[str, Any], risk: Dict[str, Any], composite: Dict[str, Any]
) -> Dict[str, Any]:
    m = normalize_metrics(metrics)
    snapshot = {
        "ts": ts,
        "risk_score": risk.get("score", 0),
        "risk_level": risk.get("level", "low"),
        "composite_score": composite.get("score", 0),
        "composite_status": composite.get("status", "Critical"),
        "metrics": m,
    }
    for key in ("incidents", "crashloops", "oomkilled", "shadows", "hpa_at_max", "nodes_not_ready"):
        snapshot[key] = int(m[key])
    return snapshot


def buildTrendExplanation(
    currentSnapshot: Dict[str, Any], previousSnapshot: Optional[Dict[str, Any]]
) -> Dict[str, Any]:
    current_score, current_known = _snapshot_risk_score(currentSnapshot)
    previous_score, previous_known = _snapshot_risk_score(previousSnapshot)
    change = current_score - previous_score if previous_known else 0
    changed = []
    unchanged = []
    contributors = []

    for key, label, category in TREND_METRICS:
        cur, cur_known = _snapshot_metric(currentSnapshot, key)
        prev, prev_known = _snapshot_metric(previousSnapshot, key)
        if not cur_known:
            continue
        if not _trend_metric_is_relevant(key, cur, prev, prev_known):
            continue
        if prev_known and cur != prev:
            delta = cur - prev
            item = {
                "metric": key,
                "label": label,
                "from": prev,
                "to": cur,
                "delta": delta,
                "category": category,
                "direction": "increased" if delta > 0 else "decreased",
            }
            changed.append(item)
            if delta > 0:
                contributors.append({**item, "impact": abs(delta) * (3 if category == "reliability" else 1)})
        elif prev_known and cur == prev and cur > 0:
            unchanged.append({"metric": key, "label": label, "value": cur, "category": category})
        elif not prev_known and cur > 0:
            changed.append(
                {
                    "metric": key,
                    "label": label,
                    "from": None,
                    "to": cur,
                    "delta": None,
                    "category": category,
                    "direction": "current",
                }
            )
            contributors.append(
                {
                    "metric": key,
                    "label": label,
                    "to": cur,
                    "category": category,
                    "impact": cur * (3 if category == "reliability" else 1),
                }
            )

    contributors.sort(key=lambda item: item.get("impact", 0), reverse=True)
    top_categories = {item.get("category") for item in contributors[:3]}
    capacity = buildCapacityRcaSignal(currentSnapshot.get("metrics", currentSnapshot))
    current_metrics = normalize_metrics(currentSnapshot.get("metrics", currentSnapshot))
    healthy_non_reliability = (
        current_metrics["rbac_critical"] == 0
        and current_metrics["rbac_overprivileged"] == 0
        and current_metrics["unsigned_images"] == 0
        and current_metrics["eol_images"] == 0
        and current_metrics["policy_violations"] == 0
        and current_metrics["compliance_failures"] == 0
        and capacity["status"] == "Not capacity-related"
    )
    if not previous_known:
        conclusion = "Trend correlation needs a previous snapshot with a risk score."
    elif change > 0 and top_categories == {"reliability"} and healthy_non_reliability:
        conclusion = "The risk increase was caused by reliability degradation, not security, capacity, compliance, or supply chain pressure."
    elif change > 0 and contributors:
        names = sorted([DOMAIN_LABELS.get(c, c or "unknown") for c in top_categories])
        conclusion = "The risk increase is explained by changed signals in " + ", ".join(names) + "."
    elif change < 0:
        conclusion = "Risk decreased because one or more previously elevated signals improved."
    else:
        conclusion = "Risk is unchanged from the previous snapshot."

    return {
        "change": change,
        "previous_score": previous_score if previous_known else None,
        "current_score": current_score if current_known else None,
        "changed_metrics": changed,
        "top_contributors": contributors[:5],
        "unchanged_risks": unchanged[:5],
        "conclusion": conclusion,
    }


def buildScoreExplanation(domain: str, score: Any, metrics: Dict[str, Any]) -> Dict[str, Any]:
    key = domain.lower().replace(" ", "_").replace("-", "_")
    if key in ("supply", "supply_chain"):
        key = "supply_chain"
    if key in ("overall", "overall_composite", "composite"):
        if isinstance(score, dict):
            return {
                "label": "Overall Composite",
                "score": score.get("score", 0),
                "status": score.get("status", "Critical"),
                "primary_drivers": score.get("primary_drivers", []),
                "healthy_signals": score.get("healthy_signals", []),
                "evidence": score.get("evidence", []),
                "recommended_action": score.get("recommended_action", ""),
            }
    if key == "risk_score" or key == "risk":
        if isinstance(score, dict):
            return {
                "label": "Risk Score",
                "score": score.get("score", 0),
                "status": score.get("status", "Low"),
                "primary_drivers": score.get("primary_drivers", []),
                "healthy_signals": score.get("healthy_signals", []),
                "evidence": score.get("evidence", []),
                "recommended_action": score.get("recommended_action", ""),
            }
    calculators = {
        "reliability": calculateReliabilityScore,
        "security": calculateSecurityScore,
        "capacity": calculateCapacityScore,
        "compliance": calculateComplianceScore,
        "supply_chain": calculateSupplyChainScore,
        "operations": calculateOperationsScore,
    }
    result = score if isinstance(score, dict) else calculators.get(key, calculateReliabilityScore)(metrics)
    return {
        "label": result.get("label", DOMAIN_LABELS.get(key, domain)),
        "score": result.get("score", 0),
        "status": result.get("status", "Critical"),
        "primary_drivers": result.get("primary_drivers", []),
        "healthy_signals": result.get("healthy_signals", []),
        "evidence": result.get("evidence", []),
        "recommended_action": result.get("recommended_action", ""),
    }


def buildExecutiveDiagnosis(
    metrics: Dict[str, Any], previousSnapshot: Optional[Dict[str, Any]], scores: Dict[str, Any]
) -> Dict[str, Any]:
    m = normalize_metrics(metrics)
    domains = scores.get("domain_scores", {})
    composite = scores.get("composite", {})
    risk = scores.get("risk", {})
    trend_snapshot = scores.get("trend_snapshot") or {
        "risk_score": risk.get("score", 0),
        "metrics": m,
    }
    trend = buildTrendExplanation(trend_snapshot, previousSnapshot)
    reliability = domains.get("reliability", {})
    lines = []
    if _safe_number(reliability.get("score"), 100) <= 20:
        lines.append("Cluster posture is degraded due to reliability failure.")
    else:
        lines.append(
            f"Cluster posture is {str(composite.get('status', 'unknown')).lower()} based on weighted domain health."
        )
    if trend.get("previous_score") is not None and trend.get("change"):
        sign = "+" if trend["change"] > 0 else ""
        lines.append(
            f"Risk {'increased' if trend['change'] > 0 else 'decreased'} by {sign}{trend['change']} from {trend['previous_score']} to {trend['current_score']} in the latest snapshot."
        )
    else:
        lines.append(f"Current risk is {risk.get('score', 0)} ({risk.get('status', 'Low')}).")
    if m["crashloops"] or m["incidents"]:
        lines.append(
            f"The risk is driven by {int(m['crashloops'])} crashlooping pods and {int(m['incidents'])} active incidents."
        )
    elif risk.get("primary_drivers"):
        lines.append("The risk is driven by " + ", ".join(risk.get("primary_drivers", [])[:3]) + ".")
    healthy_domains = [
        DOMAIN_LABELS[key]
        for key in ("capacity", "security", "compliance", "supply_chain")
        if _safe_number((domains.get(key) or {}).get("score"), 0) >= 90
    ]
    if healthy_domains:
        if len(healthy_domains) == 1:
            lines.append(f"{healthy_domains[0]} is currently healthy.")
        else:
            lines.append(", ".join(healthy_domains[:-1]) + f", and {healthy_domains[-1]} are currently healthy.")
    action = "Investigate crashlooping workloads and recent deployments."
    if not m["crashloops"] and risk.get("recommended_action"):
        action = risk["recommended_action"]
    return {
        "title": "Executive Diagnosis",
        "status": composite.get("status", "Critical"),
        "risk_level": risk.get("status", "Low"),
        "lines": lines,
        "immediate_action": action,
        "trend": trend,
    }


def buildExecutiveScoring(
    metrics: Dict[str, Any], previousSnapshot: Optional[Dict[str, Any]] = None, ts: str = ""
) -> Dict[str, Any]:
    domain_scores = {
        "reliability": calculateReliabilityScore(metrics),
        "security": calculateSecurityScore(metrics),
        "capacity": calculateCapacityScore(metrics),
        "compliance": calculateComplianceScore(metrics),
        "supply_chain": calculateSupplyChainScore(metrics),
        "operations": calculateOperationsScore(metrics),
    }
    composite = calculateCompositeScore(domain_scores, metrics)
    risk = calculateRiskScore(metrics, previousSnapshot)
    trend_snapshot = buildTrendSnapshot(ts, metrics, risk, composite)
    trend_explanation = buildTrendExplanation(trend_snapshot, previousSnapshot)
    scores = {
        "domain_scores": domain_scores,
        "composite": composite,
        "risk": risk,
        "trend_snapshot": trend_snapshot,
    }
    diagnosis = buildExecutiveDiagnosis(metrics, previousSnapshot, scores)
    explanations = {key: buildScoreExplanation(key, value, metrics) for key, value in domain_scores.items()}
    explanations["overall_composite"] = buildScoreExplanation("overall_composite", composite, metrics)
    explanations["risk_score"] = buildScoreExplanation("risk_score", risk, metrics)
    return {
        **scores,
        "top_risks": buildTopRisks(metrics, scores),
        "capacity_rca": buildCapacityRcaSignal(metrics),
        "trend_explanation": trend_explanation,
        "executive_diagnosis": diagnosis,
        "score_explanations": explanations,
    }
