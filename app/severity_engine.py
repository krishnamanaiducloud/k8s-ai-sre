"""
Severity Classification & Prioritization Engine.

Apply tiering logic to K8s findings.
Weight by: blast radius x exploitability x business criticality.
Add SLA enforcement: P0 cluster misconfigs must be resolved in X hours.
"""

import logging
import os
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

# SLA definitions (hours to resolve)
_SLA_HOURS = {
    "P0": int(os.environ.get("SLA_P0_HOURS", "4")),
    "P1": int(os.environ.get("SLA_P1_HOURS", "24")),
    "P2": int(os.environ.get("SLA_P2_HOURS", "72")),
    "P3": int(os.environ.get("SLA_P3_HOURS", "168")),  # 7 days
    "P4": int(os.environ.get("SLA_P4_HOURS", "720")),  # 30 days
}

# Blast radius multipliers
_BLAST_RADIUS = {
    "cluster-wide": 3.0,
    "namespace-wide": 2.0,
    "workload": 1.0,
    "pod": 0.5,
    "container": 0.3,
}

# Exploitability multipliers
_EXPLOITABILITY = {
    "actively_exploited": 3.0,
    "public_exploit": 2.5,
    "proof_of_concept": 2.0,
    "theoretical": 1.0,
    "none": 0.5,
}

# Business criticality labels
_BUSINESS_CRITICALITY = {
    "production-critical": 3.0,
    "production": 2.0,
    "staging": 1.0,
    "development": 0.5,
    "test": 0.3,
}

# Namespace -> criticality mapping (configurable via env)
_NS_CRITICALITY: Dict[str, str] = {}
_raw = os.environ.get("NS_CRITICALITY_MAP", "")
if _raw:
    for pair in _raw.split(","):
        if "=" in pair:
            ns, crit = pair.strip().split("=", 1)
            _NS_CRITICALITY[ns.strip()] = crit.strip()


def classify_finding(finding: Dict) -> Dict:
    """
    Classify a finding with priority tier, weighted score, and SLA.

    finding should contain:
        - severity: str (critical/high/medium/low)
        - namespace: str
        - kind/type: str (what kind of resource)
        - blast_radius: str (optional, auto-derived if absent)
        - exploitability: str (optional)
        - business_criticality: str (optional, derived from namespace)

    Returns the finding enriched with:
        - priority: str (P0-P4)
        - weighted_score: float
        - sla_hours: int
        - sla_deadline: str (ISO)
        - blast_radius_label: str
        - exploitability_label: str
        - criticality_label: str
    """
    severity = finding.get("severity", "medium").lower()
    namespace = finding.get("namespace", "")
    kind = finding.get("kind", finding.get("type", "")).lower()

    # Determine blast radius
    blast_label = finding.get("blast_radius", "")
    if not blast_label:
        if kind in ("clusterrole", "clusterrolebinding", "node", "namespace", "networkpolicy", "podsecuritypolicy"):
            blast_label = "cluster-wide"
        elif kind in ("deployment", "statefulset", "daemonset", "service", "ingress", "configmap", "secret", "hpa"):
            blast_label = "workload"
        elif kind == "pod":
            blast_label = "pod"
        elif kind == "container":
            blast_label = "container"
        else:
            blast_label = "namespace-wide"

    # Determine exploitability
    exploit_label = finding.get("exploitability", "theoretical")
    if finding.get("actively_exploited") or finding.get("exploit_available"):
        exploit_label = "actively_exploited"
    elif finding.get("public_exploit"):
        exploit_label = "public_exploit"

    # Determine business criticality from namespace
    crit_label = finding.get("business_criticality", "")
    if not crit_label:
        crit_label = _NS_CRITICALITY.get(namespace, "")
    if not crit_label:
        if any(ns_hint in namespace for ns_hint in ("prod", "live", "main")):
            crit_label = "production"
        elif any(ns_hint in namespace for ns_hint in ("stag", "preprod", "uat")):
            crit_label = "staging"
        elif any(ns_hint in namespace for ns_hint in ("dev", "sandbox")):
            crit_label = "development"
        elif any(ns_hint in namespace for ns_hint in ("test", "qa")):
            crit_label = "test"
        else:
            crit_label = "production"  # default to production for safety

    # Base severity score
    base_scores = {"critical": 10, "high": 7, "medium": 4, "low": 2, "info": 1}
    base = base_scores.get(severity, 4)

    # Weighted score
    blast_mult = _BLAST_RADIUS.get(blast_label, 1.0)
    exploit_mult = _EXPLOITABILITY.get(exploit_label, 1.0)
    crit_mult = _BUSINESS_CRITICALITY.get(crit_label, 1.0)

    weighted_score = round(base * blast_mult * exploit_mult * crit_mult, 1)

    # Priority tier
    if weighted_score >= 60 or (severity == "critical" and crit_label in ("production-critical", "production")):
        priority = "P0"
    elif weighted_score >= 30 or severity == "critical":
        priority = "P1"
    elif weighted_score >= 15 or severity == "high":
        priority = "P2"
    elif weighted_score >= 5:
        priority = "P3"
    else:
        priority = "P4"

    sla_hours = _SLA_HOURS.get(priority, 720)
    first_seen = finding.get("_first_seen", datetime.now(timezone.utc).isoformat())
    try:
        deadline = datetime.fromisoformat(first_seen.replace("Z", "+00:00"))
        from datetime import timedelta

        sla_deadline = (deadline + timedelta(hours=sla_hours)).isoformat()
    except Exception:
        sla_deadline = ""

    finding["priority"] = priority
    finding["weighted_score"] = weighted_score
    finding["sla_hours"] = sla_hours
    finding["sla_deadline"] = sla_deadline
    finding["blast_radius_label"] = blast_label
    finding["exploitability_label"] = exploit_label
    finding["criticality_label"] = crit_label

    return finding


def classify_findings(findings: List[Dict]) -> List[Dict]:
    """Classify and sort a list of findings by weighted score."""
    classified = [classify_finding(f) for f in findings]
    classified.sort(key=lambda x: (-x.get("weighted_score", 0), x.get("priority", "P4")))
    return classified


def get_sla_status(findings: List[Dict]) -> Dict:
    """Check SLA compliance for classified findings."""
    now = datetime.now(timezone.utc)
    breached = []
    at_risk = []  # within 25% of SLA

    for f in findings:
        deadline = f.get("sla_deadline", "")
        if not deadline:
            continue
        try:
            dl = datetime.fromisoformat(deadline.replace("Z", "+00:00"))
            remaining_hours = (dl - now).total_seconds() / 3600
            sla_hours = f.get("sla_hours", 999)

            if remaining_hours <= 0:
                breached.append({**f, "sla_remaining_hours": round(remaining_hours, 1)})
            elif remaining_hours <= sla_hours * 0.25:
                at_risk.append({**f, "sla_remaining_hours": round(remaining_hours, 1)})
        except Exception:
            continue

    return {
        "total_classified": len(findings),
        "sla_breached": len(breached),
        "sla_at_risk": len(at_risk),
        "breached": breached[:20],
        "at_risk": at_risk[:20],
        "by_priority": {
            p: len([f for f in findings if f.get("priority") == p]) for p in ["P0", "P1", "P2", "P3", "P4"]
        },
    }


def build_llm_summary(findings: List[Dict]) -> str:
    """Build LLM-injectable severity summary."""
    sla = get_sla_status(findings)
    lines = [
        "SEVERITY & PRIORITY CLASSIFICATION",
        f"Total findings: {sla['total_classified']}",
        f"By priority: P0={sla['by_priority']['P0']} P1={sla['by_priority']['P1']} "
        f"P2={sla['by_priority']['P2']} P3={sla['by_priority']['P3']} P4={sla['by_priority']['P4']}",
        f"SLA breached: {sla['sla_breached']}",
        f"SLA at risk: {sla['sla_at_risk']}",
    ]
    if sla["breached"]:
        lines.append("\nSLA BREACHED:")
        for f in sla["breached"][:5]:
            lines.append(
                f"  [{f['priority']}] {f.get('namespace', '')}/{f.get('name', f.get('pod', ''))} "
                f"score={f['weighted_score']} overdue={abs(f['sla_remaining_hours']):.0f}h"
            )
    return "\n".join(lines)
