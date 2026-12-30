"""
Shared executive scoring models.

These dataclasses are intentionally plain-Python so the FastAPI routes can
return dictionaries without adding a dependency on a specific validation layer.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


HEALTHY = "HEALTHY"
PASSED = "PASSED"
DEGRADED = "DEGRADED"
CRITICAL = "CRITICAL"
UNKNOWN = "UNKNOWN"
NOT_ASSESSED = "NOT_ASSESSED"
PARTIALLY_ASSESSED = "PARTIALLY_ASSESSED"

EXECUTED_STATUSES = {HEALTHY, PASSED, DEGRADED, CRITICAL, PARTIALLY_ASSESSED}
UNKNOWN_STATUSES = {UNKNOWN, NOT_ASSESSED}


@dataclass
class EvidenceItem:
    check_id: str
    message: str
    severity: str = "info"
    resource_kind: str = ""
    namespace: str = ""
    name: str = ""
    command: str = ""
    value: Optional[Any] = None
    data: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {k: v for k, v in asdict(self).items() if v not in ("", None, {}, [])}


@dataclass
class CheckResult:
    check_id: str
    name: str
    domain: str
    status: str
    executed: bool
    command: str = ""
    findings: int = 0
    evidence: List[EvidenceItem] = field(default_factory=list)
    error: str = ""
    stderr: str = ""
    missing_permission: str = ""
    remediation: str = ""
    weight: int = 1

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["evidence"] = [e.to_dict() for e in self.evidence]
        data["evidence_count"] = len(self.evidence)
        return {k: v for k, v in data.items() if v not in ("", None)}


@dataclass
class ScoreExplanation:
    checks_executed: List[str] = field(default_factory=list)
    evidence_collected: List[str] = field(default_factory=list)
    findings: List[str] = field(default_factory=list)
    penalties_applied: List[str] = field(default_factory=list)
    missing_checks: List[str] = field(default_factory=list)
    final_score_calculation: str = ""
    formula: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DomainScore:
    key: str
    label: str
    score: Optional[int]
    status: str
    confidence: int
    checks_executed: List[str] = field(default_factory=list)
    missing_checks: List[str] = field(default_factory=list)
    evidence: List[EvidenceItem] = field(default_factory=list)
    findings: List[str] = field(default_factory=list)
    penalties: List[str] = field(default_factory=list)
    explanation: ScoreExplanation = field(default_factory=ScoreExplanation)
    metrics: Dict[str, Any] = field(default_factory=dict)
    detail: str = ""
    recommended_action: str = ""

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["evidence"] = [e.to_dict() for e in self.evidence]
        data["explanation"] = self.explanation.to_dict()
        data["primary_drivers"] = list(self.findings)
        data["healthy_signals"] = [
            e.message for e in self.evidence if e.severity in ("info", "healthy") and "0" in e.message
        ][:8]
        return data


@dataclass
class ExecutiveSnapshot:
    timestamp: str
    cluster_id: str
    reliability_score: Optional[int]
    security_score: Optional[int]
    capacity_score: Optional[int]
    compliance_score: Optional[int]
    supply_chain_score: Optional[int]
    operations_score: Optional[int]
    risk_score: int
    confidence_score: int
    active_incidents: int
    crashloops: int
    image_pull_failures: int
    oomkilled: int
    shadow_deployments: int
    failed_argocd_apps: int
    hpa_at_max: int
    nodes_not_ready: int
    unknown_checks_count: int
    executed_checks_count: int

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["ts"] = self.timestamp
        data["risk_level"] = risk_level(self.risk_score).lower()
        data["incidents"] = self.active_incidents
        data["crashloops"] = self.crashloops
        data["shadows"] = self.shadow_deployments
        return data


@dataclass
class TrendSummary:
    status: str
    reason: str
    current: Optional[int] = None
    previous: Optional[int] = None
    change: Optional[int] = None
    average: Optional[int] = None
    best: Optional[int] = None
    worst: Optional[int] = None
    direction: str = "not_enough_data"
    contributors: List[str] = field(default_factory=list)
    snapshots: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def clamp_score(value: float, low: int = 0, high: int = 100) -> int:
    return int(round(max(low, min(high, value))))


def risk_level(score: int) -> str:
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def health_status(score: Optional[int], confidence: int = 100) -> str:
    if score is None:
        return UNKNOWN
    if confidence < 100 and score >= 90:
        return PARTIALLY_ASSESSED
    if score >= 90:
        return HEALTHY
    if score >= 60:
        return DEGRADED
    return CRITICAL
