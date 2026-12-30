"""
pdb_analyzer.py  --  PodDisruptionBudget coverage and voluntary disruption risk analysis.

Identifies workloads without PDB protection, misconfigured PDBs that block
node drains, and calculates the overall disruption readiness score for
maintenance windows and cluster upgrades.
"""

import logging
import subprocess
import json
from typing import Dict, List

log = logging.getLogger(__name__)


def _run(cmd: str, timeout: int = 30) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception as exc:
        log.warning("cmd failed: %s — %s", cmd, exc)
        return ""


def get_pdbs(namespace: str = "") -> List[Dict]:
    """Retrieve all PodDisruptionBudgets with status."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get pdb {ns_flag} -o json")
    if not raw:
        return []

    pdbs = []
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            spec = item.get("spec", {})
            status = item.get("status", {})

            pdbs.append(
                {
                    "namespace": meta.get("namespace", ""),
                    "name": meta.get("name", ""),
                    "min_available": spec.get("minAvailable"),
                    "max_unavailable": spec.get("maxUnavailable"),
                    "selector": spec.get("selector", {}).get("matchLabels", {}),
                    "current_healthy": status.get("currentHealthy", 0),
                    "desired_healthy": status.get("desiredHealthy", 0),
                    "disruptions_allowed": status.get("disruptionsAllowed", 0),
                    "expected_pods": status.get("expectedPods", 0),
                }
            )
    except json.JSONDecodeError:
        pass

    return pdbs


def get_deployments_without_pdb(namespace: str = "") -> List[Dict]:
    """Find Deployments with multiple replicas but no PDB protection."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    deploy_raw = _run(f"kubectl get deployments {ns_flag} -o json")
    if not deploy_raw:
        return []

    pdbs = get_pdbs(namespace)
    pdb_selectors = []
    for pdb in pdbs:
        pdb_selectors.append(pdb.get("selector", {}))

    unprotected = []
    try:
        data = json.loads(deploy_raw)
        for deploy in data.get("items", []):
            meta = deploy.get("metadata", {})
            spec = deploy.get("spec", {})
            replicas = spec.get("replicas", 1)

            if replicas < 2:
                continue  # single replica, PDB not useful

            match_labels = spec.get("selector", {}).get("matchLabels", {})
            has_pdb = False
            for pdb_sel in pdb_selectors:
                if pdb_sel and all(match_labels.get(k) == v for k, v in pdb_sel.items()):
                    has_pdb = True
                    break

            if not has_pdb:
                unprotected.append(
                    {
                        "namespace": meta.get("namespace", ""),
                        "name": meta.get("name", ""),
                        "replicas": replicas,
                        "labels": match_labels,
                    }
                )
    except json.JSONDecodeError:
        pass

    return unprotected


def detect_blocking_pdbs(pdbs: List[Dict]) -> List[Dict]:
    """Find PDBs that currently block all disruptions (zero allowed)."""
    blocking = []
    for pdb in pdbs:
        if pdb["disruptions_allowed"] == 0 and pdb["expected_pods"] > 0:
            blocking.append(
                {
                    **pdb,
                    "issue": "Zero disruptions allowed — this will block node drain and cluster upgrades.",
                }
            )
    return blocking


def detect_misconfigured_pdbs(pdbs: List[Dict]) -> List[Dict]:
    """Find PDBs with potentially problematic configurations."""
    issues = []
    for pdb in pdbs:
        min_avail = pdb.get("min_available")
        max_unavail = pdb.get("max_unavailable")
        expected = pdb.get("expected_pods", 0)

        if min_avail is not None and isinstance(min_avail, int):
            if min_avail >= expected and expected > 0:
                issues.append(
                    {
                        **pdb,
                        "issue": f"minAvailable ({min_avail}) >= expectedPods ({expected}) — "
                        f"no pod can ever be disrupted.",
                    }
                )

        if max_unavail is not None and isinstance(max_unavail, int):
            if max_unavail == 0:
                issues.append(
                    {
                        **pdb,
                        "issue": "maxUnavailable is 0 — blocks all voluntary disruptions.",
                    }
                )

    return issues


def full_analysis(namespace: str = "") -> Dict:
    """Run a comprehensive PDB analysis."""
    log.info("Analyzing PodDisruptionBudgets%s", f" in {namespace}" if namespace else "")

    pdbs = get_pdbs(namespace)
    unprotected = get_deployments_without_pdb(namespace)
    blocking = detect_blocking_pdbs(pdbs)
    misconfigured = detect_misconfigured_pdbs(pdbs)

    total_expected = sum(p["expected_pods"] for p in pdbs)
    total_disruptions_allowed = sum(p["disruptions_allowed"] for p in pdbs)

    readiness_score = 100
    if unprotected:
        readiness_score -= min(30, len(unprotected) * 5)
    if blocking:
        readiness_score -= min(30, len(blocking) * 10)
    if misconfigured:
        readiness_score -= min(20, len(misconfigured) * 5)
    readiness_score = max(0, readiness_score)

    return {
        "total_pdbs": len(pdbs),
        "unprotected_deployments": unprotected,
        "blocking_pdbs": blocking,
        "misconfigured_pdbs": misconfigured,
        "total_expected_pods": total_expected,
        "total_disruptions_allowed": total_disruptions_allowed,
        "disruption_readiness_score": readiness_score,
        "pdbs": pdbs,
        "scope": namespace or "cluster-wide",
    }


def build_summary(analysis: Dict) -> str:
    """Build a readable PDB analysis summary."""
    lines = [
        f"**PDB Analysis** ({analysis.get('scope', 'cluster')})\n",
        f"Total PDBs: {analysis.get('total_pdbs', 0)}  |  "
        f"Disruption Readiness Score: **{analysis.get('disruption_readiness_score', 0)}/100**\n",
    ]

    blocking = analysis.get("blocking_pdbs", [])
    if blocking:
        lines.append(f"**Blocking PDBs ({len(blocking)})** — will prevent node drains:")
        for b in blocking[:10]:
            lines.append(f"- {b['namespace']}/{b['name']}: {b['issue']}")
        lines.append("")

    misconfigured = analysis.get("misconfigured_pdbs", [])
    if misconfigured:
        lines.append(f"**Misconfigured PDBs ({len(misconfigured)}):**")
        for m in misconfigured[:10]:
            lines.append(f"- {m['namespace']}/{m['name']}: {m['issue']}")
        lines.append("")

    unprotected = analysis.get("unprotected_deployments", [])
    if unprotected:
        lines.append(f"**Deployments without PDB ({len(unprotected)}):**")
        for u in unprotected[:15]:
            lines.append(f"- {u['namespace']}/{u['name']} ({u['replicas']} replicas)")

    if not blocking and not misconfigured and not unprotected:
        lines.append("All PDBs are healthy and all multi-replica Deployments are protected.")

    return "\n".join(lines)
