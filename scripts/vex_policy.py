"""Reject unresolved advisories. Bind each exception to the exact image and scan reports."""
from datetime import datetime, timedelta
import re


def verify_assessments(record, reports, document, now):
    """Keep all raw matches, including findings from layers and the SBOM."""
    if document["digest"] != record["digest"] or document["sha256"] != record["sha256"]:
        raise ValueError("VEX image or report hashes differ")
    decisions = {}
    for row in document["advisories"]:
        key = (row["advisory"], row["package"], row["version"])
        if key in decisions or not all(re.fullmatch(r"[\w.+:/@-]+", v) for v in key):
            raise ValueError("invalid or duplicate VEX scope")
        decisions[key] = row
    required = set()
    for kind in ("grype", "sbom", "layers"):
        for match in reports[kind]["matches"]:
            pkg = match["artifact"]
            required.add((match["vulnerability"]["id"], pkg["name"], pkg["version"]))
    for target in reports["trivy"]["Results"]:
        for item in target.get("Vulnerabilities", []):
            required.add((item["VulnerabilityID"], item["PkgName"], item["InstalledVersion"]))
    blocked = []
    for key in sorted(required):
        row = decisions.get(key)
        if not row or row["status"] not in ("NOT AFFECTED", "MITIGATED"):
            blocked.append(key[0])
            continue
        reviewed = datetime.fromisoformat(row["reviewed"])
        expires = datetime.fromisoformat(row["recheck"])
        if not reviewed.tzinfo or not expires.tzinfo or not reviewed <= now < expires <= reviewed + timedelta(days=30):
            raise ValueError("expired or invalid VEX review")
        if not all(isinstance(row[n], str) and row[n].strip() for n in (
            "reviewer", "evidence", "action", "upstream", "severity", "fixed_version", "applicable",
        )) or not row["upstream"].startswith("https://"):
            raise ValueError("incomplete VEX justification")
        if row["status"] == "MITIGATED" and not row.get("test_evidence"):
            raise ValueError("mitigation needs test evidence")
    if blocked:
        raise ValueError("unresolved advisories " + ", ".join(sorted(set(blocked))))
