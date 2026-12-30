from datetime import datetime, timezone

import pytest

from scripts.vex_policy import verify_assessments


def check(**kwargs):
    record = {"digest": "image", "sha256": {"grype": "scan"}}
    match = {"artifact": {"name": "lib", "version": "1.0"}, "vulnerability": {"id": "CVE-2026-0001"}}
    reports = {kind: {"matches": [match]} for kind in ("grype", "sbom", "layers")}
    reports["trivy"] = {"Results": []}
    row = dict(advisory="CVE-2026-0001", package="lib", version="1.0", reviewer="reviewer",
               evidence="exact file match", upstream="https://example.org/fix", severity="High",
               fixed_version="1.1", applicable="no", action="verify", status="NOT AFFECTED",
               reviewed="2026-12-30T00:00:00Z", recheck="2027-01-28T00:00:00Z")
    document = {**record, "advisories": [row]}
    document.update(kwargs.pop("document", {}))
    row.update(kwargs)
    verify_assessments(record, reports, document, datetime(2026, 12, 31, tzinfo=timezone.utc))


def test_exact_assessment():
    check()
    check(status="MITIGATED", test_evidence="path disabled test")


@pytest.mark.parametrize("case", [
    {"status": "MITIGATED"}, {"status": "FIXED"}, {"status": "BLOCKED"}, {"package": "*"},
    {"document": {"digest": "other"}}, {"document": {"sha256": {}}}, {"version": "1.1"},
    {"reviewer": ""}, {"recheck": "2026-12-31T00:00:00Z"}, {"recheck": "2027-03-01T00:00:00Z"},
    {"document": {"advisories": []}}, {"evidence": ""}, {"upstream": "http://example.org"},
])
def test_incomplete_or_unapproved(case):
    with pytest.raises(ValueError):
        check(**case)
