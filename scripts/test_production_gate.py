"""Regression tests for release evidence. No scanner, network or Docker access."""

import hashlib
import io
import json
import sys
import tarfile
from datetime import datetime, timedelta, timezone

import pytest

from scripts import production_gate as gate
from scripts import production_evidence as evidence
from scripts import scan_evidence as scans


IMAGE = "example/k8s-ai-agent:3.1.7-hardened"
DIGEST = "sha256:" + "a" * 64
OTHER = "sha256:" + "b" * 64
KEY = "k8s-ai-agent_3.1.7-hardened"


def _date(hours=0):
    return (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()


@pytest.fixture
def reports(monkeypatch):
    monkeypatch.setattr(scans, "_inspect", lambda image: DIGEST)
    repo, tag = IMAGE.split(":")
    source_id = "e076f810d1c692c4"
    docs = {
        "capture": {"image": IMAGE, "digest": DIGEST, "created": _date(),
                    "trivy": {"Version": "0.77.0", "VulnerabilityDB": {"UpdatedAt": _date(2)}}},
        "cdx": {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {
            "timestamp": _date(), "tools": {"components": [{"name": "syft", "version": "1.58.0"}]},
            "component": {"type": "container", "name": repo, "version": tag, "bom-ref": source_id},
        }, "components": [{"name": "python", "version": "3.15.3"}]},
        "trivy": {"SchemaVersion": 2, "Trivy": {"Version": "0.77.0"}, "ArtifactType": "container_image",
                  "CreatedAt": _date(), "Metadata": {"ImageID": DIGEST}, "ArtifactName": IMAGE,
                  "Results": [{"Target": IMAGE, "Class": "os-pkgs",
                               "Packages": [{"Name": "python", "Version": "3.15.3"}]}]},
    }
    for name in ("grype", "layers", "sbom"):
        # A containerd-backed Docker image uses its OCI index in repoDigests,
        # whereas CycloneDX encodes its source ID and tag in the same fields.
        target = ({"imageID": source_id, "manifestDigest": tag, "userInput": repo} if name == "sbom"
                  else {"imageID": OTHER, "repoDigests": [repo + "@" + DIGEST], "userInput": IMAGE})
        docs[name] = {
            "matches": [], "source": {"type": "image", "target": target},
            "descriptor": {"name": "grype", "version": "0.100.0", "timestamp": _date(),
                           "db": {"status": {"valid": True, "built": _date(3)}},
                           "configuration": {"only-fixed": False, "only-notfixed": False,
                                             "search": {"scope": "all-layers" if name == "layers" else "squashed"}}},
        }
    return docs


def _write(directory, docs):
    hashes = {}
    for name in scans.REPORTS:
        data = json.dumps(docs[name]).encode()
        (directory / f"{KEY}.{name}.json").write_bytes(data)
        hashes[name] = hashlib.sha256(data).hexdigest()
    (directory / f"{KEY}.capture.json").write_text(json.dumps({**docs["capture"], "sha256": hashes}))


def test_valid_report_set_and_pin(tmp_path, reports):
    _write(tmp_path, reports)
    assert scans.verify(IMAGE, tmp_path, DIGEST) == DIGEST
    with pytest.raises(ValueError, match="digest"):
        scans.verify(IMAGE, tmp_path, OTHER)


@pytest.mark.parametrize("name", ["capture", *scans.REPORTS])
def test_missing_evidence(tmp_path, reports, name):
    _write(tmp_path, reports)
    (tmp_path / f"{KEY}.{name}.json").unlink()
    with pytest.raises(FileNotFoundError):
        scans.verify(IMAGE, tmp_path)


@pytest.mark.parametrize("name", scans.REPORTS)
def test_empty_or_forged_zero_report_is_not_evidence(tmp_path, reports, name):
    reports[name] = {"matches": [], "Results": [], "components": []}
    _write(tmp_path, reports)
    with pytest.raises(ValueError, match="malformed"):
        scans.verify(IMAGE, tmp_path)


@pytest.mark.parametrize("name", ["grype", "layers", "sbom", "trivy"])
def test_any_raw_finding_blocks_even_if_unfixed_or_unknown(tmp_path, reports, name):
    if name == "trivy":
        reports[name]["Results"][0]["Vulnerabilities"] = [{"Severity": "UNKNOWN"}]
    else:
        reports[name]["matches"].append({"vulnerability": {"fix": {"state": "not-fixed"}}})
    _write(tmp_path, reports)
    with pytest.raises(ValueError, match=f"{name}=1"):
        scans.verify(IMAGE, tmp_path)


@pytest.mark.parametrize("name, path, value", [
    ("capture", "created", _date(25)),
    ("capture", "trivy.VulnerabilityDB.UpdatedAt", _date(73)),
    ("cdx", "metadata.timestamp", _date(25)),
    ("cdx", "components", []),
    ("cdx", "metadata.component.version", "3.1.6-hardened"),
    ("trivy", "CreatedAt", _date(-2)),
    ("trivy", "Metadata.ImageID", OTHER),
    ("trivy", "Results", []),
    ("grype", "descriptor.db.status.valid", False),
    ("grype", "descriptor.timestamp", _date(25)),
    ("grype", "source.target.repoDigests", []),
    ("grype", "descriptor.configuration.only-fixed", True),
    ("grype", "ignoredMatches", [{"vulnerability": {"id": "suppressed"}}]),
    ("grype", "descriptor.configuration.ignore", [{"vulnerability": "some-CVE"}]),
    ("layers", "descriptor.configuration.search.scope", "squashed"),
    ("layers", "descriptor.db.status.built", _date(73)),
    ("sbom", "source.target.imageID", "wrong-bom-ref"),
    ("sbom", "source.target.manifestDigest", "3.1.6-hardened"),
])
def test_reject_mixed_stale_filtered_or_empty_reports(tmp_path, reports, name, path, value):
    obj = reports[name]
    *keys, field = path.split(".")
    for key in keys:
        obj = obj[key]
    obj[field] = value
    _write(tmp_path, reports)
    with pytest.raises(ValueError):
        scans.verify(IMAGE, tmp_path)


def test_changed_report_and_retag_after_capture(tmp_path, reports, monkeypatch):
    _write(tmp_path, reports)
    (tmp_path / f"{KEY}.grype.json").write_text('{"matches":[]}')
    with pytest.raises(ValueError, match="changed grype"):
        scans.verify(IMAGE, tmp_path)
    _write(tmp_path, reports)
    monkeypatch.setattr(scans, "_inspect", lambda image: OTHER)
    with pytest.raises(ValueError, match="digest"):
        scans.verify(IMAGE, tmp_path)


@pytest.mark.parametrize("retagged", [False, True])
def test_capture_binds_receipt_only_while_tag_is_stable(tmp_path, reports, monkeypatch, retagged):
    _write(tmp_path, reports)
    if retagged:
        digests = iter([DIGEST, OTHER])
        monkeypatch.setattr(scans, "_inspect", lambda image: next(digests))

    def run(command, work, env, output=None):
        assert "pull" not in command
        assert "TRIVY_SEVERITY" not in env
        assert env["GRYPE_DB_AUTO_UPDATE"] == "false"
        if command[:2] == ["trivy", "image"]:
            assert "--skip-db-update" in command and "--image-src" in command
        data = reports[output] if output else reports["capture"]["trivy"]
        (work / (output or "version.json")).write_text(json.dumps(data))

    monkeypatch.setenv("TRIVY_SEVERITY", "HIGH")
    monkeypatch.setattr(scans, "_run", run)
    if retagged:
        with pytest.raises(ValueError, match="changed during scan"):
            scans.capture(IMAGE, tmp_path)
        assert not (tmp_path / f"{KEY}.capture.json").exists()
    else:
        scans.capture(IMAGE, tmp_path)
        assert scans.verify(IMAGE, tmp_path) == DIGEST


def test_offline_capture_never_pulls_missing_image(tmp_path, monkeypatch):
    def missing(command, **kwargs):
        assert command[:3] == ["docker", "image", "inspect"]
        return scans.subprocess.CompletedProcess(command, 1, stdout="")

    monkeypatch.setattr(scans.subprocess, "run", missing)
    with pytest.raises(ValueError, match="local Docker"):
        scans.capture(IMAGE, tmp_path)


def test_scan_only_enforces_all_four_images_without_running_repo_checks(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["production_gate", "--json", "--scans-only", "--scan-dir", str(tmp_path)])
    monkeypatch.setattr(gate, "_run", lambda *_: pytest.fail("unexpected repo check"))
    assert gate.main() == 2
    results = json.loads(capsys.readouterr().out)
    assert len(results) == 4
    assert all(g["status"] == "BLOCKED" for g in results)
    assert any("remote" in g["name"] for g in results)
    assert any("-debug" in g["name"] for g in results)
    assert any("-curl" in g["name"] for g in results)


@pytest.mark.parametrize("strict, expected", [(False, 0), (True, 2)])
def test_dev_gate_reports_external_blockers_and_strict_gate_fails(tmp_path, monkeypatch, strict, expected):
    monkeypatch.setattr(sys, "argv", ["production_gate", "--scan-dir", str(tmp_path)] + (["--strict"] if strict else []))
    monkeypatch.setattr(gate, "_run", lambda *_: (0, ""))
    monkeypatch.setattr(gate, "_external_evidence_gates", lambda *_: [])
    for name in ("_check_prod_values", "_check_product_support_assets", "_check_ha_truthfulness", "_check_openwebui_manifest"):
        monkeypatch.setattr(gate, name, lambda: gate.GateResult("PASS", "fixture", ""))
    assert gate.main() == expected


def _archive(root, output):
    with tarfile.open(output, "w:gz") as tar:
        for src in root.rglob("*"):
            if src.is_file():
                data = src.read_bytes()
                item = tarfile.TarInfo(src.relative_to(root.parent).as_posix())
                item.size = len(data)
                tar.addfile(item, io.BytesIO(data))


def test_release_identity_covers_chart_and_each_image(tmp_path, monkeypatch):
    chart = tmp_path / "chart"
    chart.mkdir()
    version = gate._load_yaml(gate.CHART / "Chart.yaml")["appVersion"]
    (chart / "Chart.yaml").write_text(f"name: chart\nversion: {version}\nappVersion: {version}\n")
    template = chart / "deployment.yaml"
    template.write_text("image: reviewed\n")
    package = tmp_path / "chart.tgz"
    _archive(chart, package)
    images = gate._release_images()
    ids = {k: pin or DIGEST for k, pin in images.items()}
    monkeypatch.setattr(scans, "_inspect", ids.__getitem__)
    original = evidence.identity(chart, package, images)
    assert original == evidence.identity(chart, package, dict(reversed(list(images.items()))))
    for image, pin in images.items():
        ids[image] = OTHER
        if pin:
            with pytest.raises(ValueError, match="pin"):
                evidence.identity(chart, package, images)
        else:
            assert original["release_id"] != evidence.identity(chart, package, images)["release_id"]
        ids[image] = pin or DIGEST
    template.write_text("image: changed\n")
    with pytest.raises(ValueError, match="differs"):
        evidence.identity(chart, package, images)
    _archive(chart, package)
    assert original["release_id"] != evidence.identity(chart, package, images)["release_id"]
    (chart / "extra").write_text("unexpected new source file")
    with pytest.raises(ValueError, match="missing"):
        evidence.identity(chart, package, images)


@pytest.fixture
def records(tmp_path, monkeypatch):
    """Synthetic receipts are isolated from the real evidence directory and builder."""
    release = {"release_id": DIGEST, "images": {IMAGE: OTHER}, "chart_sha256": "c" * 64}
    monkeypatch.setattr(gate, "_release_identity", lambda _: release)
    for category, checks in evidence.CHECKS.items():
        lines = [
            f"Category: {category}", "Scope: production", f"Release: {DIGEST}", "Target: test-cluster",
            f"Observed: {_date(1)}", f"Expires: {_date(-1)}", "Reviewer: example-reviewer", "Result: PASS",
        ]
        for check in checks:
            outcome = {"admin-read": "HTTP 200 ", "anonymous-denied": "HTTP 401 ", "health": "HTTP 200 "}.get(check, "")
            lines.append(f"{check}: PASS {outcome}controlled observation for {check}")
        if category == "signing":
            lines[-2] += " " + OTHER
            lines[-1] += " " + release["chart_sha256"]
        (tmp_path / f"{category}-test.md").write_text("\n".join(lines), encoding="utf-8")
    return tmp_path


def test_production_evidence_is_target_scoped_and_openshift_optional(records):
    assert all(g.status == "PASS" for g in gate._external_evidence_gates(True, records, None))
    (records / "openshift-test.md").unlink()
    assert gate._external_evidence_gates(True, records, None)[-1].status == "BLOCKED"
    assert len(gate._external_evidence_gates(False, records, None)) == 5
    path = records / "target-cluster-test.md"
    path.write_text(path.read_text().replace("test-cluster", "different-target"))
    assert all(g.status == "BLOCKED" for g in gate._external_evidence_gates(False, records, None))


@pytest.mark.parametrize("category, old, new", [
    ("auth-smoke", "Scope: production", "Scope: internal-lab"),
    ("auth-smoke", DIGEST, OTHER),
    ("auth-smoke", "admin-read: PASS", "admin-read: FAIL"),
    ("auth-smoke", "HTTP 401", "HTTP 200"),
    ("auth-smoke", "HTTP 200", "HTTP 403"),
    ("target-cluster", "HTTP 200", "HTTP 502"),
    ("target-cluster", "Result: PASS", "Result: FAIL"),
    ("target-cluster", "rca: PASS", "rca: PASS TODO"),
    ("security-review", "Reviewer: example-reviewer", "Reviewer: "),
    ("security-review", "Category: security-review", "Category: backup-restore"),
    ("security-review", "Result: PASS", "Result: FAIL\nResult: PASS"),
    ("backup-restore", "integrity: PASS", "unused: PASS"),
    ("backup-restore", "restore: PASS controlled observation for restore", "restore: PASS"),
    ("signing", "c" * 64, "d" * 64),
    ("signing", OTHER, DIGEST),
    ("signing", "Result: PASS", "Result: PASS\nArtifact unsigned"),
])
def test_block_invalid_production_record(records, category, old, new):
    path = records / f"{category}-test.md"
    original = path.read_text()
    assert old in original
    path.write_text(original.replace(old, new))
    failures = [r.name for r in gate._external_evidence_gates(True, records, None) if r.status != "PASS"]
    assert failures == [gate._RECORDS[category]]


@pytest.mark.parametrize("field, timestamp", [
    ("Expires", _date(0.5)), ("Observed", _date(-0.5)), ("Observed", "2026-12-01"), ("Expires", "later"),
])
def test_require_current_explicit_evidence_window(records, field, timestamp):
    path = records / "auth-smoke-test.md"
    lines = [f"{field}: {timestamp}" if line.startswith(field + ":") else line for line in path.read_text().splitlines()]
    path.write_text("\n".join(lines))
    assert gate._external_evidence_gates(False, records, None)[0].status == "BLOCKED"


def test_uncategorized_text_and_competing_records_never_pass(records):
    bad = records / "auth-smoke-new.txt"
    bad.write_text("This is a local dry run. All controls failed.")
    assert gate._external_evidence_gates(False, records, None)[0].status == "BLOCKED"
    (records / "auth-smoke-test.md").unlink()
    assert gate._external_evidence_gates(False, records, None)[0].status == "BLOCKED"


def test_no_docker_or_chart_dependency_when_external_files_are_missing(tmp_path, monkeypatch):
    monkeypatch.setattr(gate, "_release_identity", lambda _: pytest.fail("no release lookup expected"))
    gates = gate._external_evidence_gates(False, tmp_path, None)
    assert len(gates) == 5 and all(g.status == "BLOCKED" for g in gates)


def test_identity_mode_cannot_replace_strict_validation(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["production_gate", "--strict", "--release-identity"])
    with pytest.raises(SystemExit) as exc:
        gate.main()
    assert exc.value.code != 0


def test_cannot_swap_in_clean_scans_of_another_reviewed_image(tmp_path, monkeypatch):
    reviewed = {image: pin or DIGEST for image, pin in gate._release_images().items()}
    swapped = next(image for image in reviewed if image.endswith("-debug"))
    monkeypatch.setattr(scans, "verify", lambda image, *args: OTHER if image == swapped else reviewed[image])
    results = gate._scan_gates(tmp_path, reviewed=reviewed)
    assert [g.name for g in results if g.status == "BLOCKED"] == [f"SBOM and raw scans for {swapped}"]


@pytest.mark.parametrize("version,main", [("3.1.8", "3.1.8-hardened"), ("3.1.10", "3.1.10")])
def test_image_tag_transition(tmp_path, monkeypatch, version, main):
    chart = tmp_path / "chart"
    chart.mkdir()
    metadata = chart / "Chart.yaml"
    metadata.write_text(f"name: chart\nversion: {version}\nappVersion: {version}\n")
    package = tmp_path / "chart.tgz"
    _archive(chart, package)
    refs = [f"example/k8s-ai-agent:{tag}" for tag in (main, version + "-debug", version + "-curl")]
    refs.append(f"example/k8s-ai-remote-agent:{version}-hardened")
    monkeypatch.setattr(scans, "_inspect", lambda _: DIGEST)
    assert evidence.identity(chart, package, dict.fromkeys(refs))["images"] == dict.fromkeys(refs, DIGEST)
    for image in refs:
        changed = dict.fromkeys(refs)
        del changed[image]
        changed[image.replace(version, "3.1.7")] = None
        with pytest.raises(ValueError):
            evidence.identity(chart, package, changed)
    metadata.write_text(f"name: chart\nversion: 3.1.7\nappVersion: {version}\n")
    _archive(chart, package)
    with pytest.raises(ValueError, match="versions must match"):
        evidence.identity(chart, package, dict.fromkeys(refs))


@pytest.mark.parametrize("image", [
    "example/k8s-ai-agent:3.1.8", "example/k8s-ai-agent:3.1.10-hardened",
    "example/k8s-ai-remote-agent:3.1.10", "example/k8s-ai-agent:3.1.10-other",
    "example/k8s-ai-agent:03.1.10", "example/k8s-ai-agent:latest",
])
def test_invalid_release_tag(image):
    with pytest.raises(ValueError):
        scans._key(image)
