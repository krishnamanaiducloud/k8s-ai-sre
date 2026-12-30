"""Exercise release safeguards without calling Docker, Helm or a registry."""

import sys

import pytest

from scripts import release_prepare as release


def test_aligned_chart_and_image_versions(tmp_path, monkeypatch):
    monkeypatch.setattr(release, "CHART", tmp_path)
    values = tmp_path / "values.yaml"
    values.write_text("image:\n  tag: 3.1.8-hardened\n", encoding="utf-8")
    assert release._release_tags("3.1.8", "3.1.8") == ("3.1.8-hardened", "3.1.8-debug")
    with pytest.raises(SystemExit, match="versions must match"):
        release._release_tags("3.1.9", "3.1.8")
    for wrong in ("latest", "latest-debug", "3.1.7-hardened", "3.1.8-debug"):
        values.write_text(f"image:\n  tag: {wrong}\n", encoding="utf-8")
        with pytest.raises(SystemExit):
            release._release_tags("3.1.8", "3.1.8")


def test_unapproved_or_failed_gate_prevents_publish(tmp_path, monkeypatch):
    calls = []

    def record(cmd, **kwargs):
        calls.append(cmd)
        if "scripts/production_gate.py" in cmd:
            raise SystemExit("gate failed")
        return 0

    monkeypatch.setattr(release, "_run", record)
    monkeypatch.setattr(release, "_run_helm", record)
    monkeypatch.setattr(release.shutil, "which", lambda name: name)
    args = ["release_prepare.py", "--publish", "--skip-image", "--output", str(tmp_path),
            "--registry", "docker.io", "--namespace", "mohankrishna999", "--image-name", "k8s-ai-agent"]
    monkeypatch.setattr(sys, "argv", args)
    monkeypatch.delenv("RELEASE_PUBLISH", raising=False)
    with pytest.raises(SystemExit, match="RELEASE_PUBLISH"):
        release.main()
    assert not calls
    monkeypatch.setenv("RELEASE_PUBLISH", "true")
    monkeypatch.setattr(sys, "argv", [*args, "--skip-validate"])
    with pytest.raises(SystemExit, match="validation"):
        release.main()
    assert not calls
    monkeypatch.setattr(sys, "argv", args)
    with pytest.raises(SystemExit, match="previously prepared"):
        release.main()
    assert not calls
    archive = tmp_path / f"k8s-ai-sre-{release._chart_field('version')}.tgz"
    archive.write_bytes(b"prepared archive")
    with pytest.raises(SystemExit, match="gate failed"):
        release.main()
    assert "--strict" in calls[-1]
    assert calls[-1][calls[-1].index("--chart-package") + 1] == str(archive)
    assert all("package" not in command for command in calls)
    assert all("push" not in command for command in calls)
    helper = (tmp_path / "publish-commands.sh").read_text(encoding="utf-8")
    assert "release_prepare.py --publish" in helper
    assert "docker push" not in helper and "helm push" not in helper


def test_publish_rejects_replaced_archive_and_preserves_selected_evidence(tmp_path, monkeypatch):
    """All commands are recorded in memory, without access to any registry."""
    calls = []
    archive = tmp_path / f"k8s-ai-sre-{release._chart_field('version')}.tgz"
    archive.write_bytes(b"reviewed artifact")

    def record(cmd, **kwargs):
        calls.append(cmd)
        if "scripts/production_gate.py" in cmd:
            archive.write_bytes(b"changed archive")

    monkeypatch.setattr(release, "_run", record)
    monkeypatch.setattr(release, "_run_helm", record)
    monkeypatch.setattr(release.shutil, "which", lambda name: name)
    monkeypatch.setenv("RELEASE_PUBLISH", "true")
    reports = tmp_path / "records"
    args = ["release_prepare.py", "--publish", "--skip-image", "--output", str(tmp_path),
            "--registry", "docker.io", "--namespace", "mohankrishna999", "--image-name", "k8s-ai-agent",
            "--evidence-dir", str(reports), "--include-openshift"]
    monkeypatch.setattr(sys, "argv", args)
    with pytest.raises(SystemExit, match="changed during"):
        release.main()
    assert "--include-openshift" in calls[-1]
    assert calls[-1][calls[-1].index("--evidence-dir") + 1] == str(reports.resolve())
    assert all("push" not in cmd for cmd in calls)
    helper = (tmp_path / "publish-commands.sh").read_text(encoding="utf-8")
    assert "--include-openshift" in helper and "--evidence-dir" in helper
