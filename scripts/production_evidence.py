"""Validate operator-reviewed production records for a specific release.

These are consistency checks, not authentication of the reviewer or verification
of signatures. Protect the evidence directory on the trusted release builder.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import tarfile
from datetime import datetime, timezone
from pathlib import Path

import yaml

if __package__:
    from . import scan_evidence
else:
    import scan_evidence


# Each category has one explicit report per release, with positive observations.
CHECKS = {
    "auth-smoke": ("admin-read", "anonymous-denied", "cors-denied"),
    "target-cluster": ("install", "health", "routes", "rca"),
    "security-review": ("approval", "residual-risks", "controls"),
    "backup-restore": ("persistence", "backup", "restore", "integrity"),
    "signing": ("image-signatures", "chart-signature"),
    "openshift": ("restricted-v2", "scc", "route"),
}
PLACEHOLDER = re.compile(r"\b(?:TODO|TBD|placeholder|pending|unverified)\b|<[^>]+>", re.I)
HTTP_OUTCOMES = {"admin-read": r"2\d\d", "anonymous-denied": r"40[13]", "health": r"2\d\d"}
NEGATIVE_SIGNING = re.compile(
    r"\b(?:cannot sign|cosign unavailable|cosign not installed|failed|not completed|not signed|"
    r"not verified|signing unavailable|unsigned|verification failure)\b", re.I,
)


def _chart_metadata(data: bytes) -> dict:
    result = yaml.safe_load(data)
    if not isinstance(result, dict):
        raise ValueError("invalid chart metadata")
    # Helm serializes Chart.yaml again and folds description whitespace.
    result["description"] = " ".join(str(result.get("description", "")).split())
    return result


def _check_package(chart: Path, package: bytes) -> None:
    """Compare this chart's packaged files with the sources that passed the local checks."""
    files = {p.relative_to(chart.parent).as_posix(): p for p in chart.rglob("*") if p.is_file()}
    with tarfile.open(fileobj=io.BytesIO(package), mode="r:gz") as archive:
        for member in archive:
            source = files.pop(member.name, None)
            if source is None or not member.isfile() or source.is_symlink():
                raise ValueError("unexpected, duplicate or linked file in release chart")
            data = archive.extractfile(member).read()
            expected = source.read_bytes()
            if source == chart / "Chart.yaml":
                same = _chart_metadata(data) == _chart_metadata(expected)
            else:
                same = data.replace(b"\r\n", b"\n") == expected.replace(b"\r\n", b"\n")
            if not same:
                raise ValueError(f"packaged chart differs from source at {source.name}")
    if files:
        raise ValueError("release chart is missing files")


def identity(chart: Path, package: Path, images: dict[str, str | None]) -> dict:
    """Bind the reviewed chart archive and all versioned Docker images together."""
    if len(images) != 4:
        raise ValueError("expected four release images")
    data = package.read_bytes()
    _check_package(chart, data)
    metadata = _chart_metadata((chart / "Chart.yaml").read_bytes())
    version = metadata.get("appVersion")
    if version != metadata.get("version"):
        raise ValueError("chart and application versions must match")
    main = scan_evidence.production_tag(version)
    # All three main-repository variants must have the same origin.
    repos = {image.rsplit(":", 1)[0] for image in images
             if image.rsplit("/", 1)[-1] == "k8s-ai-agent:" + main}
    if len(repos) != 1:
        raise ValueError("missing or ambiguous production image version")
    repo, = repos
    expected = {f"{repo}:{tag}" for tag in (main, version + "-debug", version + "-curl")}
    remote = set(images) - expected
    if len(remote) != 1 or next(iter(remote)).rsplit("/", 1)[-1] != f"k8s-ai-remote-agent:{version}-hardened":
        raise ValueError("image variants must match the application version")
    digests = {}
    for image, pin in images.items():
        scan_evidence._key(image)
        digest = scan_evidence._inspect(image)
        if pin is not None and pin != digest:
            raise ValueError("Docker image differs from its chart pin")
        digests[image] = digest
    release = {"chart_sha256": hashlib.sha256(data).hexdigest(), "images": digests}
    canonical = json.dumps(release, sort_keys=True, separators=(",", ":")).encode()
    return {**release, "release_id": "sha256:" + hashlib.sha256(canonical).hexdigest()}


def _timestamp(value: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        raise ValueError("invalid evidence timestamp") from None
    if parsed.tzinfo is None:
        raise ValueError("evidence timestamps require a time zone")
    return parsed


def read_report(path: Path, category: str, release: dict, now: datetime | None = None) -> str:
    """Check the required fields and return the deployment target for cross-checking."""
    if not path.is_file() or path.is_symlink():
        raise ValueError("expected a regular evidence file")
    text = path.read_text(encoding="utf-8-sig")
    checks = CHECKS[category]
    required = {"category", "scope", "release", "target", "observed", "expires", "reviewer", "result", *checks}
    fields = {}
    for line in text.splitlines():
        key, separator, value = line.partition(":")
        key = key.strip().lower()
        if not separator or key not in required:
            continue
        if key in fields:
            raise ValueError(f"duplicate evidence field {key}")
        if not value.strip() or PLACEHOLDER.search(value):
            raise ValueError(f"empty or incomplete evidence field {key}")
        fields[key] = value.strip()
    if missing := required - fields.keys():
        raise ValueError("missing evidence fields " + ", ".join(sorted(missing)))
    if fields["category"] != category or fields["scope"] != "production" or fields["result"] != "PASS":
        raise ValueError("expected a passing production record for this category")
    if fields["release"] != release["release_id"]:
        raise ValueError("evidence belongs to another release")
    observed, expires = _timestamp(fields["observed"]), _timestamp(fields["expires"])
    now = now or datetime.now(timezone.utc)
    if observed > now + scan_evidence.CLOCK_SKEW or observed >= expires or expires <= now:
        raise ValueError("future, reversed or expired evidence window")
    for key in checks:
        status, _, observation = fields[key].partition(" ")
        if status != "PASS" or not observation.strip() or observation.strip().lower() in {"none", "n/a", "pass", "fail"}:
            raise ValueError(f"missing passing observation for {key}")
        if key in HTTP_OUTCOMES and not re.match(r"HTTP " + HTTP_OUTCOMES[key] + r"\s+\S", observation):
            raise ValueError(f"unexpected HTTP result or missing context for {key}")
    if category == "signing":
        if NEGATIVE_SIGNING.search(text):
            raise ValueError("signing was unsuccessful or incomplete")
        if release["chart_sha256"] not in fields["chart-signature"] or not all(
            digest in fields["image-signatures"] for digest in release["images"].values()
        ):
            raise ValueError("signatures do not cover the chart and all four images")
    return fields["target"]
