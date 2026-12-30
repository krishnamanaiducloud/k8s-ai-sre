"""Capture and check unfiltered, local Docker release evidence.

CycloneDX records the Syft source ID, not the Docker digest. Bind it to the
other reports at capture time and verify that Grype actually read that BOM.
Checksums guard against mixed/changed files, not a malicious evidence author.
Run capture on a trusted builder and protect the evidence like the image.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path


REPORTS = ("cdx", "trivy", "grype", "sbom", "layers")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
SCAN_AGE = timedelta(hours=24)
DB_AGE = timedelta(hours=72)
CLOCK_SKEW = timedelta(minutes=5)


def _require(condition, detail):
    if not condition:
        raise ValueError(detail)


def production_tag(version: str) -> str:
    """The main image uses a bare version starting with 3.1.10."""
    _require(isinstance(version, str) and re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", version),
             "expected a stable application version")
    return version if tuple(map(int, version.split("."))) >= (3, 1, 10) else f"{version}-hardened"


def _key(image):
    match = re.fullmatch(r"([a-z0-9][a-z0-9./_-]*):([0-9]+\.[0-9]+\.[0-9]+)(?:-(hardened|debug|curl))?", image)
    _require(match, "expected a versioned release image")
    repo, version, variant = match.groups()
    main_tag = production_tag(version)
    name = repo.rsplit("/", 1)[-1]
    if variant is None:
        _require(name == "k8s-ai-agent" and version == main_tag, "invalid production image tag")
    elif name == "k8s-ai-agent" and variant == "hardened":
        _require(main_tag == version + "-hardened", "invalid legacy production image tag")
    return image.rsplit("/", 1)[-1].replace(":", "_")


def _inspect(image):
    result = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", image],
        capture_output=True, text=True, timeout=30,
    )
    digest = result.stdout.strip()
    _require(result.returncode == 0 and DIGEST.fullmatch(digest), f"{image} must already exist in local Docker")
    return digest


def _unique(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, "duplicate JSON field")
        result[key] = value
    return result


def _json(data):
    result = json.loads(data, object_pairs_hook=_unique)
    _require(isinstance(result, dict), "expected a JSON object")
    return result


def _fresh(stamp, label, now, max_age=SCAN_AGE):
    parsed = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    _require(parsed.tzinfo and -CLOCK_SKEW <= now - parsed <= max_age, f"stale or future {label}")
    return parsed


def _run(command, work, env, output=None):
    with (work / (output or "version.json")).open("wb") as stream:
        result = subprocess.run(command, cwd=work, env=env, stdout=stream, stderr=subprocess.PIPE, timeout=900)
    _require(result.returncode == 0, f"{command[0]} {output or 'version'} failed (exit {result.returncode})")


def capture(image: str, directory: Path) -> None:
    """Scan one local tag offline. Publish the receipt last, only after all tools succeed."""
    key = _key(image)
    directory = Path(directory).resolve()
    directory.mkdir(parents=True, exist_ok=True)
    receipt = directory / f"{key}.capture.json"
    receipt.unlink(missing_ok=True)
    digest = _inspect(image)
    # Disallow scanner environment overrides such as TRIVY_SEVERITY or GRYPE_ONLY_FIXED.
    env = {k: v for k, v in os.environ.items() if not k.startswith(("TRIVY_", "GRYPE_", "SYFT_"))
           or k in {"TRIVY_CACHE_DIR", "GRYPE_DB_CACHE_DIR", "SYFT_CACHE_DIR"}}
    env.update(GRYPE_DB_AUTO_UPDATE="false", GRYPE_CHECK_FOR_APP_UPDATE="false",
               SYFT_CHECK_FOR_APP_UPDATE="false", TRIVY_DISABLE_TELEMETRY="true")
    with tempfile.TemporaryDirectory(dir=directory) as temp:
        work = Path(temp)
        # Do not inherit local ignore files or per-user scanner policies.
        (work / "clean.yaml").write_text("{}\n", encoding="utf-8")
        _run(["trivy", "version", "--format", "json"], work, env)
        version = _json((work / "version.json").read_bytes())
        target = "docker:" + image
        _run(["syft", "--config", "clean.yaml", target, "-o", "cyclonedx-json"], work, env, "cdx")
        _run(["trivy", "image", "--image-src", "docker", "--skip-db-update", "--skip-java-db-update",
              "--skip-version-check", "--offline-scan", "--scanners", "vuln", "--list-all-pkgs",
              "--format", "json", image], work, env, "trivy")
        for name, source, scope in (("grype", target, "squashed"), ("sbom", "sbom:cdx", "squashed"),
                                    ("layers", target, "all-layers")):
            _run(["grype", "--config", "clean.yaml", "--scope", scope, source, "-o", "json"], work, env, name)
        _require(digest == _inspect(image), "image changed during scan")
        hashes = {name: hashlib.sha256((work / name).read_bytes()).hexdigest() for name in REPORTS}
        record = {"image": image, "digest": digest, "created": datetime.now(timezone.utc).isoformat(),
                  "sha256": hashes, "trivy": version}
        for name in REPORTS:
            (work / name).replace(directory / f"{key}.{name}.json")
        (work / "capture").write_text(json.dumps(record, indent=2), encoding="utf-8")
        (work / "capture").replace(receipt)


def _inventory(bom, image):
    meta = bom["metadata"]
    component = meta["component"]
    repo, tag = image.rsplit(":", 1)
    _require(bom["bomFormat"] == "CycloneDX" and bom["specVersion"] and component["type"] == "container"
             and component["name"].removeprefix("docker.io/") == repo.removeprefix("docker.io/")
             and component["version"] == tag and component["bom-ref"], "wrong CycloneDX image")
    _require(any(tool["name"] == "syft" and tool["version"] for tool in meta["tools"]["components"]),
             "missing Syft provenance")
    _require(isinstance(bom["components"], list) and any(c.get("name") and c.get("version") for c in bom["components"]),
             "empty CycloneDX inventory")
    return component["bom-ref"]


def _trivy(report, record):
    _require(report["SchemaVersion"] == 2 and report["ArtifactType"] == "container_image"
             and report["ArtifactName"] == record["image"] and report["Metadata"]["ImageID"] == record["digest"]
             and report["Trivy"]["Version"] == record["trivy"]["Version"], "Trivy image or version mismatch")
    results = report["Results"]
    _require(isinstance(results, list) and any(
        r.get("Class") in {"os-pkgs", "lang-pkgs"} and isinstance(r.get("Packages"), list)
        and any(p.get("Name") and p.get("Version") for p in r["Packages"]) for r in results),
        "empty Trivy package inventory")
    count = 0
    for result in results:
        _require(result.get("Target") and isinstance(result.get("Vulnerabilities", []), list)
                 and not result.get("ExperimentalModifiedFindings") and not result.get("ModifiedFindings"),
                 "invalid or suppressed Trivy results")
        count += len(result.get("Vulnerabilities", []))
    return count


def _grype(report, name, record, bom_ref, now):
    descriptor = report["descriptor"]
    status = descriptor["db"]["status"]
    config = descriptor["configuration"]
    _require(descriptor["name"] == "grype" and descriptor["version"] and status["valid"] is True,
             f"{name} lacks a valid Grype database")
    _fresh(status["built"], f"{name} database", now, DB_AGE)
    _require(config["search"]["scope"] == ("all-layers" if name == "layers" else "squashed"),
             f"wrong {name} scope")
    _require(config["only-fixed"] is False and config["only-notfixed"] is False
             and not any(config.get(k) for k in ("ignore-wontfix", "exclude", "vex-documents", "ignore-states"))
             and not report.get("ignoredMatches"), f"filtered {name} results")
    # Grype injects four built-in Linux kernel header exclusions, even with an empty config.
    for rule in config.get("ignore", []):
        _require(rule.get("match-type") == "exact-indirect-match" and not rule.get("vulnerability")
                 and rule["package"]["name"] in {"kernel-headers", "linux(-.*)?-headers-.*",
                                                "linux-libc-dev", "linux-kbuild-.*"}, f"custom {name} ignore rule")
    target = report["source"]["target"]
    _require(report["source"]["type"] == "image" and isinstance(report["matches"], list), f"invalid {name} report")
    repo, tag = record["image"].rsplit(":", 1)
    if name == "sbom":
        _require(target["imageID"] == bom_ref and target["manifestDigest"] == tag
                 and target["userInput"].removeprefix("docker.io/") == repo.removeprefix("docker.io/"),
                 "Grype did not scan this CycloneDX inventory")
    else:
        # Docker's containerd store returns the OCI index digest. Grype may put
        # this in repoDigests while imageID is the platform's config digest.
        repo_digest = repo.removeprefix("docker.io/") + "@" + record["digest"]
        _require(target["userInput"] == record["image"] and DIGEST.fullmatch(target["imageID"])
                 and (target["imageID"] == record["digest"] or
                      repo_digest in [d.removeprefix("docker.io/") for d in target["repoDigests"]]),
                 f"wrong {name} image digest")
    return len(report["matches"])


def verify(image: str, directory: Path, expected_digest: str | None = None) -> str:
    """Return the verified local Docker ID, or raise on any missing or unsafe evidence."""
    key = _key(image)
    directory = Path(directory)
    try:
        record = _json((directory / f"{key}.capture.json").read_bytes())
        digest = record["digest"]
        _require(record["image"] == image and DIGEST.fullmatch(digest) and
                 (expected_digest is None or digest == expected_digest) and digest == _inspect(image),
                 "scan digest differs from release image")
        now = datetime.now(timezone.utc)
        created = _fresh(record["created"], "capture", now)
        _fresh(record["trivy"]["VulnerabilityDB"]["UpdatedAt"], "Trivy database", now, DB_AGE)
        reports = {}
        for name in REPORTS:
            raw = (directory / f"{key}.{name}.json").read_bytes()
            _require(hashlib.sha256(raw).hexdigest() == record["sha256"][name], f"changed {name} report")
            data = reports[name] = _json(raw)
            stamp = (data["metadata"]["timestamp"] if name == "cdx" else
                     data["CreatedAt"] if name == "trivy" else data["descriptor"]["timestamp"])
            _require(_fresh(stamp, name, now) <= created + CLOCK_SKEW, f"{name} postdates capture")
        bom_ref = _inventory(reports["cdx"], image)
        counts = {"trivy": _trivy(reports["trivy"], record)}
        for name in ("grype", "sbom", "layers"):
            counts[name] = _grype(reports[name], name, record, bom_ref, now)
        if any(counts.values()):
            assessment = directory / f"{key}.vex.json"
            _require(assessment.is_file(), "raw findings " + ", ".join(f"{k}={v}" for k, v in counts.items()))
            if __package__:
                from .vex_policy import verify_assessments
            else:
                from vex_policy import verify_assessments
            verify_assessments(record, reports, _json(assessment.read_bytes()), now)
        return digest
    except (KeyError, TypeError, AttributeError, OverflowError, json.JSONDecodeError) as exc:
        raise ValueError(f"malformed release scan evidence ({type(exc).__name__})") from exc
