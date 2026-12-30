import json
import logging
import os
import platform
import re
import shutil
import subprocess
import stat
import time
import zipfile
import tarfile
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

# Enterprise-grade scan cache to avoid repeated expensive scans
_SCAN_CACHE: Dict[str, Dict] = {}
_CACHE_TTL = 3600  # 1 hour cache TTL

# Environment-controlled insecure flag (mutable for runtime toggle)
_TRIVY_INSECURE: bool = os.getenv("TRIVY_INSECURE", "false").lower() == "true"

# Trivy version and install location
_TRIVY_VERSION = os.getenv("TRIVY_VERSION", "")  # empty = auto-detect latest
_TRIVY_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".trivy")
_TRIVY_BIN: Optional[str] = None  # resolved path to trivy binary
_RESOLVED_VERSION: Optional[str] = None  # cached latest version

# Private registry credentials (runtime-mutable, never persisted to disk)
_REGISTRY_CREDS: Dict[str, str] = {}
# keys: "registry" (optional prefix), "username", "password"


def get_insecure() -> bool:
    """Return current insecure flag."""
    return _TRIVY_INSECURE


def set_insecure(value: bool) -> None:
    """Toggle insecure mode and flush scan cache so next scan uses new flag."""
    global _TRIVY_INSECURE
    _TRIVY_INSECURE = bool(value)
    _SCAN_CACHE.clear()
    log.info("trivy_scanner: insecure=%s, cache flushed", _TRIVY_INSECURE)


def get_registry_creds() -> Dict[str, str]:
    """Return current registry credentials (password masked)."""
    if not _REGISTRY_CREDS:
        return {}
    return {
        "registry": _REGISTRY_CREDS.get("registry", ""),
        "username": _REGISTRY_CREDS.get("username", ""),
        "password_set": bool(_REGISTRY_CREDS.get("password")),
    }


def set_registry_creds(registry: str, username: str, password: str) -> None:
    """Store private registry credentials and flush scan cache."""
    global _REGISTRY_CREDS
    _REGISTRY_CREDS = {"registry": registry.strip(), "username": username.strip(), "password": password}
    _SCAN_CACHE.clear()
    log.info("trivy_scanner: registry creds set for %s@%s, cache flushed", username, registry)


def clear_registry_creds() -> None:
    """Remove stored registry credentials and flush scan cache."""
    global _REGISTRY_CREDS
    _REGISTRY_CREDS = {}
    _SCAN_CACHE.clear()
    log.info("trivy_scanner: registry creds cleared, cache flushed")


# ---------------------------------------------------------------------------
# Auto-download + availability
# ---------------------------------------------------------------------------

_FALLBACK_VERSION = "0.58.2"  # used only if GitHub API is unreachable


def _resolve_version() -> str:
    """
    Resolve which trivy version to download.
    Priority: TRIVY_VERSION env var → GitHub latest release → hardcoded fallback.
    """
    global _RESOLVED_VERSION

    # 1. Env var pin
    if _TRIVY_VERSION:
        return _TRIVY_VERSION

    # 2. Cached from previous call
    if _RESOLVED_VERSION:
        return _RESOLVED_VERSION

    # 3. Query GitHub API for latest release
    try:
        import requests as _requests

        resp = _requests.get(
            "https://api.github.com/repos/aquasecurity/trivy/releases/latest",
            headers={"Accept": "application/vnd.github+json"},
            timeout=10,
        )
        resp.raise_for_status()
        tag = resp.json().get("tag_name", "")
        # tag is "v0.58.2" → strip leading "v"
        version = tag.lstrip("v")
        if version:
            _RESOLVED_VERSION = version
            log.info("trivy_scanner: resolved latest version: %s", version)
            return version
    except Exception as exc:
        log.warning("trivy_scanner: failed to fetch latest version from GitHub: %s", exc)

    # 4. Fallback
    _RESOLVED_VERSION = _FALLBACK_VERSION
    log.info("trivy_scanner: using fallback version: %s", _FALLBACK_VERSION)
    return _FALLBACK_VERSION


def _detect_platform() -> tuple:
    """Detect OS and architecture for trivy download URL."""
    system = platform.system().lower()  # linux, darwin, windows
    machine = platform.machine().lower()

    # Normalize arch
    if machine in ("x86_64", "amd64"):
        arch = "64bit"
    elif machine in ("aarch64", "arm64"):
        arch = "ARM64"
    elif machine in ("armv7l", "armv6l"):
        arch = "ARM"
    else:
        arch = "64bit"  # default

    # Normalize OS name for trivy release filenames
    if system == "darwin":
        os_name = "macOS"
    elif system == "windows":
        os_name = "Windows"
    else:
        os_name = "Linux"

    return os_name, arch


def _build_download_url(version: str) -> tuple:
    """Build GitHub release URL and expected archive extension."""
    os_name, arch = _detect_platform()

    if os_name == "Windows":
        filename = f"trivy_{version}_{os_name}-{arch}.zip"
    else:
        filename = f"trivy_{version}_{os_name}-{arch}.tar.gz"

    url = f"https://github.com/aquasecurity/trivy/releases/download/v{version}/{filename}"
    return url, filename


def _download_trivy() -> Optional[str]:
    """
    Download trivy binary to _TRIVY_DIR. Returns path to binary or None.
    Idempotent — skips if binary already exists and is executable.
    """
    global _TRIVY_BIN

    os.makedirs(_TRIVY_DIR, exist_ok=True)

    system = platform.system().lower()
    bin_name = "trivy.exe" if system == "windows" else "trivy"
    bin_path = os.path.join(_TRIVY_DIR, bin_name)

    # Already downloaded?
    if os.path.isfile(bin_path):
        try:
            proc = subprocess.run([bin_path, "--version"], capture_output=True, text=True, timeout=10)
            if proc.returncode == 0:
                _TRIVY_BIN = bin_path
                log.info("trivy_scanner: using cached binary at %s", bin_path)
                return bin_path
        except Exception:
            # Binary exists but broken — re-download
            os.remove(bin_path)

    url, filename = _build_download_url(_resolve_version())
    archive_path = os.path.join(_TRIVY_DIR, filename)

    log.info("trivy_scanner: downloading trivy v%s from %s", _resolve_version(), url)

    try:
        import requests as _requests

        resp = _requests.get(url, stream=True, timeout=120)
        resp.raise_for_status()

        with open(archive_path, "wb") as f:
            for chunk in resp.iter_content(chunk_size=8192):
                f.write(chunk)

        log.info("trivy_scanner: downloaded %s (%d bytes)", filename, os.path.getsize(archive_path))
    except Exception as exc:
        log.error("trivy_scanner: download failed: %s", exc)
        # Clean up partial download
        if os.path.exists(archive_path):
            os.remove(archive_path)
        return None

    # Extract
    try:
        if archive_path.endswith(".zip"):
            with zipfile.ZipFile(archive_path, "r") as zf:
                # Find the trivy binary inside the zip
                for name in zf.namelist():
                    if os.path.basename(name) == bin_name:
                        # Extract to _TRIVY_DIR
                        with zf.open(name) as src, open(bin_path, "wb") as dst:
                            dst.write(src.read())
                        break
                else:
                    # No nested path — just extract all
                    zf.extractall(_TRIVY_DIR)
        elif archive_path.endswith(".tar.gz"):
            with tarfile.open(archive_path, "r:gz") as tf:
                for member in tf.getmembers():
                    if os.path.basename(member.name) == bin_name:
                        member.name = bin_name  # flatten path
                        tf.extract(member, _TRIVY_DIR)
                        break
                else:
                    tf.extractall(_TRIVY_DIR)
    except Exception as exc:
        log.error("trivy_scanner: extraction failed: %s", exc)
        return None
    finally:
        # Clean up archive
        if os.path.exists(archive_path):
            os.remove(archive_path)

    # Make executable on Unix
    if system != "windows" and os.path.isfile(bin_path):
        st = os.stat(bin_path)
        os.chmod(bin_path, st.st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)

    if not os.path.isfile(bin_path):
        log.error("trivy_scanner: binary not found after extraction at %s", bin_path)
        return None

    # Verify
    try:
        proc = subprocess.run([bin_path, "--version"], capture_output=True, text=True, timeout=10)
        if proc.returncode == 0:
            _TRIVY_BIN = bin_path
            log.info("trivy_scanner: installed trivy v%s at %s", _resolve_version(), bin_path)
            return bin_path
        else:
            log.error("trivy_scanner: binary verification failed: %s", proc.stderr)
            return None
    except Exception as exc:
        log.error("trivy_scanner: binary verification failed: %s", exc)
        return None


def _resolve_trivy_bin() -> Optional[str]:
    """Resolve trivy binary: check PATH first, then local install, then download."""
    global _TRIVY_BIN

    if _TRIVY_BIN and os.path.isfile(_TRIVY_BIN):
        return _TRIVY_BIN

    # 1. Check system PATH
    system_bin = shutil.which("trivy")
    if system_bin:
        _TRIVY_BIN = system_bin
        return system_bin

    # 2. Check local install dir
    system = platform.system().lower()
    bin_name = "trivy.exe" if system == "windows" else "trivy"
    local_bin = os.path.join(_TRIVY_DIR, bin_name)
    if os.path.isfile(local_bin):
        _TRIVY_BIN = local_bin
        return local_bin

    # 3. Auto-download
    skip_download = os.getenv("TRIVY_SKIP_DOWNLOAD", "false").lower() == "true"
    if skip_download:
        log.info("trivy_scanner: TRIVY_SKIP_DOWNLOAD=true, skipping auto-download")
        return None

    return _download_trivy()


def is_available() -> bool:
    """Returns True when trivy binary is available (on PATH or auto-downloaded)."""
    return _resolve_trivy_bin() is not None


# ---------------------------------------------------------------------------
# Image reference helpers — Docker Hub detection + mirror rewrite.
# ---------------------------------------------------------------------------

# Google's public pull-through mirror of Docker Hub. Anonymous pulls work
# without rate limits, which solves the UNAUTHORIZED error you get when
# Docker Hub rate-limits an agent pod running behind shared egress NAT.
# Override via TRIVY_DOCKERHUB_MIRROR (set empty string to disable).
_DOCKERHUB_MIRROR = os.getenv("TRIVY_DOCKERHUB_MIRROR", "mirror.gcr.io").strip()


def _registry_host_of(image: str) -> str:
    """Return the registry hostname portion of an image reference.

    Docker convention: an image reference without '/' is always a bare Docker
    Hub image (the ':' in "nginx:1.25" is the tag, not a registry port). With
    a '/', the first segment is a registry iff it contains a '.' or ':' or is
    'localhost'; otherwise it's a Docker Hub user/repo.
        nginx:1.25                        -> docker.io
        library/nginx:1.25                -> docker.io
        myorg/app:v1                      -> docker.io
        ghcr.io/owner/app:tag             -> ghcr.io
        myregistry.example.com:5000/app   -> myregistry.example.com:5000
    """
    if not image:
        return ""
    # No '/' → bare Docker Hub image (the ':' is a tag, not a registry port).
    if "/" not in image:
        return "docker.io"
    first = image.split("/", 1)[0]
    if "." in first or ":" in first or first == "localhost":
        return first
    return "docker.io"


def _is_dockerhub(image: str) -> bool:
    return _registry_host_of(image) == "docker.io"


def _rewrite_to_dockerhub_mirror(image: str) -> str:
    """Rewrite a Docker Hub image reference to use the configured mirror.

    Returns the rewritten image, or the original if it's not on Docker Hub
    or no mirror is configured.
    """
    if not _DOCKERHUB_MIRROR or not _is_dockerhub(image):
        return image
    # Strip any explicit docker.io/ prefix
    stripped = image
    for prefix in ("docker.io/", "index.docker.io/", "registry-1.docker.io/"):
        if stripped.startswith(prefix):
            stripped = stripped[len(prefix) :]
            break
    # Bare repo like "nginx:1.25" implicitly means "library/nginx:1.25"
    if "/" not in stripped.split(":")[0]:
        stripped = f"library/{stripped}"
    return f"{_DOCKERHUB_MIRROR}/{stripped}"


def _creds_apply_to(image: str) -> bool:
    """Return True if registered credentials should be applied to this image.

    Only apply creds when:
      - A registry was registered (not a catch-all "*"), AND
      - The image's registry host matches the registered hostname.

    This prevents leaking private-registry creds to docker.io (the root cause
    of the 'UNAUTHORIZED: authentication required' error on public images).
    """
    if not (_REGISTRY_CREDS.get("username") and _REGISTRY_CREDS.get("password")):
        return False
    registered = (_REGISTRY_CREDS.get("registry") or "").strip().lower()
    if not registered or registered in ("*", "docker.io", "index.docker.io"):
        # Explicit Docker Hub creds or a catch-all → apply everywhere.
        return True
    img_host = _registry_host_of(image).lower()
    # Allow prefix match so "ghcr.io" registered works for "ghcr.io/owner/repo"
    # and "myregistry.example.com:5000" registered matches the same.
    return img_host == registered or img_host.startswith(registered + "/")


def _run_trivy(
    args: List[str],
    timeout: int = 300,
    retries: int = 2,
    image: str = "",
) -> subprocess.CompletedProcess:
    """Run trivy with retry logic, insecure flag, and scoped registry credentials.

    Credentials are only injected when the target image matches the registered
    registry (see `_creds_apply_to`). This prevents 401 errors when pulling
    public images while credentials for a private registry are configured.
    """
    trivy_bin = _resolve_trivy_bin()
    if not trivy_bin:
        raise RuntimeError("Trivy binary not available")

    cmd = [trivy_bin]
    if _TRIVY_INSECURE:
        cmd.append("--insecure")

    # Inject private registry credentials only when they apply to `image`.
    env = os.environ.copy()
    # Strip any pre-existing TRIVY_USERNAME/PASSWORD from process env so they
    # can't leak to unrelated registries.
    env.pop("TRIVY_USERNAME", None)
    env.pop("TRIVY_PASSWORD", None)
    if _creds_apply_to(image):
        env["TRIVY_USERNAME"] = _REGISTRY_CREDS["username"]
        env["TRIVY_PASSWORD"] = _REGISTRY_CREDS["password"]
        log.debug(
            "trivy_scanner: applying registered creds for image %s (registry=%s)",
            image or "?",
            _REGISTRY_CREDS.get("registry", "*"),
        )

    for attempt in range(retries + 1):
        try:
            return subprocess.run(
                cmd + args,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=env,
            )
        except subprocess.TimeoutExpired:
            if attempt == retries:
                log.warning("trivy_scanner: timeout after %ds (retries exhausted)", timeout)
                raise
            log.warning("trivy_scanner: timeout, retry %d/%d", attempt + 1, retries)
            time.sleep(2**attempt)  # exponential backoff
        except Exception as exc:
            if attempt == retries:
                log.error("trivy_scanner: scan failed: %s", exc)
                raise
            log.warning("trivy_scanner: attempt %d failed: %s", attempt + 1, exc)
            time.sleep(1)


# ---------------------------------------------------------------------------
# Image vulnerability scan
# ---------------------------------------------------------------------------


def scan_image(image: str, severity: str = "UNKNOWN,LOW,MEDIUM,HIGH,CRITICAL", limit: int = 10) -> Dict:
    """Scan a container image for vulnerabilities with caching.

    Returns a structured summary with CVSS and fix availability.
    """
    if not is_available():
        return {"error": "Trivy not available"}

    # Check cache first
    cache_key = f"{image}:{severity}:{limit}"
    if cache_key in _SCAN_CACHE:
        cached = _SCAN_CACHE[cache_key]
        if time.time() - cached["timestamp"] < _CACHE_TTL:
            log.debug("trivy_scanner: using cached result for %s", image)
            return cached["data"]
        else:
            del _SCAN_CACHE[cache_key]  # Expired cache entry

    _DB_ERROR_SIGNALS = (
        "fatal",
        "db error",
        "failed to download",
        "certificate",
        "x509",
        "tls",
        "no such host",
        "connection refused",
        "context deadline exceeded",
        "failed to open",
    )
    # Docker Hub rate-limit / auth failure signals — trigger mirror fallback.
    _AUTH_ERROR_SIGNALS = (
        "unauthorized: authentication required",
        "toomanyrequests",
        "rate limit",
        "denied: requested access to the resource is denied",
    )

    def _build_scan_args(ref: str) -> list:
        """Construct the trivy image-scan argv for an image reference.

        `--image-src remote` skips docker/containerd/podman socket discovery
        (always absent inside the agent pod) and goes straight to registry pull.
        `--skip-version-check` suppresses the 'new version available' notice
        that was polluting scan output.
        """
        return [
            "image",
            "--image-src",
            "remote",
            "--skip-version-check",
            "--format",
            "json",
            "--no-progress",
            "--severity",
            severity,
            ref,
        ]

    try:
        image_used = image  # track which reference actually produced output
        result = _run_trivy(_build_scan_args(image), image=image)

        # trivy may write FATAL errors to stdout when --format is set; check both streams.
        _scan_stdout = (result.stdout or "").strip()
        stderr_lower = (result.stderr or "").lower()
        _combined = (_scan_stdout + " " + stderr_lower).lower()
        db_error = next((sig for sig in _DB_ERROR_SIGNALS if sig in _combined), None)
        auth_error = any(sig in _combined for sig in _AUTH_ERROR_SIGNALS)
        _stdout_is_json = _scan_stdout.startswith(("{", "["))

        # Retry #1: Docker Hub UNAUTHORIZED / rate-limit → try the public mirror.
        # This is the most common failure mode for agents running inside a pod
        # without docker-io auth configured.
        if auth_error and _is_dockerhub(image) and _DOCKERHUB_MIRROR and not _stdout_is_json:
            mirrored = _rewrite_to_dockerhub_mirror(image)
            if mirrored != image:
                log.warning("trivy_scanner: %s returned auth error; retrying via mirror %s", image, mirrored)
                try:
                    result = _run_trivy(_build_scan_args(mirrored), image=mirrored)
                    _scan_stdout = (result.stdout or "").strip()
                    stderr_lower = (result.stderr or "").lower()
                    _combined = (_scan_stdout + " " + stderr_lower).lower()
                    db_error = next((sig for sig in _DB_ERROR_SIGNALS if sig in _combined), None)
                    auth_error = any(sig in _combined for sig in _AUTH_ERROR_SIGNALS)
                    _stdout_is_json = _scan_stdout.startswith(("{", "["))
                    if _stdout_is_json:
                        image_used = mirrored
                except Exception as exc:
                    log.error("trivy_scanner: mirror retry failed for %s: %s", image, exc)

        # TLS policy is explicit. Never weaken it in response to a registry or database error.

        _scan_stdout = (result.stdout or "").strip()
        _stdout_is_json = _scan_stdout.startswith(("{", "["))
        if not _scan_stdout or not _stdout_is_json:
            raw_err = _scan_stdout or result.stderr.strip() or "trivy produced no JSON output (DB may be unavailable)"
            # Tailor the hint to the actual failure so users get actionable advice.
            if auth_error and _is_dockerhub(image):
                hint = (
                    "Docker Hub returned UNAUTHORIZED. This is usually anonymous rate-limiting. "
                    "Workarounds:\n"
                    f"  1. Ensure egress to {_DOCKERHUB_MIRROR or 'mirror.gcr.io'} is allowed "
                    "(we auto-retry through that mirror).\n"
                    "  2. Or configure Docker Hub credentials via the /api/security/credentials "
                    "endpoint (username + read-only PAT).\n"
                    "  3. Or set TRIVY_DOCKERHUB_MIRROR to another pull-through mirror you trust."
                )
                err_msg = f"{raw_err}\n\nHint: {hint}"
            elif auth_error:
                hint = (
                    f"Registry {_registry_host_of(image)} returned UNAUTHORIZED. "
                    "Configure credentials via /api/security/credentials, "
                    f"or set the registry hostname to '{_registry_host_of(image)}' when registering creds."
                )
                err_msg = f"{raw_err}\n\nHint: {hint}"
            else:
                err_msg = raw_err
            return {"error": err_msg, "returncode": getattr(result, "returncode", -1), "image": image}

        if result.returncode:
            return {"image": image, "error": "Trivy exited unsuccessfully", "returncode": result.returncode}
        data = json.loads(result.stdout)
        results = data.get("Results")
        if not isinstance(results, list) or not results:
            return {
                "image": image,
                "error": "Trivy returned no scan targets. Coverage is unknown.",
                "db_failure": bool(db_error),
            }

        vulns = []
        for res in results:
            vulns.extend(res.get("Vulnerabilities", []))

        # Sort by CVSS score (highest first) — handle multiple CVSS sources
        def _get_cvss(v):
            cvss = v.get("CVSS", {})
            if not isinstance(cvss, dict):
                return 0.0
            # Try all known CVSS sources in priority order
            for source in ("nvd", "ghsa", "redhat", "amazon", "oracle", "ubuntu"):
                entry = cvss.get(source, {})
                if isinstance(entry, dict):
                    score = entry.get("V3Score") or entry.get("V2Score") or 0
                    if score:
                        return float(score)
            # Fallback: iterate all sources
            for entry in cvss.values():
                if isinstance(entry, dict):
                    score = entry.get("V3Score") or entry.get("V2Score") or 0
                    if score:
                        return float(score)
            return 0.0

        vulns.sort(key=_get_cvss, reverse=True)

        # Group ALL vulns by severity (not just top-limit) so counts and
        # per-severity lists are always complete.
        by_severity = {}
        for v in vulns:
            sev = v.get("Severity", "UNKNOWN")
            if sev not in by_severity:
                by_severity[sev] = []

            # Check for exploit references
            is_exploitable = any("exploit" in ref.lower() or "poc" in ref.lower() for ref in v.get("References", []))

            by_severity[sev].append(
                {
                    "cve_id": v.get("VulnerabilityID"),
                    "package": v.get("PkgName"),
                    "installed_version": v.get("InstalledVersion"),
                    "fixed_version": v.get("FixedVersion"),
                    "cvss_score": _get_cvss(v) or None,
                    "published_date": v.get("PublishedDate"),
                    "title": v.get("Title"),
                    "description": v.get("Description"),
                    "references": v.get("References", []),
                    "exploitable": is_exploitable,
                }
            )

        summary = {
            "total": len(vulns),
            "fixable": sum(bool(v.get("FixedVersion")) for v in vulns),
            "critical": len(by_severity.get("CRITICAL", [])),
            "high": len(by_severity.get("HIGH", [])),
            "medium": len(by_severity.get("MEDIUM", [])),
            "low": len(by_severity.get("LOW", [])),
            "unknown": len(by_severity.get("UNKNOWN", [])),
            "exploitable": len([v for v in vulns if any("exploit" in ref.lower() for ref in v.get("References", []))]),
        }

        scan_result = {
            "image": image,
            "vulnerabilities": vulns[:limit],  # top-N for API consumers
            "by_severity": by_severity,  # full per-severity lists
            "summary": summary,
            "image_digest": ((data.get("Metadata") or {}).get("RepoDigests") or [""])[0],
            "severity_filter": severity,
        }

        # Cache the result
        _SCAN_CACHE[cache_key] = {"data": scan_result, "timestamp": time.time()}

        return scan_result

    except Exception as exc:
        return {"error": str(exc)}


def findings(scan: Dict):
    """Yield normalized findings from complete groups, falling back to raw Trivy rows."""
    grouped = scan.get("by_severity") or {}
    if grouped:
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"):
            for row in grouped.get(severity, []):
                yield {
                    "id": row.get("cve_id", ""),
                    "severity": severity,
                    "package": row.get("package", ""),
                    "fixed": row.get("fixed_version", ""),
                }
        return
    for row in scan.get("vulnerabilities", []):
        yield {
            "id": row.get("VulnerabilityID") or row.get("id", ""),
            "severity": str(row.get("Severity") or row.get("severity") or "UNKNOWN").upper(),
            "package": row.get("PkgName") or row.get("package", ""),
            "fixed": row.get("FixedVersion") or row.get("fixed_version", ""),
        }


def scan_images(limit: int = 5) -> Dict:
    """Summarize recent full-severity scans once per image. Never infer cluster coverage."""
    latest = {}
    now = time.time()
    for entry in list(_SCAN_CACHE.values()):
        row = entry["data"]
        if now - entry["timestamp"] >= _CACHE_TTL or row.get("error"):
            continue
        if set(row.get("severity_filter", "").upper().split(",")) != {"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"}:
            continue
        name = row["image"]
        if name not in latest or entry["timestamp"] > latest[name]["timestamp"]:
            latest[name] = entry
    recent = sorted(latest.values(), key=lambda entry: entry["timestamp"], reverse=True)
    images = [entry["data"] for entry in recent[: max(0, limit)]]
    keys = ("total", "critical", "high", "medium", "low", "unknown", "exploitable", "fixable")
    summary = {key: sum(row["summary"].get(key, 0) for row in images) for key in keys}
    return {"total": summary["total"], "by_image": images, "summary": summary, "scope": "recent_full_scans"}


def get_security_risk_level(scan: Dict) -> str:
    """Determine security risk level for RCA correlation."""
    if scan.get("error"):
        return "UNKNOWN"

    summary = scan.get("summary", {})
    critical = summary.get("critical", 0)
    exploitable = summary.get("exploitable", 0)

    if critical > 0 or exploitable > 0:
        return "CRITICAL"
    elif summary.get("high", 0) > 5:
        return "HIGH"
    elif summary.get("high", 0) > 0:
        return "MEDIUM"
    return "LOW"


def build_llm_summary() -> str:
    """Build LLM summary with security risk levels."""
    try:
        s = scan_images()
    except Exception as exc:
        return f"Security scan unavailable: {exc}"

    if not s.get("by_image"):
        return "SECURITY SCAN: No recent full-severity image scans. Coverage is unknown."
    if s.get("total", 0) == 0:
        return f"SECURITY SCAN: No vulnerabilities reported in {len(s['by_image'])} recently scanned images."

    lines = [f"SECURITY SCAN: {s['total']} vulnerabilities across {len(s.get('by_image', []))} images"]
    lines.append(
        f"  Critical: {s['summary']['critical']}, High: {s['summary']['high']}, Medium: {s['summary']['medium']}, Exploitable: {s['summary'].get('exploitable', 0)}"
    )

    for img in s.get("by_image", [])[:3]:
        risk = get_security_risk_level(img)
        lines.append(
            f"  {img['image']}: {img['summary']['total']} vulns ({img['summary']['critical']} critical) - Risk: {risk}"
        )
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# SBOM generation
# ---------------------------------------------------------------------------


def get_sbom(image: str, fmt: str = "cyclonedx") -> Dict:
    """Generate an SBOM for image using trivy."""
    if not is_available():
        return {"available": False, "image": image, "format": fmt}

    result = {
        "available": True,
        "image": image,
        "format": fmt,
        "total_components": 0,
        "by_type": {},
        "components": [],
        "licenses_summary": [],
        "error": None,
    }

    trivy_fmt = "cyclonedx" if fmt == "cyclonedx" else "spdx-json"

    _AUTH_ERROR_SIGNALS = (
        "unauthorized: authentication required",
        "toomanyrequests",
        "rate limit",
        "denied: requested access to the resource is denied",
    )

    def _build_sbom_args(ref: str) -> list:
        """SBOM trivy argv with `--image-src remote` to skip socket discovery
        and `--skip-version-check` to silence version notices."""
        return [
            "image",
            "--image-src",
            "remote",
            "--skip-version-check",
            "--format",
            trivy_fmt,
            "--no-progress",
            "--quiet",
            ref,
        ]

    try:
        # Always use `trivy image --format` for image SBOM generation.
        # Note: `trivy sbom` (v0.50+) scans *existing* SBOM files — it does NOT generate
        # SBOMs from container images. The correct command in all versions is:
        #   trivy image --format cyclonedx IMAGE
        image_used = image
        proc = _run_trivy(_build_sbom_args(image), image=image)

        # trivy may write FATAL errors to stdout (not stderr) when --format is set.
        # Check both stdout and stderr for DB/cert/auth error signals.
        _sbom_stdout = (proc.stdout or "").strip()
        _sbom_stderr = (proc.stderr or "").lower()
        _sbom_combined = (_sbom_stdout + " " + _sbom_stderr).lower()
        _sbom_auth_err = any(sig in _sbom_combined for sig in _AUTH_ERROR_SIGNALS)
        # stdout is not valid JSON if it doesn't start with { or [
        _stdout_is_json = _sbom_stdout.startswith(("{", "["))

        # Retry #1: Docker Hub UNAUTHORIZED/rate-limit → try the public mirror.
        if _sbom_auth_err and _is_dockerhub(image) and _DOCKERHUB_MIRROR and not _stdout_is_json:
            mirrored = _rewrite_to_dockerhub_mirror(image)
            if mirrored != image:
                log.warning("trivy_scanner: SBOM %s auth error; retrying via mirror %s", image, mirrored)
                try:
                    proc = _run_trivy(_build_sbom_args(mirrored), image=mirrored)
                    _sbom_stdout = (proc.stdout or "").strip()
                    _sbom_stderr = (proc.stderr or "").lower()
                    _sbom_combined = (_sbom_stdout + " " + _sbom_stderr).lower()
                    _sbom_auth_err = any(sig in _sbom_combined for sig in _AUTH_ERROR_SIGNALS)
                    _stdout_is_json = _sbom_stdout.startswith(("{", "["))
                    if _stdout_is_json:
                        image_used = mirrored
                except Exception as exc:
                    log.error("trivy_scanner: SBOM mirror retry failed for %s: %s", image, exc)

        # TLS policy is explicit. Never weaken it in response to a registry or database error.

        _sbom_stdout = (proc.stdout or "").strip()
        if not _sbom_stdout or not _sbom_stdout.startswith(("{", "[")):
            raw_err = _sbom_stdout or proc.stderr.strip() or "trivy produced no JSON output (DB may be unavailable)"
            if _sbom_auth_err and _is_dockerhub(image):
                hint = (
                    "Docker Hub returned UNAUTHORIZED (likely anonymous rate-limit). "
                    f"Allow egress to {_DOCKERHUB_MIRROR or 'mirror.gcr.io'} so the "
                    "automatic pull-through mirror can retry, or configure Docker Hub "
                    "credentials via /api/security/credentials."
                )
                err_msg = f"{raw_err}\n\nHint: {hint}"
            else:
                err_msg = raw_err
            log.error("trivy_scanner: SBOM non-JSON stdout for %s: %.200s", image, err_msg)
            result["error"] = err_msg
            return result

        if proc.returncode:
            result["error"] = f"Trivy SBOM generation failed with exit code {proc.returncode}"
            return result
        sbom_data = json.loads(proc.stdout)
        marker = "bomFormat" if fmt == "cyclonedx" else "spdxVersion"
        if not isinstance(sbom_data, dict) or not sbom_data.get(marker):
            result["error"] = "Trivy returned an invalid SBOM document"
            return result

        if fmt == "cyclonedx":
            _parse_cyclonedx(sbom_data, result)
        else:
            _parse_spdx(sbom_data, result)

    except subprocess.TimeoutExpired:
        result["error"] = f"SBOM generation timed out for image: {image}"
    except json.JSONDecodeError as exc:
        result["error"] = f"SBOM JSON parse error: {exc}"
    except Exception as exc:
        result["error"] = str(exc)

    return result


def _parse_cyclonedx(data: Dict, result: Dict) -> None:
    # Trivy CycloneDX output: components may be at root or nested
    # v0.45+: root IS the BOM (has "bomFormat", "components")
    # Some wrappers nest under "bom" key
    components = data.get("components")
    if components is None and "bom" in data:
        components = data["bom"].get("components")
    if components is None:
        components = []

    # Validate we actually got a CycloneDX BOM, not a vuln report
    if not components and data.get("Results"):
        result["error"] = (
            "Received a vulnerability report instead of a CycloneDX SBOM. "
            "Ensure trivy >= 0.38 is installed: trivy version"
        )
        return

    result["total_components"] = len(components)
    all_licenses: List[str] = []

    for comp in components:
        comp_type = comp.get("type", "library")
        result["by_type"][comp_type] = result["by_type"].get(comp_type, 0) + 1

        licenses: List[str] = []
        for lic in comp.get("licenses") or []:
            lic_id = (lic.get("license") or {}).get("id") or (lic.get("license") or {}).get("name") or ""
            if lic_id:
                licenses.append(lic_id)
                all_licenses.append(lic_id)

        result["components"].append(
            {
                "name": comp.get("name", ""),
                "version": comp.get("version", ""),
                "purl": comp.get("purl", ""),
                "type": comp_type,
                "licenses": licenses,
            }
        )

    result["components"] = result["components"][:50]
    result["licenses_summary"] = sorted(set(all_licenses))


def _parse_spdx(data: Dict, result: Dict) -> None:
    packages = data.get("packages") or []
    result["total_components"] = len(packages)

    for pkg in packages:
        declared = pkg.get("licenseDeclared", "NOASSERTION")
        result["components"].append(
            {
                "name": pkg.get("name", ""),
                "version": pkg.get("versionInfo", ""),
                "purl": "",
                "type": "library",
                "licenses": [declared] if declared not in ("NOASSERTION", "NONE", "") else [],
            }
        )

    result["components"] = result["components"][:50]
    result["licenses_summary"] = sorted(
        {lic for c in result["components"] for lic in c.get("licenses", []) if lic not in ("NOASSERTION", "NONE")}
    )


# ---------------------------------------------------------------------------
# Auto-scan helper: extract images from agent failing_pod facts
# ---------------------------------------------------------------------------


def scan_images_from_facts(failing_resources: List[Dict]) -> Dict[str, Dict]:
    """
    Given a list of failing resource dicts, extract distinct image references and run trivy on each.
    Returns {image: scan_result} — empty dict if trivy not available.
    """
    if not is_available():
        return {}

    images: List[str] = []
    for res in failing_resources:
        img = res.get("image") or res.get("container_image") or ""
        if img and ":" in img and img not in images:
            images.append(img)

    results = {}
    for img in images[:5]:  # cap at 5 to avoid scan storms
        try:
            results[img] = scan_image(img)
        except Exception as exc:
            results[img] = {"available": True, "error": str(exc), "image": img}

    return results


# ---------------------------------------------------------------------------
# Summary builders for LLM injection
# ---------------------------------------------------------------------------


def build_scan_summary(scan: Dict) -> str:
    """Convert a scan_image() result into a concise text block suitable for LLM injection."""
    if scan.get("error"):
        return f"Trivy scan error for {scan.get('image', '?')}: {scan['error']}"

    image = scan.get("image", "unknown")
    summary = scan.get("summary", {})
    total = summary.get("total", 0)
    by_severity = scan.get("by_severity", {})
    digest = scan.get("image_digest", "")

    # Count fixable across all vulns
    fixable = sum(bool(row["fixed"]) for row in findings(scan))

    lines = [
        f"Image: {image}",
        f"Digest: {digest}" if digest else "",
        f"Total vulnerabilities: {total}  "
        f"(CRITICAL={summary.get('critical', 0)}, HIGH={summary.get('high', 0)}, "
        f"MEDIUM={summary.get('medium', 0)}, LOW={summary.get('low', 0)}, "
        f"UNKNOWN={summary.get('unknown', 0)})",
        f"Exploitable: {summary.get('exploitable', 0)}",
        f"Fixable: {fixable}/{total}",
    ]

    # Top CRITICAL CVEs from by_severity
    crits = by_severity.get("CRITICAL", [])[:5]
    if crits:
        lines.append("\nTop CRITICAL CVEs:")
        for v in crits:
            score = f" CVSS={v['cvss_score']:.1f}" if v.get("cvss_score") else ""
            fix = f" → fix: {v['fixed_version']}" if v.get("fixed_version") else " (no fix available)"
            exploit = " ⚠️EXPLOIT" if v.get("exploitable") else ""
            lines.append(f"  {v['cve_id']}{score} | {v['package']} {v['installed_version']}{fix}{exploit}")
            if v.get("title"):
                lines.append(f"    {v['title']}")

    # Top HIGH CVEs
    highs = by_severity.get("HIGH", [])[:5]
    if highs:
        lines.append("\nTop HIGH CVEs:")
        for v in highs:
            score = f" CVSS={v['cvss_score']:.1f}" if v.get("cvss_score") else ""
            fix = f" → fix: {v['fixed_version']}" if v.get("fixed_version") else " (no fix available)"
            lines.append(f"  {v['cve_id']}{score} | {v['package']} {v['installed_version']}{fix}")

    # Medium summary (count only)
    mediums = by_severity.get("MEDIUM", [])
    if mediums:
        lines.append(f"\nMEDIUM: {len(mediums)} vulnerabilities (not listed individually)")

    # Low summary (count only)
    lows = by_severity.get("LOW", [])
    if lows:
        lines.append(f"LOW: {len(lows)} vulnerabilities (informational)")

    # Unknown severity (count only)
    unknowns = by_severity.get("UNKNOWN", [])
    if unknowns:
        lines.append(f"UNKNOWN severity: {len(unknowns)} vulnerabilities")

    if total == 0:
        if scan.get("db_failure"):
            lines.append(
                "\n\u26a0\ufe0f  WARNING: Trivy DB was unavailable during this scan. "
                "Results are UNRELIABLE -- 0 vulns does NOT mean the image is clean."
            )
        else:
            lines.append("\n\u2705 No vulnerabilities found in this image.")

    return "\n".join(line for line in lines if line)


def build_sbom_summary(sbom: Dict) -> str:
    """Convert a get_sbom() result into a concise text block for the LLM."""
    if not sbom.get("available"):
        return "Trivy not installed — SBOM generation unavailable."
    if sbom.get("error"):
        return f"SBOM error for {sbom.get('image', '?')}: {sbom['error']}"

    image = sbom.get("image", "unknown")
    total = sbom.get("total_components", 0)
    by_type = sbom.get("by_type", {})
    licenses = sbom.get("licenses_summary", [])

    # Detect risky licenses
    risky_licenses = [
        license_name
        for license_name in licenses
        if any(r in license_name.upper() for r in ("GPL", "AGPL", "LGPL", "SSPL"))
    ]

    lines = [
        f"SBOM for: {image}",
        f"Format: {sbom.get('format', 'cyclonedx')}",
        f"Total components: {total}",
    ]
    if by_type:
        lines.append("By type: " + ", ".join(f"{k}={v}" for k, v in sorted(by_type.items())))
    lines.append(f"Unique licenses: {len(licenses)}  ({', '.join(licenses[:10])}{'...' if len(licenses) > 10 else ''})")

    if risky_licenses:
        lines.append(f"\n⚠️ Copyleft/risky licenses detected ({len(risky_licenses)}): {', '.join(risky_licenses[:10])}")
        lines.append("  These may require legal review for commercial use.")

    if total > 0:
        lines.append("\nTop components (first 20):")
        for comp in sbom.get("components", [])[:20]:
            lic_str = ", ".join(comp.get("licenses", []))
            lic_display = f"  [{lic_str}]" if lic_str else ""
            lines.append(f"  {comp['name']} {comp['version']}  [{comp['type']}]{lic_display}")
    else:
        lines.append("\nNo components found in SBOM output.")

    return "\n".join(lines)
