"""
Helm release management helpers.

The API built on this module defaults to safe/dry-run behavior for mutating
operations unless HELM_WRITE_ENABLED=true is set. This keeps the console useful
for inspection without surprising a live cluster.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from typing import Any, Dict, List


_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_NS_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
_CHART_RE = re.compile(r"^[A-Za-z0-9_./:@+-]+$")
_WRITE_ENABLED = os.environ.get("HELM_WRITE_ENABLED", "false").lower() == "true"
_DISABLE_WRITE = os.environ.get("DISABLE_HELM_WRITE", "false").lower() == "true"


def _helm_available() -> bool:
    return bool(shutil.which("helm"))


def status() -> Dict[str, Any]:
    return {
        "available": _helm_available(),
        "write_enabled": bool(_WRITE_ENABLED and not _DISABLE_WRITE),
        "write_note": "Set HELM_WRITE_ENABLED=true and keep DISABLE_HELM_WRITE=false to allow non-dry-run operations.",
    }


def _safe(value: str, regex: re.Pattern[str], label: str) -> str:
    value = (value or "").strip()
    if not value or not regex.fullmatch(value):
        raise ValueError(f"invalid {label}")
    return value


def _run(args: List[str], timeout: int = 60) -> Dict[str, Any]:
    if not _helm_available():
        return {"ok": False, "available": False, "error": "helm CLI not found in PATH"}
    try:
        proc = subprocess.run(
            ["helm", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        return {
            "ok": proc.returncode == 0,
            "available": True,
            "returncode": proc.returncode,
            "stdout": (proc.stdout or "").strip(),
            "stderr": (proc.stderr or "").strip(),
            "command": "helm " + " ".join(args),
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "available": True, "error": f"helm command timed out after {timeout}s"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "available": False, "error": str(exc)}


def _json_run(args: List[str], timeout: int = 60) -> Dict[str, Any]:
    result = _run(args, timeout=timeout)
    if not result.get("ok"):
        return result
    try:
        result["json"] = json.loads(result.get("stdout") or "null")
    except Exception as exc:  # noqa: BLE001
        result["ok"] = False
        result["error"] = f"failed to parse helm JSON: {exc}"
    return result


def _workload_inventory(namespace: str, all_namespaces: bool) -> List[Dict[str, Any]]:
    """Read only the metadata and replica counts of visible Helm workloads."""
    scope = ["-n", namespace] if namespace else (["-A"] if all_namespaces else [])
    args = [
        "kubectl",
        "get",
        "deployments,statefulsets,daemonsets",
        *scope,
        "-l",
        "app.kubernetes.io/managed-by=Helm",
        "-o",
        "json",
    ]
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=20, check=True)
        items = json.loads(proc.stdout)["items"]
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        raise RuntimeError("Cannot list Helm-managed workloads with the current cluster access.") from exc
    groups = {}
    for item in items:
        meta = item.get("metadata", {})
        labels = meta.get("labels", {})
        annotations = meta.get("annotations", {})
        name = annotations.get("meta.helm.sh/release-name") or labels.get("app.kubernetes.io/instance")
        ns = annotations.get("meta.helm.sh/release-namespace") or meta.get("namespace")
        if not name or not ns or (namespace and ns != namespace):
            continue
        group = groups.setdefault(
            (ns, name),
            {
                "namespace": ns,
                "name": name,
                "chart": labels.get("helm.sh/chart", ""),
                "app_version": labels.get("app.kubernetes.io/version", ""),
                "source": "workloads",
                "status": "observed",
                "workloads": [],
            },
        )
        status_data = item.get("status", {})
        group["workloads"].append(
            {
                "kind": item.get("kind"),
                "name": meta.get("name"),
                "namespace": meta.get("namespace"),
                "ready": status_data.get("readyReplicas", status_data.get("numberReady", 0)),
                "desired": status_data.get("desiredNumberScheduled", item.get("spec", {}).get("replicas", 1)),
            }
        )
    return [groups[key] for key in sorted(groups)]


def list_releases(namespace: str = "", all_namespaces: bool = True) -> Dict[str, Any]:
    args = ["list", "-o", "json"]
    if namespace:
        args.extend(["-n", _safe(namespace, _NS_RE, "namespace")])
    elif all_namespaces:
        args.append("-A")
    result = _json_run(args, timeout=45)
    if not result.get("ok"):
        error = result.get("error") or result.get("stderr") or "Unable to list Helm releases"
        if "forbidden" in error.lower():
            try:
                releases = _workload_inventory(namespace, all_namespaces)
            except RuntimeError as exc:
                return {**status(), "write_enabled": False, "releases": [], "count": 0, "error": str(exc)}
            return {
                **status(),
                "write_enabled": False,
                "source": "workloads",
                "releases": releases,
                "count": len(releases),
                "error": "",
                "notice": "Helm release storage is restricted. Showing visible Helm-managed workloads only. "
                "History, values, manifests and actions require release access.",
            }
        return {**status(), "write_enabled": False, "releases": [], "count": 0, "error": error}
    releases = result.get("json") if result.get("ok") else []
    if not isinstance(releases, list):
        releases = []
    normalized = []
    for rel in releases:
        normalized.append(
            {
                "name": rel.get("name", ""),
                "namespace": rel.get("namespace", ""),
                "revision": str(rel.get("revision", "")),
                "updated": rel.get("updated", ""),
                "status": rel.get("status", ""),
                "chart": rel.get("chart", ""),
                "app_version": rel.get("app_version", ""),
            }
        )
    normalized.sort(key=lambda r: (r["namespace"], r["name"]))
    return {
        **status(),
        "releases": normalized,
        "count": len(normalized),
        "source": "helm",
        "error": "",
        "notice": result.get("stderr", ""),
    }


def history(namespace: str, release: str) -> Dict[str, Any]:
    release = _safe(release, _NAME_RE, "release")
    namespace = _safe(namespace, _NS_RE, "namespace")
    result = _json_run(["history", release, "-n", namespace, "-o", "json"], timeout=45)
    rows = result.get("json") if result.get("ok") else []
    if not isinstance(rows, list):
        rows = []
    return {**status(), "history": rows, "error": result.get("error") or result.get("stderr", "")}


def values(namespace: str, release: str, all_values: bool = False) -> Dict[str, Any]:
    release = _safe(release, _NAME_RE, "release")
    namespace = _safe(namespace, _NS_RE, "namespace")
    args = ["get", "values", release, "-n", namespace, "-o", "yaml"]
    if all_values:
        args.append("--all")
    result = _run(args, timeout=45)
    return {**status(), "values": result.get("stdout", ""), "error": result.get("error") or result.get("stderr", "")}


def manifest(namespace: str, release: str) -> Dict[str, Any]:
    release = _safe(release, _NAME_RE, "release")
    namespace = _safe(namespace, _NS_RE, "namespace")
    result = _run(["get", "manifest", release, "-n", namespace], timeout=45)
    return {**status(), "manifest": result.get("stdout", ""), "error": result.get("error") or result.get("stderr", "")}


def release_detail(namespace: str, release: str) -> Dict[str, Any]:
    parts = {
        "history": history(namespace, release),
        "values": values(namespace, release),
        "manifest": manifest(namespace, release),
    }
    errors = [f"{key}: {part['error']}" for key, part in parts.items() if part.get("error")]
    return {
        **status(),
        "release": release,
        "namespace": namespace,
        "history": parts["history"].get("history", []),
        "values": parts["values"].get("values", ""),
        "manifest": parts["manifest"].get("manifest", ""),
        "error": " | ".join(errors),
    }


def action(payload: Dict[str, Any]) -> Dict[str, Any]:
    action_name = (payload.get("action") or "").strip().lower()
    namespace = _safe(payload.get("namespace", ""), _NS_RE, "namespace")
    release = _safe(payload.get("release", ""), _NAME_RE, "release")
    dry_run = bool(payload.get("dry_run", True))

    writes_allowed = bool(_WRITE_ENABLED and not _DISABLE_WRITE)
    effective_dry_run = dry_run or not writes_allowed

    if action_name == "rollback":
        revision = str(payload.get("revision") or "").strip()
        if revision and not revision.isdigit():
            raise ValueError("revision must be a number")
        args = ["rollback", release]
        if revision:
            args.append(revision)
        args.extend(["-n", namespace])
        if effective_dry_run:
            args.append("--dry-run")
    elif action_name == "uninstall":
        args = ["uninstall", release, "-n", namespace]
        if effective_dry_run:
            args.append("--dry-run")
    elif action_name == "upgrade":
        chart = _safe(payload.get("chart", ""), _CHART_RE, "chart")
        args = ["upgrade", release, chart, "-n", namespace]
        version = str(payload.get("version") or "").strip()
        if version:
            args.extend(["--version", version])
        for item in payload.get("set", []) or []:
            if isinstance(item, str) and "=" in item:
                args.extend(["--set", item])
        values_file = str(payload.get("values_file") or "").strip()
        if values_file:
            args.extend(["-f", values_file])
        if effective_dry_run:
            args.extend(["--dry-run", "--debug"])
    else:
        raise ValueError("action must be rollback, uninstall, or upgrade")

    result = _run(args, timeout=120)
    return {
        **status(),
        "requested_action": action_name,
        "dry_run": effective_dry_run,
        "writes_allowed": writes_allowed,
        "ok": result.get("ok", False),
        "command": result.get("command", ""),
        "stdout": result.get("stdout", ""),
        "stderr": result.get("stderr", ""),
        "error": result.get("error", ""),
    }
