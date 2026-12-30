"""
Container image inventory and optional filesystem browsing.

Filesystem browsing uses the standalone `crane` CLI when present. Without it,
the API still exposes image inventory from pods and returns a clear unavailable
status for file listings.
"""

from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess
import tarfile
import time
from typing import Any, Dict, List, Optional

import kubectl_tool


_IMAGE_RE = re.compile(r"^[A-Za-z0-9_./:@+-]+$")


def _items(data: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not isinstance(data, dict):
        return []
    return data.get("items", []) if isinstance(data.get("items"), list) else [data]


def _safe_image(image: str) -> str:
    image = (image or "").strip()
    if not image or not _IMAGE_RE.fullmatch(image):
        raise ValueError("invalid image reference")
    return image


def status() -> Dict[str, Any]:
    crane = shutil.which("crane")
    return {
        "filesystem_available": bool(crane),
        "tool": "crane" if crane else "",
        "note": "Install go-containerregistry/crane in PATH to enable image filesystem listing.",
    }


def inventory(namespace: str = "") -> Dict[str, Any]:
    args = ["get", "pods"]
    if namespace:
        args.extend(["-n", namespace])
    else:
        args.append("-A")
    data = kubectl_tool.run_json(args, timeout=30)
    by_image: Dict[str, Dict[str, Any]] = {}
    for pod in _items(data):
        meta = pod.get("metadata", {}) or {}
        spec = pod.get("spec", {}) or {}
        ns = meta.get("namespace", "")
        pod_name = meta.get("name", "")
        for section in ("initContainers", "containers", "ephemeralContainers"):
            for container in spec.get(section, []) or []:
                image = container.get("image", "")
                if not image:
                    continue
                entry = by_image.setdefault(
                    image,
                    {"image": image, "pods": [], "containers": 0, "namespaces": set()},
                )
                entry["containers"] += 1
                entry["namespaces"].add(ns)
                entry["pods"].append({"namespace": ns, "pod": pod_name, "container": container.get("name", "")})
    rows = []
    for entry in by_image.values():
        rows.append(
            {
                "image": entry["image"],
                "containers": entry["containers"],
                "namespaces": sorted(entry["namespaces"]),
                "pods": entry["pods"][:25],
                "pod_count": len({f"{p['namespace']}/{p['pod']}" for p in entry["pods"]}),
            }
        )
    rows.sort(key=lambda r: (-r["containers"], r["image"]))
    return {**status(), "images": rows, "count": len(rows)}


def _crane_export(image: str, timeout: int = 90) -> subprocess.Popen:
    crane = shutil.which("crane")
    if not crane:
        raise RuntimeError("crane CLI not found in PATH")
    return subprocess.Popen(
        [crane, "export", image, "-"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def list_files(image: str, path: str = "", query: str = "", limit: int = 500, timeout: int = 90) -> Dict[str, Any]:
    image = _safe_image(image)
    path = path.strip().strip("/")
    query_l = query.strip().lower()
    limit = max(1, min(int(limit or 500), 5000))
    if not status()["filesystem_available"]:
        return {**status(), "image": image, "entries": [], "error": "crane CLI not found in PATH"}

    proc = _crane_export(image, timeout=timeout)
    entries: List[Dict[str, Any]] = []
    started = time.monotonic()
    error = ""
    try:
        assert proc.stdout is not None
        with tarfile.open(fileobj=proc.stdout, mode="r|*") as archive:
            for member in archive:
                if time.monotonic() - started > timeout:
                    error = f"image export exceeded {timeout}s"
                    proc.kill()
                    break
                name = member.name.lstrip("./")
                if path and not (name == path or name.startswith(path.rstrip("/") + "/")):
                    continue
                if query_l and query_l not in name.lower():
                    continue
                entry_type = "dir" if member.isdir() else "symlink" if member.issym() else "file"
                entries.append(
                    {
                        "path": name,
                        "name": os.path.basename(name.rstrip("/")) or name,
                        "type": entry_type,
                        "size": member.size,
                        "mode": oct(member.mode),
                        "linkname": member.linkname if member.issym() else "",
                    }
                )
                if len(entries) >= limit:
                    break
    except Exception as exc:  # noqa: BLE001
        error = str(exc)
        try:
            proc.kill()
        except Exception:
            pass
    finally:
        try:
            _, stderr = proc.communicate(timeout=2)
            if stderr and not error:
                text = stderr.decode("utf-8", errors="replace").strip()
                if text:
                    error = text[-500:]
        except Exception:
            pass

    entries.sort(key=lambda e: (e["type"] != "dir", e["path"]))
    return {
        **status(),
        "image": image,
        "path": path,
        "query": query,
        "entries": entries,
        "count": len(entries),
        "truncated": len(entries) >= limit,
        "error": error,
    }


def read_file(image: str, file_path: str, max_bytes: int = 1_000_000, timeout: int = 90) -> Dict[str, Any]:
    image = _safe_image(image)
    file_path = file_path.strip().lstrip("./").strip("/")
    if not file_path:
        raise ValueError("file_path is required")
    if not status()["filesystem_available"]:
        return {**status(), "image": image, "path": file_path, "found": False, "error": "crane CLI not found in PATH"}

    proc = _crane_export(image, timeout=timeout)
    started = time.monotonic()
    try:
        assert proc.stdout is not None
        with tarfile.open(fileobj=proc.stdout, mode="r|*") as archive:
            for member in archive:
                if time.monotonic() - started > timeout:
                    proc.kill()
                    return {**status(), "image": image, "path": file_path, "found": False, "error": "timeout"}
                name = member.name.lstrip("./")
                if name != file_path:
                    continue
                if not member.isfile():
                    return {
                        **status(),
                        "image": image,
                        "path": file_path,
                        "found": False,
                        "error": "not a regular file",
                    }
                handle = archive.extractfile(member)
                if handle is None:
                    return {
                        **status(),
                        "image": image,
                        "path": file_path,
                        "found": False,
                        "error": "unable to read file",
                    }
                data = handle.read(max_bytes + 1)
                return {
                    **status(),
                    "image": image,
                    "path": file_path,
                    "found": True,
                    "size": member.size,
                    "truncated": len(data) > max_bytes,
                    "content_base64": base64.b64encode(data[:max_bytes]).decode("ascii"),
                }
    except Exception as exc:  # noqa: BLE001
        try:
            proc.kill()
        except Exception:
            pass
        return {**status(), "image": image, "path": file_path, "found": False, "error": str(exc)}
    finally:
        try:
            proc.kill()
        except Exception:
            pass
    return {**status(), "image": image, "path": file_path, "found": False, "error": "file not found"}
