"""Kubernetes securityContext generation with platform-aware adjustments."""

from __future__ import annotations

from typing import Any, Dict, List


def _bool(spec: Dict[str, Any], key: str, default: bool) -> bool:
    value = spec.get(key)
    if value is None:
        return default
    if isinstance(value, str):
        return value.strip().lower() not in ("0", "false", "no", "off", "")
    return bool(value)


def generate_security_context(spec: Dict[str, Any]) -> str:
    uid = int(spec.get("uid") or 10001)
    gid = int(spec.get("gid") or 10001)
    platform = str(spec.get("target_platform") or "generic").lower()
    openshift_random = platform == "openshift" and _bool(spec, "random_uid_compatible", True)
    read_only = _bool(spec, "read_only_rootfs", True)

    lines: List[str] = ["securityContext:", "  runAsNonRoot: true"]
    if not openshift_random:
        lines.extend([f"  runAsUser: {uid}", f"  runAsGroup: {gid}", f"  fsGroup: {gid}"])
    else:
        lines.extend(
            [
                "  # OpenShift restricted SCC injects a random non-root UID.",
                "  # Do not set runAsUser/runAsGroup for random UID compatibility.",
            ]
        )
    lines.append("  allowPrivilegeEscalation: false")
    if _bool(spec, "no_new_privileges", True):
        lines.append("  readOnlyRootFilesystem: " + ("true" if read_only else "false"))
    else:
        lines.append("  readOnlyRootFilesystem: " + ("true" if read_only else "false"))
    lines.extend(
        [
            "  seccompProfile:",
            "    type: RuntimeDefault",
            "  capabilities:",
            '    drop: ["ALL"]',
        ]
    )
    if _bool(spec, "add_tmp_emptydir", True):
        lines.extend(
            [
                "",
                "volumes:",
                "  - name: tmp",
                "    emptyDir: {}",
                "volumeMounts:",
                "  - name: tmp",
                "    mountPath: /tmp",
            ]
        )
        for mount in str(spec.get("tmp_writable_dirs") or "").replace(",", " ").split():
            if mount and mount != "/tmp":
                name = mount.strip("/").replace("/", "-") or "work"
                lines.extend(
                    [
                        f"  - name: {name}",
                        "    emptyDir: {}",
                        "  - name: " + name,
                        "    mountPath: " + mount,
                    ]
                )
    return "\n".join(lines)


def explain_security_context(spec: Dict[str, Any]) -> List[str]:
    platform = str(spec.get("target_platform") or "generic").lower()
    notes = [
        "Drops all Linux capabilities and disables privilege escalation.",
        "Uses RuntimeDefault seccomp for Kubernetes Pod Security Standards.",
    ]
    if spec.get("read_only_rootfs", True):
        notes.append("readOnlyRootFilesystem is enabled; generated manifests mount /tmp as emptyDir.")
    if platform == "openshift":
        notes.append(
            "OpenShift random UID mode omits fixed runAsUser/runAsGroup and relies on root-group writable application paths."
        )
    elif platform in ("eks", "aks", "gke"):
        notes.append(
            "Managed Kubernetes targets use standard Kubernetes securityContext settings; provider-specific assumptions are avoided."
        )
    return notes
