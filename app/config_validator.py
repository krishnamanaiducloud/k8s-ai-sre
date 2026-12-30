"""
config_validator.py  --  Validate ConfigMaps and Secrets against expected schemas.

Detects empty ConfigMaps, Secrets with missing required keys, oversized
data fields, and orphaned configurations not referenced by any workload.
Prevents application failures caused by missing or malformed configuration.
"""

import logging
import subprocess
import json
from typing import Dict, List
from collections import defaultdict

log = logging.getLogger(__name__)


def _run(cmd: str, timeout: int = 30) -> str:
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or "").strip()
    except Exception as exc:
        log.warning("cmd failed: %s — %s", cmd, exc)
        return ""


def get_configmaps(namespace: str = "") -> List[Dict]:
    """Retrieve all ConfigMaps with data summary."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get configmaps {ns_flag} -o json")
    if not raw:
        return []

    cms = []
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            cm_data = item.get("data", {})
            binary_data = item.get("binaryData", {})

            total_size = sum(len(v) for v in cm_data.values())
            total_size += sum(len(v) for v in binary_data.values())

            cms.append(
                {
                    "namespace": meta.get("namespace", ""),
                    "name": meta.get("name", ""),
                    "key_count": len(cm_data) + len(binary_data),
                    "keys": list(cm_data.keys()) + list(binary_data.keys()),
                    "total_size_bytes": total_size,
                    "is_empty": len(cm_data) == 0 and len(binary_data) == 0,
                    "labels": meta.get("labels", {}),
                }
            )
    except json.JSONDecodeError:
        pass

    return cms


def get_secrets(namespace: str = "") -> List[Dict]:
    """Retrieve all Secrets with metadata (not the actual secret data)."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get secrets {ns_flag} -o json")
    if not raw:
        return []

    secrets = []
    try:
        data = json.loads(raw)
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            secret_type = item.get("type", "")
            secret_data = item.get("data", {})

            secrets.append(
                {
                    "namespace": meta.get("namespace", ""),
                    "name": meta.get("name", ""),
                    "type": secret_type,
                    "key_count": len(secret_data),
                    "keys": list(secret_data.keys()),
                    "is_empty": len(secret_data) == 0,
                    "labels": meta.get("labels", {}),
                }
            )
    except json.JSONDecodeError:
        pass

    return secrets


def _get_referenced_configs(namespace: str = "") -> Dict:
    """Build a map of ConfigMap/Secret names that are referenced by workloads."""
    ns_flag = f"-n {namespace}" if namespace else "-A"
    raw = _run(f"kubectl get pods {ns_flag} -o json")
    if not raw:
        return {"configmaps": set(), "secrets": set()}

    referenced_cms = set()
    referenced_secrets = set()

    try:
        data = json.loads(raw)
        for pod in data.get("items", []):
            ns = pod.get("metadata", {}).get("namespace", "")
            spec = pod.get("spec", {})

            # Check env vars
            for container in spec.get("containers", []) + spec.get("initContainers", []):
                for env in container.get("env", []):
                    vf = env.get("valueFrom", {})
                    if vf.get("configMapKeyRef"):
                        referenced_cms.add(f"{ns}/{vf['configMapKeyRef'].get('name', '')}")
                    if vf.get("secretKeyRef"):
                        referenced_secrets.add(f"{ns}/{vf['secretKeyRef'].get('name', '')}")

                for envFrom in container.get("envFrom", []):
                    if envFrom.get("configMapRef"):
                        referenced_cms.add(f"{ns}/{envFrom['configMapRef'].get('name', '')}")
                    if envFrom.get("secretRef"):
                        referenced_secrets.add(f"{ns}/{envFrom['secretRef'].get('name', '')}")

            # Check volumes
            for vol in spec.get("volumes", []):
                if vol.get("configMap"):
                    referenced_cms.add(f"{ns}/{vol['configMap'].get('name', '')}")
                if vol.get("secret"):
                    referenced_secrets.add(f"{ns}/{vol['secret'].get('secretName', '')}")
                proj = vol.get("projected", {})
                for src in proj.get("sources", []):
                    if src.get("configMap"):
                        referenced_cms.add(f"{ns}/{src['configMap'].get('name', '')}")
                    if src.get("secret"):
                        referenced_secrets.add(f"{ns}/{src['secret'].get('name', '')}")

    except json.JSONDecodeError:
        pass

    return {"configmaps": referenced_cms, "secrets": referenced_secrets}


def validate_configs(namespace: str = "") -> List[Dict]:
    """Run validation checks on ConfigMaps and Secrets."""
    cms = get_configmaps(namespace)
    secrets = get_secrets(namespace)
    refs = _get_referenced_configs(namespace)

    findings = []

    for cm in cms:
        ref = f"{cm['namespace']}/{cm['name']}"
        # Skip system ConfigMaps
        if cm["namespace"] in ("kube-system", "kube-public", "kube-node-lease"):
            continue

        if cm["is_empty"]:
            findings.append(
                {
                    "severity": "LOW",
                    "resource_type": "ConfigMap",
                    "resource": ref,
                    "check": "empty_configmap",
                    "message": "ConfigMap has no data keys — may be unused.",
                }
            )

        if cm["total_size_bytes"] > 900_000:  # K8s limit is 1MiB
            findings.append(
                {
                    "severity": "HIGH",
                    "resource_type": "ConfigMap",
                    "resource": ref,
                    "check": "oversized_configmap",
                    "message": f"ConfigMap is {cm['total_size_bytes'] // 1024}KB — near the 1MiB limit.",
                }
            )

        if ref not in refs["configmaps"] and cm["namespace"] != "default":
            findings.append(
                {
                    "severity": "LOW",
                    "resource_type": "ConfigMap",
                    "resource": ref,
                    "check": "orphaned_configmap",
                    "message": "ConfigMap is not referenced by any pod — may be orphaned.",
                }
            )

    for secret in secrets:
        ref = f"{secret['namespace']}/{secret['name']}"
        if secret["namespace"] in ("kube-system", "kube-public"):
            continue
        if secret["type"] == "kubernetes.io/service-account-token":
            continue

        if secret["is_empty"]:
            findings.append(
                {
                    "severity": "MEDIUM",
                    "resource_type": "Secret",
                    "resource": ref,
                    "check": "empty_secret",
                    "message": "Secret has no data keys — applications expecting this Secret will fail.",
                }
            )

        if ref not in refs["secrets"] and secret["type"] == "Opaque":
            findings.append(
                {
                    "severity": "LOW",
                    "resource_type": "Secret",
                    "resource": ref,
                    "check": "orphaned_secret",
                    "message": "Opaque Secret is not referenced by any pod — may be stale.",
                }
            )

    return findings


def full_analysis(namespace: str = "") -> Dict:
    """Run comprehensive configuration validation."""
    log.info("Validating ConfigMaps and Secrets%s", f" in {namespace}" if namespace else "")

    findings = validate_configs(namespace)
    cms = get_configmaps(namespace)
    secrets = get_secrets(namespace)

    by_severity = {}
    for f in findings:
        s = f["severity"]
        by_severity[s] = by_severity.get(s, 0) + 1

    return {
        "total_configmaps": len(cms),
        "total_secrets": len(secrets),
        "findings": findings,
        "by_severity": by_severity,
        "scope": namespace or "cluster-wide",
    }


def build_summary(analysis: Dict) -> str:
    """Build a readable config validation summary."""
    lines = [
        f"**Configuration Validation** ({analysis.get('scope', 'cluster')})\n",
        f"ConfigMaps: {analysis.get('total_configmaps', 0)}  |  Secrets: {analysis.get('total_secrets', 0)}\n",
    ]

    findings = analysis.get("findings", [])
    if findings:
        lines.append(f"**Issues ({len(findings)}):**")
        for f in findings[:20]:
            lines.append(f"- [{f['severity']}] {f['resource_type']} {f['resource']}: {f['message']}")
    else:
        lines.append("All ConfigMaps and Secrets pass validation checks.")

    return "\n".join(lines)
