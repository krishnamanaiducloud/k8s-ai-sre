#!/usr/bin/env python3
"""Render every Helm profile and common profile composition."""

from __future__ import annotations

import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
CHART = ROOT / "chart" / "k8s-ai-sre"


def _wsl_root() -> str:
    resolved = str(ROOT.resolve()).replace("\\", "/")
    if len(resolved) > 1 and resolved[1] == ":":
        return f"/mnt/{resolved[0].lower()}{resolved[2:]}"
    return resolved


def _helm_command(args: list[str]) -> list[str]:
    if shutil.which("helm"):
        return ["helm", *args]
    if shutil.which("wsl"):
        script = "cd " + shlex.quote(_wsl_root()) + " && helm " + shlex.join(args)
        return ["wsl", "sh", "-lc", script]
    raise SystemExit("helm validation failed: neither helm nor wsl is available")


def run_helm(args: list[str], *, expected_error: str = "") -> int:
    label = "helm " + " ".join(args)
    print("+ " + label)
    quiet_template = args[:1] == ["template"]
    stdout = subprocess.DEVNULL if quiet_template or expected_error else None
    stderr = subprocess.PIPE if expected_error else None
    completed = subprocess.run(_helm_command(args), cwd=ROOT, stdout=stdout, stderr=stderr, text=True)

    if expected_error:
        if completed.returncode == 0 or expected_error not in completed.stderr:
            print(f"expected Helm error containing {expected_error!r} for {label}")
            return 1
        print("expected Helm validation failure observed")
        return 0
    return completed.returncode


def _prod_render(*extra: str) -> dict[str, dict]:
    """Keep rendered Secret values in memory and out of CI logs."""
    args = [
        "template",
        "sre",
        "chart/k8s-ai-sre",
        "-n",
        "qa-restricted",
        "-f",
        "chart/k8s-ai-sre/values-prod.yaml",
        *extra,
    ]
    result = subprocess.run(_helm_command(args), cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
    if result.returncode:
        raise SystemExit("Production profile rendering failed")
    try:
        docs = [doc for doc in yaml.safe_load_all(result.stdout) if doc]
    except yaml.YAMLError:
        raise SystemExit("Invalid YAML in the rendered production profile") from None
    return {doc["kind"]: doc for doc in docs}


def check_production_contracts() -> None:
    """Exercise offline rendering. A real Helm upgrade separately verifies live lookup."""
    prod = _prod_render()
    pod = prod["Deployment"]["spec"]["template"]
    assert prod["Deployment"]["spec"]["strategy"] == {"type": "Recreate"}
    assert prod["ConfigMap"]["data"]["CHAT_HISTORY_DB"] == "/data/chat_history.db"
    assert {"name": "data", "mountPath": "/data"} in pod["spec"]["containers"][0]["volumeMounts"]
    volume = next(volume for volume in pod["spec"]["volumes"] if volume["name"] == "data")
    assert volume["persistentVolumeClaim"]["claimName"] == prod["PersistentVolumeClaim"]["metadata"]["name"]
    auth = prod["Secret"]["stringData"]
    for key, length in (("ADMIN_TOKEN", 48), ("VIEWER_TOKEN", 48), ("APP_SESSION_SECRET", 64)):
        assert len(auth[key]) == length and auth[key].isalnum(), f"Invalid generated credential for {key}"
    checksum = pod["metadata"]["annotations"]["checksum/auth"]
    repeat = _prod_render("--is-upgrade")
    assert repeat["Deployment"]["spec"]["template"]["metadata"]["annotations"]["checksum/auth"] == checksum
    rotate = _prod_render("--is-upgrade", "--set-string", "auth.viewerToken=offline-test-viewer")
    assert rotate["Secret"]["stringData"]["VIEWER_TOKEN"] == "offline-test-viewer"
    assert rotate["Deployment"]["spec"]["template"]["metadata"]["annotations"]["checksum/auth"] != checksum
    external = _prod_render("--set", "auth.existingSecret=external-auth,tests.enabled=false")
    external_pod = external["Deployment"]["spec"]["template"]
    assert "Secret" not in external and "checksum/auth" not in external_pod["metadata"]["annotations"]
    assert {"secretRef": {"name": "external-auth"}} in external_pod["spec"]["containers"][0]["envFrom"]
    assert "Pod" not in external

    # envFrom is read only at container startup. The rollout marker must not
    # expose any credential or a guessable fingerprint of a short password.
    marker = "k8s-ai-sre.io/integrations-revision"
    assert marker not in pod["metadata"]["annotations"]
    managed = "auth.existingSecret=external-auth,integrations.createSecret=true"
    for dummy in ("test-value-a", "test-value-b"):
        rendered = _prod_render(
            "--is-upgrade", "--set", managed, "--set-string", f"integrations.secret.grafanaPass={dummy}"
        )
        generated = rendered["Secret"]
        assert generated["stringData"]["GRAFANA_PASS"] == dummy
        template = rendered["Deployment"]["spec"]["template"]
        ref = {"secretRef": {"name": generated["metadata"]["name"]}}
        assert ref in template["spec"]["containers"][0]["envFrom"]
        # helm template uses revision 1, even with --is-upgrade.
        assert template["metadata"]["annotations"][marker] == "1"
        assert dummy not in str(template)
    provided = _prod_render("--set", managed + ",integrations.existingSecret=external-integrations")
    template = provided["Deployment"]["spec"]["template"]
    assert "Secret" not in provided and marker not in template["metadata"]["annotations"]
    assert {"secretRef": {"name": "external-integrations"}} in template["spec"]["containers"][0]["envFrom"]

    hook = prod["Pod"]
    labels = hook["metadata"]["labels"]
    assert hook["metadata"]["namespace"] == "qa-restricted"
    assert hook["spec"]["automountServiceAccountToken"] is False
    assert hook["spec"]["containers"][0]["securityContext"]["allowPrivilegeEscalation"] is False
    check = hook["spec"]["containers"][0]["command"][-1]
    assert "curl -fsS" in check and "--retry-connrefused" in check
    assert "--retry 5 " in check and "--retry-max-time 20" in check and "--max-time 5" in check
    assert "/api/health" in check
    policy = prod["NetworkPolicy"]["spec"]
    service = prod["Service"]["spec"]
    for selector in (service["selector"], policy["podSelector"]["matchLabels"]):
        assert selector.items() <= pod["metadata"]["labels"].items()
        assert not selector.items() <= labels.items(), "The test client must not be selected as an agent"
    peer = {
        "podSelector": {
            "matchLabels": {"app.kubernetes.io/instance": "sre", "app.kubernetes.io/component": "connection-test"}
        }
    }
    assert peer["podSelector"]["matchLabels"].items() <= labels.items()
    expected = {"from": [peer], "ports": [{"protocol": "TCP", "port": service["ports"][0]["port"]}]}
    assert expected in policy["ingress"], "Missing namespace-local Helm test access"
    assert expected not in external["NetworkPolicy"]["spec"]["ingress"]
    # Offline rendering has no cluster to look up. It must never replace the
    # control plane with every pod in the default namespace.
    assert not any(
        peer.get("namespaceSelector", {}).get("matchLabels", {}).get("kubernetes.io/metadata.name") == "default"
        for rule in policy["egress"] for peer in rule.get("to", [])
    )
    targets = 'networkPolicy.egress.kubernetesApiTargets=[{"ip":"192.0.2.7","port":6443},{"ip":"2001:db8::5","port":443}]'
    explicit = _prod_render("--set-json", targets)["NetworkPolicy"]["spec"]["egress"]
    api_rules = [r for r in explicit if any("ipBlock" in p for p in r.get("to", []))]
    assert api_rules == [
        {"to": [{"ipBlock": {"cidr": ip}}], "ports": [{"protocol": "TCP", "port": port}]}
        for ip, port in (("192.0.2.7/32", 6443), ("2001:db8::5/128", 443))
    ]
    disabled = _prod_render("--set-json", targets, "--set", "networkPolicy.egress.kubernetesApi=false")
    assert disabled["NetworkPolicy"]["spec"]["egress"] == policy["egress"]
    for bad in (targets.replace("192.0.2.7", "0.0.0.0/0"), targets.replace("6443", "65536")):
        if run_helm(["template", "sre", "chart/k8s-ai-sre", "--set", "networkPolicy.enabled=true",
                     "--set-json", bad], expected_error="Kubernetes API targets require a single IP"):
            raise SystemExit("Unsafe Kubernetes API target was accepted")
    print("Production Secret, rollout and namespace-local connection test contracts passed")


def main() -> int:
    if not CHART.exists():
        print("Helm chart not found: " + str(CHART))
        return 1

    rc = run_helm(["lint", "chart/k8s-ai-sre"])
    if rc:
        return rc

    value_files = sorted(CHART.glob("values*.yaml"))
    for values_file in value_files:
        rel = values_file.relative_to(ROOT).as_posix()
        rc = run_helm(["template", "sre", "chart/k8s-ai-sre", "-n", "ai", "-f", rel])
        if rc:
            return rc

    platform_profiles = ["eks", "aks", "gke", "rke", "rke2", "k3s", "rancher", "baremetal", "custom"]
    for profile in platform_profiles:
        rc = run_helm(
            [
                "template",
                "sre",
                "chart/k8s-ai-sre",
                "-n",
                "ai",
                "-f",
                "chart/k8s-ai-sre/values-prod.yaml",
                "-f",
                f"chart/k8s-ai-sre/values-{profile}.yaml",
                "--set",
                f"profile=prod-{profile}",
            ]
        )
        if rc:
            return rc

    rc = run_helm(
        [
            "template",
            "sre",
            "chart/k8s-ai-sre",
            "-n",
            "ai",
            "-f",
            "chart/k8s-ai-sre/values-prod.yaml",
            "-f",
            "chart/k8s-ai-sre/values-openshift.yaml",
            "--set",
            "profile=prod-openshift",
        ]
    )
    if rc:
        return rc

    rc = run_helm(
        [
            "template",
            "sre",
            "chart/k8s-ai-sre",
            "-n",
            "ai",
            "-f",
            "chart/k8s-ai-sre/values-prod.yaml",
            "-f",
            "chart/k8s-ai-sre/values-openshift.yaml",
            "-f",
            "chart/k8s-ai-sre/values-openshift-integrated.yaml",
            "--set",
            "profile=prod-openshift-integrated",
        ]
    )
    if rc:
        return rc

    prod = ["template", "sre", "chart/k8s-ai-sre", "-n", "ai", "-f", "chart/k8s-ai-sre/values-prod.yaml"]
    for override in (
        "replicaCount=2",
        "autoscaling.enabled=true,autoscaling.maxReplicas=2",
        "persistence.pvc.accessMode=ReadWriteOncePod,autoscaling.enabled=true",
        "deployment.strategy.type=RollingUpdate",
        "deployment.strategy.rollingUpdate.maxSurge=1",
        "persistence.pvc.accessMode=ReadWriteOncePod,deployment.strategy.type=RollingUpdate",
        "deployment.strategy.type=Recreate,deployment.strategy.rollingUpdate.maxSurge=0",
    ):
        rc = run_helm([*prod, "--set", override], expected_error="single-writer persistence.pvc")
        if rc:
            return rc
    for override, message in (
        ("persistence.type=PVC", "persistence.type must be"),
        ("persistence.pvc.accessMode=ReadOnlyMany", "persistence.pvc.accessMode must be"),
    ):
        rc = run_helm([*prod, "--set", override], expected_error=message)
        if rc:
            return rc
    for override in (
        "deployment.strategy.type=Recreate",
        "persistence.pvc.accessMode=ReadWriteOncePod,deployment.strategy.type=Recreate",
        "persistence.type=emptyDir,deployment.strategy.type=RollingUpdate",
        "persistence.pvc.accessMode=ReadWriteMany,deployment.strategy.type=RollingUpdate",
        "autoscaling.enabled=true,autoscaling.maxReplicas=1",
        "autoscaling.enabled=false,autoscaling.maxReplicas=5",
        "persistence.type=emptyDir,autoscaling.enabled=true",
        "persistence.pvc.accessMode=ReadWriteMany,autoscaling.enabled=true",
    ):
        rc = run_helm([*prod, "--set", override])
        if rc:
            return rc

    check_production_contracts()
    print("helm profile validation passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
