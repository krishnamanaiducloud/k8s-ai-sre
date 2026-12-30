"""
Remediation Playbook Generation Engine.

For each finding type, auto-generate a playbook with exact
kubectl/helm/kustomize commands needed to fix it.
Include dry-run mode so engineers can preview changes before applying.
"""

import json
import logging
from typing import Dict, List, Optional

log = logging.getLogger(__name__)


def generate_playbook(finding: Dict) -> Dict:
    """Generate a remediation playbook for a finding."""
    pattern = finding.get("pattern", finding.get("type", finding.get("kind", ""))).lower()
    ns = finding.get("namespace", "default")
    name = finding.get("name", finding.get("pod", ""))
    severity = finding.get("severity", "medium")

    playbook = {
        "finding_type": pattern,
        "namespace": ns,
        "name": name,
        "severity": severity,
        "title": "",
        "description": "",
        "steps": [],
        "dry_run_commands": [],
        "apply_commands": [],
        "verify_commands": [],
        "rollback_commands": [],
    }

    # Route to specific playbook generator
    generators = {
        "oomkilled": _pb_oomkilled,
        "crashloopbackoff": _pb_crashloop,
        "highrestarts": _pb_crashloop,
        "eviction": _pb_eviction,
        "imagepullfailure": _pb_imagepull,
        "no_network_policy": _pb_no_netpol,
        "no_resource_limits": _pb_no_limits,
        "privileged_container": _pb_privileged,
        "host_network": _pb_host_network,
        "run_as_root": _pb_run_as_root,
        "missing_readiness_probe": _pb_missing_probe,
        "missing_liveness_probe": _pb_missing_probe,
        "shadow_deployment": _pb_shadow,
        "failed_apply": _pb_failed_apply,
        "out_of_sync": _pb_out_of_sync,
        "eol_image": _pb_eol_image,
        "unsigned_image": _pb_unsigned,
        "untrusted_registry": _pb_untrusted,
        "latest_tag": _pb_latest_tag,
        "quota_critical": _pb_quota,
        "hpa_at_max": _pb_hpa_max,
    }

    gen = generators.get(pattern)
    if gen:
        gen(finding, playbook)
    else:
        _pb_generic(finding, playbook)

    return playbook


def _owner_name(finding: Dict) -> str:
    """Derive deployment/statefulset name from finding."""
    owner = finding.get("owner", {})
    if owner.get("kind") == "ReplicaSet":
        parts = owner.get("name", "").rsplit("-", 1)
        return parts[0] if len(parts) > 1 else owner.get("name", "")
    return owner.get("name", finding.get("name", ""))


# PlaybookGenerators


def _pb_oomkilled(f: Dict, pb: Dict):
    ns = f.get("namespace", "default")
    deploy = _owner_name(f)
    container = f.get("container", "")
    mem_limit = f.get("memory_limit", "256Mi")
    # Recommend 1.5x current or 512Mi minimum
    new_limit = f.get("recommended_limit", "512Mi")
    new_request = f.get("recommended_request", "400Mi")

    pb["title"] = f"OOMKilled Remediation: {ns}/{deploy}"
    pb["description"] = f"Container '{container}' is being OOMKilled. Increase memory limits to prevent termination."
    pb["steps"] = [
        "1. Verify current memory usage with kubectl top",
        "2. Review application memory profiling",
        "3. Patch deployment with increased memory limits",
        "4. Monitor for stability after patch",
    ]
    pb["dry_run_commands"] = [
        f"kubectl top pod -n {ns} | grep {deploy}",
        f"kubectl get deployment {deploy} -n {ns} -o jsonpath='{{.spec.template.spec.containers[0].resources}}'",
        f"kubectl patch deployment {deploy} -n {ns} --type='json' --dry-run=client -o yaml -p='["
        f'{{"op":"replace","path":"/spec/template/spec/containers/0/resources/limits/memory","value":"{new_limit}"}},'
        f'{{"op":"replace","path":"/spec/template/spec/containers/0/resources/requests/memory","value":"{new_request}"}}'
        f"]'",
    ]
    pb["apply_commands"] = [
        f"kubectl patch deployment {deploy} -n {ns} --type='json' -p='["
        f'{{"op":"replace","path":"/spec/template/spec/containers/0/resources/limits/memory","value":"{new_limit}"}},'
        f'{{"op":"replace","path":"/spec/template/spec/containers/0/resources/requests/memory","value":"{new_request}"}}'
        f"]'",
    ]
    pb["verify_commands"] = [
        f"kubectl rollout status deployment/{deploy} -n {ns} --timeout=120s",
        f"kubectl top pod -n {ns} | grep {deploy}",
    ]
    pb["rollback_commands"] = [
        f"kubectl rollout undo deployment/{deploy} -n {ns}",
    ]


def _pb_crashloop(f: Dict, pb: Dict):
    ns = f.get("namespace", "default")
    deploy = _owner_name(f)
    container = f.get("container", "")

    pb["title"] = f"CrashLoop Remediation: {ns}/{deploy}"
    pb["description"] = "Container crashing repeatedly. Check logs and rollback if needed."
    pb["steps"] = [
        "1. Check container logs for error",
        "2. Check rollout history",
        "3. Rollback to last known good revision if needed",
    ]
    pb["dry_run_commands"] = [
        f"kubectl logs -n {ns} -l app={deploy} -c {container} --previous --tail=100",
        f"kubectl rollout history deployment/{deploy} -n {ns}",
        f"kubectl describe deployment {deploy} -n {ns}",
    ]
    pb["apply_commands"] = [
        f"kubectl rollout undo deployment/{deploy} -n {ns}",
    ]
    pb["verify_commands"] = [
        f"kubectl rollout status deployment/{deploy} -n {ns} --timeout=120s",
        f"kubectl get pods -n {ns} -l app={deploy}",
    ]
    pb["rollback_commands"] = [
        "# Re-deploy the intended version after fixing the root cause",
    ]


def _pb_eviction(f: Dict, pb: Dict):
    ns = f.get("namespace", "default")
    pb["title"] = f"Eviction Remediation: {ns}"
    pb["description"] = "Pod evicted due to node resource pressure."
    pb["steps"] = ["1. Check node conditions", "2. Add resource requests", "3. Set PriorityClass"]
    pb["dry_run_commands"] = ["kubectl top nodes", f"kubectl get events -n {ns} --sort-by=.lastTimestamp | head -20"]
    pb["apply_commands"] = ["# Set PriorityClass on critical workloads"]
    pb["verify_commands"] = [f"kubectl get pods -n {ns}"]


def _pb_imagepull(f: Dict, pb: Dict):
    ns = f.get("namespace", "default")
    image = f.get("image", "")
    pb["title"] = f"ImagePull Remediation: {image}"
    pb["description"] = f"Image pull failed for {image}."
    pb["dry_run_commands"] = [
        f"kubectl get pod {f.get('pod', '')} -n {ns} -o jsonpath='{{.spec.imagePullSecrets}}'",
        f"# Verify image exists: docker pull {image}",
    ]
    pb["apply_commands"] = [
        f"kubectl create secret docker-registry regcred -n {ns} --docker-server=<registry> --docker-username=<user> --docker-password=<pass> --dry-run=client -o yaml | kubectl apply -f -",
    ]


def _pb_no_netpol(f: Dict, pb: Dict):
    ns = f.get("namespace", "default")
    pb["title"] = f"Missing NetworkPolicy: {ns}"
    pb["description"] = "Namespace has no deny-all NetworkPolicy."
    pb["dry_run_commands"] = [
        f"kubectl get networkpolicies -n {ns}",
        f"cat <<EOF | kubectl apply --dry-run=client -o yaml -f -\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: default-deny-all\n  namespace: {ns}\nspec:\n  podSelector: {{}}\n  policyTypes: [Ingress, Egress]\nEOF",
    ]
    pb["apply_commands"] = [
        f"cat <<EOF | kubectl apply -f -\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: default-deny-all\n  namespace: {ns}\nspec:\n  podSelector: {{}}\n  policyTypes: [Ingress, Egress]\nEOF",
    ]
    pb["verify_commands"] = [f"kubectl get networkpolicies -n {ns}"]


def _pb_no_limits(f: Dict, pb: Dict):
    ns = f.get("namespace", "default")
    deploy = f.get("name", "")
    pb["title"] = f"Missing Resource Limits: {ns}/{deploy}"
    pb["description"] = "Containers without resource limits can cause noisy-neighbor issues."
    pb["dry_run_commands"] = [
        f"kubectl get deployment {deploy} -n {ns} -o jsonpath='{{.spec.template.spec.containers[*].resources}}'",
    ]
    pb["apply_commands"] = [
        f"kubectl set resources deployment/{deploy} -n {ns} --limits=cpu=500m,memory=512Mi --requests=cpu=100m,memory=128Mi",
    ]


def _pb_privileged(f: Dict, pb: Dict):
    ns = f.get("namespace", "default")
    name = f.get("name", "")
    pb["title"] = f"Privileged Container: {ns}/{name}"
    pb["description"] = "Container running in privileged mode — high security risk."
    pb["dry_run_commands"] = [
        f"kubectl get deployment {name} -n {ns} -o jsonpath='{{.spec.template.spec.containers[*].securityContext}}'",
    ]
    pb["apply_commands"] = [
        f'kubectl patch deployment {name} -n {ns} --type=\'json\' -p=\'[{{"op":"replace","path":"/spec/template/spec/containers/0/securityContext/privileged","value":false}}]\'',
    ]


def _pb_host_network(f: Dict, pb: Dict):
    ns = f.get("namespace", "default")
    pb["title"] = f"Host Network: {ns}/{f.get('name', '')}"
    pb["description"] = "Pod using hostNetwork — can access node network stack."
    pb["dry_run_commands"] = [f"kubectl get pod {f.get('name', '')} -n {ns} -o jsonpath='{{.spec.hostNetwork}}'"]
    pb["apply_commands"] = ["# Remove hostNetwork: true from pod spec"]


def _pb_run_as_root(f: Dict, pb: Dict):
    ns = f.get("namespace", "default")
    name = f.get("name", "")
    pb["title"] = f"Run as Root: {ns}/{name}"
    pb["description"] = "Container running as root user."
    pb["dry_run_commands"] = [
        f"kubectl get deployment {name} -n {ns} -o jsonpath='{{.spec.template.spec.containers[*].securityContext}}'",
    ]
    pb["apply_commands"] = [
        f'kubectl patch deployment {name} -n {ns} --type=\'json\' -p=\'[{{"op":"add","path":"/spec/template/spec/containers/0/securityContext/runAsNonRoot","value":true}}]\'',
    ]


def _pb_missing_probe(f: Dict, pb: Dict):
    ns = f.get("namespace", "default")
    deploy = f.get("name", "")
    pb["title"] = f"Missing Health Probe: {ns}/{deploy}"
    pb["description"] = "Missing liveness/readiness probe — pod failures won't be detected."
    pb["dry_run_commands"] = [
        f"kubectl get deployment {deploy} -n {ns} -o jsonpath='{{.spec.template.spec.containers[0]}}' | python -m json.tool",
    ]
    pb["apply_commands"] = [
        "# Add appropriate probes based on application endpoints",
    ]


def _pb_shadow(f: Dict, pb: Dict):
    ns = f.get("namespace", "default")
    kind = f.get("kind", "Deployment")
    name = f.get("name", "")
    pb["title"] = f"Shadow {kind}: {ns}/{name}"
    pb["description"] = f"{kind} exists in cluster but not managed by GitOps."
    pb["dry_run_commands"] = [
        f"kubectl get {kind.lower()} {name} -n {ns} -o yaml",
        f"kubectl get {kind.lower()} {name} -n {ns} -o jsonpath='{{.metadata.labels}}'",
    ]
    pb["apply_commands"] = [
        "# Option 1: Add to Git repo and let GitOps manage it",
        "# Option 2: Delete if not needed",
        f"kubectl delete {kind.lower()} {name} -n {ns} --dry-run=client",
    ]


def _pb_failed_apply(f: Dict, pb: Dict):
    name = f.get("app", f.get("name", ""))
    pb["title"] = f"Failed Apply: {name}"
    pb["description"] = "GitOps resource failed to apply."
    pb["dry_run_commands"] = [
        f"# ArgoCD: argocd app get {name}",
        f"# Flux: flux get kustomization {name}",
    ]
    pb["apply_commands"] = [
        f"# ArgoCD: argocd app sync {name} --force",
        f"# Flux: flux reconcile kustomization {name}",
    ]


def _pb_out_of_sync(f: Dict, pb: Dict):
    name = f.get("app", f.get("name", ""))
    pb["title"] = f"Out of Sync: {name}"
    pb["description"] = "Live state differs from Git desired state."
    pb["dry_run_commands"] = [
        f"# ArgoCD: argocd app diff {name}",
    ]
    pb["apply_commands"] = [
        f"# ArgoCD: argocd app sync {name}",
        f"# Flux: flux reconcile kustomization {name}",
    ]


def _pb_eol_image(f: Dict, pb: Dict):
    ns = f.get("namespace", "default")
    image = f.get("image", "")
    pb["title"] = f"EOL Image: {image}"
    pb["description"] = "Image uses an end-of-life base. Update to a supported version."
    pb["dry_run_commands"] = [
        f"kubectl get pods -n {ns} -o jsonpath='{{.items[*].spec.containers[*].image}}' | tr ' ' '\\n' | sort -u | grep '{image.split(':')[0] if ':' in image else image}'",
    ]
    pb["apply_commands"] = [
        "# Update image in deployment manifest to a supported version",
    ]


def _pb_unsigned(f: Dict, pb: Dict):
    image = f.get("image", "")
    pb["title"] = f"Unsigned Image: {image}"
    pb["description"] = "Image has no cosign signature or provenance attestation."
    pb["dry_run_commands"] = [
        f"cosign verify {image} --certificate-identity-regexp='.*' --certificate-oidc-issuer-regexp='.*' 2>&1 || echo 'Not signed'",
    ]
    pb["apply_commands"] = [
        f"cosign sign {image}",
    ]


def _pb_untrusted(f: Dict, pb: Dict):
    image = f.get("image", "")
    pb["title"] = f"Untrusted Registry: {image}"
    pb["description"] = "Image from an untrusted registry."
    pb["apply_commands"] = ["# Mirror image to trusted registry and update manifests"]


def _pb_latest_tag(f: Dict, pb: Dict):
    image = f.get("image", "")
    pb["title"] = f"Latest Tag: {image}"
    pb["description"] = "Image uses :latest — non-reproducible builds."
    pb["apply_commands"] = ["# Pin to a specific image digest: image@sha256:..."]


def _pb_quota(f: Dict, pb: Dict):
    ns = f.get("namespace", "default")
    pb["title"] = f"Quota Critical: {ns}"
    pb["description"] = "Namespace approaching resource quota limits."
    pb["dry_run_commands"] = [f"kubectl describe resourcequota -n {ns}"]
    pb["apply_commands"] = [
        f'kubectl patch resourcequota <quota-name> -n {ns} -p \'{{"spec":{{"hard":{{"cpu":"<new-limit>","memory":"<new-limit>"}}}}}}\'',
    ]


def _pb_hpa_max(f: Dict, pb: Dict):
    ns = f.get("namespace", "default")
    name = f.get("name", "")
    max_r = f.get("max_replicas", 10)
    pb["title"] = f"HPA at Max: {ns}/{name}"
    pb["description"] = f"HPA at max replicas ({max_r})."
    pb["apply_commands"] = [
        f'kubectl patch hpa {name} -n {ns} -p \'{{"spec":{{"maxReplicas":{max_r + 5}}}}}\'',
    ]


def _pb_generic(f: Dict, pb: Dict):
    pb["title"] = f"Finding: {f.get('namespace', '')}/{f.get('name', '')}"
    pb["description"] = f"Type: {f.get('pattern', f.get('type', 'unknown'))}"
    pb["dry_run_commands"] = [
        f"kubectl describe {f.get('kind', 'pod')} {f.get('name', '')} -n {f.get('namespace', 'default')}"
    ]


def generate_playbooks(findings: List[Dict]) -> List[Dict]:
    """Generate playbooks for a list of findings."""
    return [generate_playbook(f) for f in findings]
