"""
Policy-as-Code Dashboard — OPA/Kyverno policy management & violation tracking.

Capabilities:
- Scan for OPA Gatekeeper constraints and Kyverno policies
- List violations per policy with affected resources
- Impact simulation for new policies (dry-run)
- Auto-remediation suggestions for common violations
- Policy coverage scoring per namespace
"""

import json
import logging
import os
import subprocess
import threading

import kubectl_tool as _kubectl_tool
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

_ENABLED = os.environ.get("POLICY_ENGINE_ENABLED", "true").lower() != "false"
_lock = threading.Lock()
_last_scan: Optional[Dict] = None


def _kubectl(cmd: str, timeout: int = 15) -> str:
    """Run kubectl command string."""
    result = _kubectl_tool.run_text(cmd, timeout=timeout)
    return result if result else "ERROR: kubectl command failed"


def _kubectl_json(cmd: str, timeout: int = 15) -> Optional[Dict]:
    """Run kubectl command string expecting JSON."""
    return _kubectl_tool.run_json(cmd, timeout=timeout)


# OPAGatekeeper


def scan_gatekeeper() -> Dict:
    """Scan OPA Gatekeeper constraints and violations."""
    result = {
        "available": False,
        "constraint_templates": [],
        "constraints": [],
        "violations": [],
        "total_violations": 0,
    }

    # Check if Gatekeeper is installed
    gk_pods = _kubectl("kubectl get pods -n gatekeeper-system -o name 2>/dev/null")
    if not gk_pods or gk_pods.startswith("ERROR"):
        return result

    result["available"] = True

    # Get constraint templates
    templates = _kubectl_json("kubectl get constrainttemplates -o json 2>/dev/null")
    if templates:
        for t in templates.get("items", []):
            result["constraint_templates"].append(
                {
                    "name": t["metadata"]["name"],
                    "kind": t.get("spec", {}).get("crd", {}).get("spec", {}).get("names", {}).get("kind", ""),
                    "created": t["metadata"].get("creationTimestamp", ""),
                }
            )

    # Get constraints and their violations
    for tmpl in result["constraint_templates"]:
        kind = tmpl.get("kind")
        if not kind:
            continue
        constraints = _kubectl_json(f"kubectl get {kind} -o json 2>/dev/null")
        if not constraints:
            continue
        for c in constraints.get("items", []):
            name = c["metadata"]["name"]
            enforcement = c.get("spec", {}).get("enforcementAction", "deny")
            violations = c.get("status", {}).get("violations", [])
            total_v = c.get("status", {}).get("totalViolations", 0)

            result["constraints"].append(
                {
                    "name": name,
                    "kind": kind,
                    "enforcement": enforcement,
                    "total_violations": total_v,
                }
            )

            for v in violations[:50]:
                result["violations"].append(
                    {
                        "policy": name,
                        "kind": kind,
                        "enforcement": enforcement,
                        "resource_kind": v.get("kind", ""),
                        "resource_name": v.get("name", ""),
                        "resource_namespace": v.get("namespace", ""),
                        "message": v.get("message", ""),
                    }
                )

    result["total_violations"] = len(result["violations"])
    return result


# Kyverno


def scan_kyverno() -> Dict:
    """Scan Kyverno policies and policy reports."""
    result = {
        "available": False,
        "cluster_policies": [],
        "namespace_policies": [],
        "violations": [],
        "total_violations": 0,
    }

    # Check if Kyverno is installed
    ky_pods = _kubectl("kubectl get pods -n kyverno -o name 2>/dev/null")
    if not ky_pods or ky_pods.startswith("ERROR"):
        return result

    result["available"] = True

    # Get cluster policies
    cpolicies = _kubectl_json("kubectl get clusterpolicies -o json 2>/dev/null")
    if cpolicies:
        for p in cpolicies.get("items", []):
            name = p["metadata"]["name"]
            rules = p.get("spec", {}).get("rules", [])
            background = p.get("spec", {}).get("background", True)
            action = p.get("spec", {}).get("validationFailureAction", "Audit")
            result["cluster_policies"].append(
                {
                    "name": name,
                    "rules": len(rules),
                    "action": action,
                    "background": background,
                    "rule_names": [r.get("name", "") for r in rules],
                }
            )

    # Get namespace policies
    npolicies = _kubectl_json("kubectl get policies -A -o json 2>/dev/null")
    if npolicies:
        for p in npolicies.get("items", []):
            result["namespace_policies"].append(
                {
                    "name": p["metadata"]["name"],
                    "namespace": p["metadata"].get("namespace", ""),
                    "rules": len(p.get("spec", {}).get("rules", [])),
                    "action": p.get("spec", {}).get("validationFailureAction", "Audit"),
                }
            )

    # Get policy reports for violations
    reports = _kubectl_json("kubectl get policyreports -A -o json 2>/dev/null")
    if reports:
        for r in reports.get("items", []):
            ns = r["metadata"].get("namespace", "")
            for res in r.get("results", []):
                if res.get("result") == "fail":
                    result["violations"].append(
                        {
                            "policy": res.get("policy", ""),
                            "rule": res.get("rule", ""),
                            "namespace": ns,
                            "resource_kind": (
                                res.get("resources", [{}])[0].get("kind", "") if res.get("resources") else ""
                            ),
                            "resource_name": (
                                res.get("resources", [{}])[0].get("name", "") if res.get("resources") else ""
                            ),
                            "message": res.get("message", ""),
                            "severity": res.get("severity", "medium"),
                            "category": res.get("category", ""),
                        }
                    )

    # Cluster policy reports
    creports = _kubectl_json("kubectl get clusterpolicyreports -o json 2>/dev/null")
    if creports:
        for r in creports.get("items", []):
            for res in r.get("results", []):
                if res.get("result") == "fail":
                    result["violations"].append(
                        {
                            "policy": res.get("policy", ""),
                            "rule": res.get("rule", ""),
                            "namespace": "cluster-wide",
                            "resource_kind": (
                                res.get("resources", [{}])[0].get("kind", "") if res.get("resources") else ""
                            ),
                            "resource_name": (
                                res.get("resources", [{}])[0].get("name", "") if res.get("resources") else ""
                            ),
                            "message": res.get("message", ""),
                            "severity": res.get("severity", "medium"),
                        }
                    )

    result["total_violations"] = len(result["violations"])
    return result


# PolicyCoverage Scoring


def compute_policy_coverage() -> Dict:
    """Score how well policies cover the cluster."""
    categories = {
        "pod_security": {"present": False, "description": "Pod security standards (runAsNonRoot, drop capabilities)"},
        "resource_limits": {"present": False, "description": "Require resource requests/limits on all containers"},
        "image_policy": {"present": False, "description": "Restrict image registries or require signed images"},
        "network_policy": {"present": False, "description": "Default-deny network policies per namespace"},
        "privilege_escalation": {"present": False, "description": "Block privileged containers and hostPath mounts"},
        "label_requirements": {"present": False, "description": "Require standard labels on all resources"},
    }

    # Check OPA
    gk = scan_gatekeeper()
    if gk["available"]:
        for c in gk.get("constraints", []):
            name_lower = c["name"].lower()
            kind_lower = c["kind"].lower()
            if any(w in name_lower or w in kind_lower for w in ("security", "psp", "pod-security")):
                categories["pod_security"]["present"] = True
            if any(w in name_lower or w in kind_lower for w in ("limit", "resource", "container-limit")):
                categories["resource_limits"]["present"] = True
            if any(w in name_lower or w in kind_lower for w in ("image", "registry", "allowed-repo")):
                categories["image_policy"]["present"] = True
            if any(w in name_lower or w in kind_lower for w in ("privilege", "hostpath", "host-path")):
                categories["privilege_escalation"]["present"] = True
            if any(w in name_lower or w in kind_lower for w in ("label", "required-label")):
                categories["label_requirements"]["present"] = True

    # Check Kyverno
    ky = scan_kyverno()
    if ky["available"]:
        all_rule_names = []
        for p in ky.get("cluster_policies", []):
            all_rule_names.extend(p.get("rule_names", []))
            all_rule_names.append(p["name"])
        combined = " ".join(all_rule_names).lower()
        if any(w in combined for w in ("security", "psp", "run-as-non-root", "seccomp")):
            categories["pod_security"]["present"] = True
        if any(w in combined for w in ("limit", "resource", "require-resource")):
            categories["resource_limits"]["present"] = True
        if any(w in combined for w in ("image", "registry", "verify-image")):
            categories["image_policy"]["present"] = True
        if any(w in combined for w in ("privilege", "hostpath", "host-namespace")):
            categories["privilege_escalation"]["present"] = True
        if any(w in combined for w in ("label", "require-label")):
            categories["label_requirements"]["present"] = True

    # Check native network policies
    netpol = _kubectl_json("kubectl get networkpolicies -A -o json 2>/dev/null")
    if netpol and netpol.get("items"):
        categories["network_policy"]["present"] = True

    covered = sum(1 for c in categories.values() if c["present"])
    total = len(categories)
    score = round(covered / total * 100, 1)

    return {
        "score": score,
        "covered": covered,
        "total": total,
        "categories": categories,
        "gatekeeper_available": gk["available"],
        "kyverno_available": ky["available"],
    }


# FullScan


def run_full_scan() -> Dict:
    """Run a complete policy scan."""
    if not _ENABLED:
        return {"error": "Policy engine is disabled. Set POLICY_ENGINE_ENABLED=true."}

    now = datetime.now(timezone.utc).isoformat()
    gatekeeper = scan_gatekeeper()
    kyverno = scan_kyverno()
    coverage = compute_policy_coverage()

    all_violations = gatekeeper.get("violations", []) + kyverno.get("violations", [])

    # Group violations by severity
    by_severity = {}
    for v in all_violations:
        sev = v.get("severity", "medium")
        by_severity.setdefault(sev, []).append(v)

    result = {
        "ts": now,
        "scanned": True,
        "gatekeeper": gatekeeper,
        "kyverno": kyverno,
        "coverage": coverage,
        "total_violations": len(all_violations),
        "violations_by_severity": {k: len(v) for k, v in by_severity.items()},
        "all_violations": all_violations[:100],
    }

    with _lock:
        global _last_scan
        _last_scan = result

    return result


def get_summary() -> Dict:
    with _lock:
        if _last_scan:
            return {
                "scanned": True,
                "ts": _last_scan["ts"],
                "total_violations": _last_scan["total_violations"],
                "violations_by_severity": _last_scan["violations_by_severity"],
                "coverage_score": _last_scan["coverage"]["score"],
                "gatekeeper_available": _last_scan["gatekeeper"]["available"],
                "kyverno_available": _last_scan["kyverno"]["available"],
            }
    return {"scanned": False}


def get_report() -> Optional[Dict]:
    with _lock:
        return _last_scan


# PolicyTemplates (text-to-code)

_POLICY_TEMPLATES = {
    "require-resource-limits": {
        "description": "Require CPU and memory requests/limits on all containers",
        "engine": "kyverno",
        "category": "resource_limits",
        "severity": "medium",
        "kyverno": """apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-resource-limits
  annotations:
    policies.kyverno.io/title: Require Resource Limits
    policies.kyverno.io/category: Best Practices
    policies.kyverno.io/severity: medium
spec:
  validationFailureAction: Enforce
  rules:
  - name: require-requests-and-limits
    match:
      any:
      - resources:
          kinds: [Pod]
    validate:
      message: "All containers must have CPU and memory requests and limits."
      pattern:
        spec:
          containers:
          - resources:
              requests:
                cpu: "?*"
                memory: "?*"
              limits:
                cpu: "?*"
                memory: "?*"
""",
        "opa": """apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8srequireresourcelimits
spec:
  crd:
    spec:
      names:
        kind: K8sRequireResourceLimits
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8srequireresourcelimits
        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          not container.resources.limits.cpu
          msg := sprintf("Container %v has no CPU limit", [container.name])
        }
        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          not container.resources.limits.memory
          msg := sprintf("Container %v has no memory limit", [container.name])
        }
""",
    },
    "disallow-privileged": {
        "description": "Block privileged containers from running",
        "engine": "kyverno",
        "category": "pod_security",
        "severity": "critical",
        "kyverno": """apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-privileged-containers
spec:
  validationFailureAction: Enforce
  rules:
  - name: deny-privileged
    match:
      any:
      - resources:
          kinds: [Pod]
    validate:
      message: "Privileged containers are not allowed."
      pattern:
        spec:
          containers:
          - securityContext:
              privileged: "false"
""",
        "opa": """apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8spspprivilegedcontainer
spec:
  crd:
    spec:
      names:
        kind: K8sPSPPrivilegedContainer
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8spspprivilegedcontainer
        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          container.securityContext.privileged == true
          msg := sprintf("Container %v is privileged", [container.name])
        }
""",
    },
    "require-non-root": {
        "description": "Require all containers to run as non-root user",
        "engine": "kyverno",
        "category": "pod_security",
        "severity": "high",
        "kyverno": """apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-run-as-non-root
spec:
  validationFailureAction: Enforce
  rules:
  - name: run-as-non-root
    match:
      any:
      - resources:
          kinds: [Pod]
    validate:
      message: "Containers must run as non-root."
      pattern:
        spec:
          containers:
          - securityContext:
              runAsNonRoot: true
""",
        "opa": """apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8spsprunasnonroot
spec:
  crd:
    spec:
      names:
        kind: K8sPSPRunAsNonRoot
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8spsprunasnonroot
        violation[{"msg": msg}] {
          not input.review.object.spec.securityContext.runAsNonRoot
          container := input.review.object.spec.containers[_]
          not container.securityContext.runAsNonRoot
          msg := sprintf("Container %v must set runAsNonRoot", [container.name])
        }
""",
    },
    "restrict-image-registries": {
        "description": "Only allow images from approved registries",
        "engine": "kyverno",
        "category": "image_policy",
        "severity": "high",
        "kyverno": """apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: restrict-image-registries
spec:
  validationFailureAction: Enforce
  rules:
  - name: validate-registries
    match:
      any:
      - resources:
          kinds: [Pod]
    validate:
      message: "Images must be from approved registries."
      pattern:
        spec:
          containers:
          - image: "docker.io/* | gcr.io/* | quay.io/* | registry.k8s.io/*"
""",
        "opa": """apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8sallowedrepos
spec:
  crd:
    spec:
      names:
        kind: K8sAllowedRepos
      validation:
        openAPIV3Schema:
          properties:
            repos:
              type: array
              items:
                type: string
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8sallowedrepos
        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          not startswith(container.image, input.parameters.repos[_])
          msg := sprintf("Image %v is not from an approved registry", [container.image])
        }
""",
    },
    "disallow-latest-tag": {
        "description": "Block images using :latest tag",
        "engine": "kyverno",
        "category": "image_policy",
        "severity": "medium",
        "kyverno": """apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: disallow-latest-tag
spec:
  validationFailureAction: Enforce
  rules:
  - name: deny-latest
    match:
      any:
      - resources:
          kinds: [Pod]
    validate:
      message: "Using ':latest' tag is not allowed."
      pattern:
        spec:
          containers:
          - image: "!*:latest"
""",
        "opa": """apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8sdisallowlatesttag
spec:
  crd:
    spec:
      names:
        kind: K8sDisallowLatestTag
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8sdisallowlatesttag
        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          endswith(container.image, ":latest")
          msg := sprintf("Image %v uses :latest tag", [container.image])
        }
""",
    },
    "default-deny-network-policy": {
        "description": "Apply default-deny NetworkPolicy to a namespace",
        "engine": "native",
        "category": "network_policy",
        "severity": "high",
        "kyverno": """apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: add-default-deny-networkpolicy
spec:
  rules:
  - name: default-deny
    match:
      any:
      - resources:
          kinds: [Namespace]
    generate:
      kind: NetworkPolicy
      apiVersion: networking.k8s.io/v1
      name: default-deny-all
      namespace: "{{request.object.metadata.name}}"
      data:
        spec:
          podSelector: {}
          policyTypes:
          - Ingress
          - Egress
""",
        "opa": """# Native K8s NetworkPolicy (no Gatekeeper needed)
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: <namespace>
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
""",
    },
    "require-labels": {
        "description": "Require standard labels (app, env, team) on all deployments",
        "engine": "kyverno",
        "category": "label_requirements",
        "severity": "low",
        "kyverno": """apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-labels
spec:
  validationFailureAction: Audit
  rules:
  - name: check-required-labels
    match:
      any:
      - resources:
          kinds: [Deployment, StatefulSet, DaemonSet]
    validate:
      message: "Required labels (app, env, team) are missing."
      pattern:
        metadata:
          labels:
            app: "?*"
            env: "?*"
            team: "?*"
""",
        "opa": """apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8srequiredlabels
spec:
  crd:
    spec:
      names:
        kind: K8sRequiredLabels
      validation:
        openAPIV3Schema:
          properties:
            labels:
              type: array
              items:
                type: string
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8srequiredlabels
        violation[{"msg": msg}] {
          provided := {label | input.review.object.metadata.labels[label]}
          required := {label | label := input.parameters.labels[_]}
          missing := required - provided
          count(missing) > 0
          msg := sprintf("Missing required labels: %v", [missing])
        }
""",
    },
    "read-only-root-filesystem": {
        "description": "Require read-only root filesystem for all containers",
        "engine": "kyverno",
        "category": "pod_security",
        "severity": "medium",
        "kyverno": """apiVersion: kyverno.io/v1
kind: ClusterPolicy
metadata:
  name: require-read-only-rootfs
spec:
  validationFailureAction: Audit
  rules:
  - name: read-only-root-fs
    match:
      any:
      - resources:
          kinds: [Pod]
    validate:
      message: "Root filesystem must be read-only."
      pattern:
        spec:
          containers:
          - securityContext:
              readOnlyRootFilesystem: true
""",
        "opa": """apiVersion: templates.gatekeeper.sh/v1
kind: ConstraintTemplate
metadata:
  name: k8spspreadonlyrootfilesystem
spec:
  crd:
    spec:
      names:
        kind: K8sPSPReadOnlyRootFilesystem
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8spspreadonlyrootfilesystem
        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          not container.securityContext.readOnlyRootFilesystem
          msg := sprintf("Container %v must have readOnlyRootFilesystem", [container.name])
        }
""",
    },
}


def get_policy_templates() -> List[Dict]:
    """Return all available policy templates."""
    return [
        {
            "id": k,
            "description": v["description"],
            "engine": v["engine"],
            "category": v["category"],
            "severity": v["severity"],
        }
        for k, v in _POLICY_TEMPLATES.items()
    ]


def generate_policy_code(template_id: str, engine: str = "kyverno") -> Dict:
    """Generate policy YAML code from a template."""
    tmpl = _POLICY_TEMPLATES.get(template_id)
    if not tmpl:
        return {"error": f"Unknown template: {template_id}", "available": list(_POLICY_TEMPLATES.keys())}

    code = tmpl.get(engine, tmpl.get("kyverno", ""))
    return {
        "template_id": template_id,
        "description": tmpl["description"],
        "engine": engine,
        "category": tmpl["category"],
        "severity": tmpl["severity"],
        "code": code,
        "instructions": "Apply with: kubectl apply -f <filename>.yaml",
    }


def get_remediation_suggestions(violations: List[Dict] = None) -> List[Dict]:
    """Generate remediation suggestions based on current violations or coverage gaps."""
    suggestions = []
    coverage = compute_policy_coverage()

    for cat, info in coverage.get("categories", {}).items():
        if not info.get("present"):
            # Find matching templates
            for tid, tmpl in _POLICY_TEMPLATES.items():
                if tmpl["category"] == cat:
                    suggestions.append(
                        {
                            "gap": cat,
                            "description": info["description"],
                            "suggested_template": tid,
                            "template_description": tmpl["description"],
                            "severity": tmpl["severity"],
                            "action": f"Deploy '{tid}' policy to cover '{cat}' gap",
                        }
                    )
                    break

    if violations:
        for v in violations[:10]:
            resource = v.get("resource", "")
            kind = v.get("kind", "")
            msg = v.get("message", "")
            suggestions.append(
                {
                    "gap": "violation",
                    "description": f"{kind} violation on {resource}: {msg[:100]}",
                    "suggested_template": "",
                    "severity": v.get("severity", "medium"),
                    "action": f"Fix {resource} to comply with {kind} policy",
                }
            )

    return suggestions


def build_llm_summary() -> str:
    s = get_summary()
    if not s.get("scanned"):
        return "POLICY ENGINE: No scan performed yet."
    lines = [
        "POLICY-AS-CODE STATUS:",
        f"  OPA Gatekeeper: {'available' if s['gatekeeper_available'] else 'not installed'}",
        f"  Kyverno: {'available' if s['kyverno_available'] else 'not installed'}",
        f"  Total violations: {s['total_violations']}",
        f"  By severity: {json.dumps(s['violations_by_severity'])}",
        f"  Policy coverage score: {s['coverage_score']}%",
    ]
    return "\n".join(lines)
