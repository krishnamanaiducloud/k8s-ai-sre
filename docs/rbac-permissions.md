# RBAC Permissions

K8s AI SRE needs read access to Kubernetes objects used for diagnostics.

## Default Pilot Posture

- Read Kubernetes status, events, pods, deployments, services, endpoints, PVCs,
  nodes, HPAs, and related workload resources.
- Secret reading is disabled by default in production values.
- Write/remediation actions remain disabled or dry-run unless explicitly enabled.
- OpenShift-specific resources are read only when OpenShift values are used.

## Secret Access

Production/pilot values should keep:

```yaml
rbac:
  readSecrets: false
```

Enable secret reading only for a controlled support workflow. Do not use it as a
default customer pilot setting.

## Remediation Access

Auto-remediation should stay disabled. If write access is required, use explicit
approval and dry-run validation first.

## Validate

```bash
kubectl auth can-i get pods -n ai --as=system:serviceaccount:ai:sre-k8s-ai-sre
kubectl auth can-i get secrets -n ai --as=system:serviceaccount:ai:sre-k8s-ai-sre
kubectl auth can-i patch deployments -n ai-demo --as=system:serviceaccount:ai:sre-k8s-ai-sre
```
