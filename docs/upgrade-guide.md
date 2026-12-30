# Upgrade Guide

Use Helm for upgrades.

## Before Upgrade

```bash
helm -n ai get values sre > values-before-upgrade.yaml
helm -n ai status sre
python scripts/validate_pilot.py --static-only
```

## Upgrade

```bash
helm upgrade --install sre ./chart/k8s-ai-sre \
  -n ai \
  -f values-before-upgrade.yaml \
  -f chart/k8s-ai-sre/values-production.yaml
```

## Validate

```bash
kubectl -n ai rollout status deploy/sre-k8s-ai-sre
python scripts/route_smoke.py --base-url http://localhost:8800
python scripts/demo_rca_smoke.py --base-url http://localhost:8800 --live
```

## Rollback

```bash
helm -n ai history sre
helm -n ai rollback sre <REVISION>
kubectl -n ai rollout status deploy/sre-k8s-ai-sre
```

Keep remediation dry-run during upgrades.
