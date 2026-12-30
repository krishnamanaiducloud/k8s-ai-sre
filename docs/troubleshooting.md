# Troubleshooting

## Pods

```bash
kubectl -n ai get pods
kubectl -n ai describe deploy/sre-k8s-ai-sre
kubectl -n ai logs deploy/sre-k8s-ai-sre --tail=200
```

## Helm

```bash
helm lint chart/k8s-ai-sre
helm template sre chart/k8s-ai-sre -n ai -f chart/k8s-ai-sre/values-kind.yaml
helm get values sre -n ai
helm get manifest sre -n ai
```

## Health

```bash
curl http://localhost:8800/api/health
python scripts/route_smoke.py --static-only
python scripts/demo_rca_smoke.py --static-only
python scripts/route_smoke.py --base-url http://localhost:8800
python scripts/demo_rca_smoke.py --base-url http://localhost:8800 --live
```

For auth-enabled environments:

```bash
python scripts/route_smoke.py --base-url http://localhost:8800 --expect-auth --admin-token <admin-token>
```

## Support Bundle

```bash
python scripts/support_bundle.py --static-only
python scripts/support_bundle.py --live --expect-auth --admin-token <admin-token>
```

The bundle includes redacted validation output, selected docs/values, feature
maturity, and optional live cluster diagnostics. Review the zip before sharing
outside the team.

Manual equivalents:

```bash
kubectl -n ai get all
kubectl -n ai get events --sort-by=.lastTimestamp
kubectl -n ai logs deploy/sre-k8s-ai-sre --tail=500
helm get values sre -n ai
helm get manifest sre -n ai
```
