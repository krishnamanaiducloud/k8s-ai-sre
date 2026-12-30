# HPA Not Scaling

Deploy:

```bash
./demo/lab.sh deploy hpa-not-scaling
```

Expected Kubernetes symptom:

- HPA exists but cannot calculate CPU utilization.
- Events or HPA conditions mention missing CPU requests or missing metrics.

Expected AI RCA:

- Root cause: CPU utilization scaling needs CPU requests and metrics-server data.
- Evidence: HPA conditions, Deployment resources, and metrics API availability.
- Safe fix: add CPU requests and install/repair metrics-server before relying on HPA.

Validate:

```bash
kubectl -n ai-demo describe hpa hpa-not-scaling
kubectl -n ai-demo describe deploy hpa-not-scaling
```

Cleanup:

```bash
./demo/lab.sh cleanup hpa-not-scaling
```
