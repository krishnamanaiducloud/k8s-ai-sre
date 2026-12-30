# Bad Liveness Probe

Deploy:

```bash
./demo/lab.sh deploy bad-liveness-probe
```

Expected Kubernetes symptom:

- Pod starts, then repeatedly restarts.
- Events show liveness probe failures against port `8081`.

Expected AI RCA:

- Root cause: liveness probe points to a closed port.
- Evidence: liveness probe failure events and container restart count.
- Safe fix: change the liveness probe to the real health endpoint or relax thresholds.

Validate:

```bash
kubectl -n ai-demo describe pod -l app=bad-liveness-probe
kubectl -n ai-demo get pod -l app=bad-liveness-probe
```

Cleanup:

```bash
./demo/lab.sh cleanup bad-liveness-probe
```
