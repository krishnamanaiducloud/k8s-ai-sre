# Bad Readiness Probe

Deploy:

```bash
./demo/lab.sh deploy bad-readiness-probe
```

Expected Kubernetes symptom:

- Pod is running but not ready.
- Readiness probe fails against port `8081` while the app serves on `8080`.

Expected AI RCA:

- Root cause: readiness probe points to the wrong port.
- Evidence: probe failure events and container port configuration.
- Safe fix: change readiness probe port to `8080` or expose the expected health endpoint.

Validate:

```bash
kubectl -n ai-demo describe pod -l app=bad-readiness-probe
kubectl -n ai-demo get endpoints
```

Cleanup:

```bash
./demo/lab.sh cleanup bad-readiness-probe
```
