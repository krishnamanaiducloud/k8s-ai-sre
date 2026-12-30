# OOMKilled App

Deploy:

```bash
./demo/lab.sh deploy oomkill-app
```

Expected Kubernetes symptom:

- Pod restarts.
- Container last state shows `OOMKilled`.
- Events may show the container was killed after exceeding memory limit.

Expected AI RCA:

- Root cause: workload memory use exceeds the configured `32Mi` limit.
- Evidence: container last termination reason, restart count, and limits.
- Safe fix: fix the memory leak or raise memory requests/limits after sizing.

Validate:

```bash
kubectl -n ai-demo describe pod -l app=oomkill-app
kubectl -n ai-demo get pod -l app=oomkill-app -o jsonpath='{.items[0].status.containerStatuses[0].lastState}'
```

Cleanup:

```bash
./demo/lab.sh cleanup oomkill-app
```
