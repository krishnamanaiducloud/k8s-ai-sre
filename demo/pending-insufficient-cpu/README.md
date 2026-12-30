# Pending Pod Due To Insufficient CPU

Deploy:

```bash
./demo/lab.sh deploy pending-insufficient-cpu
```

Expected Kubernetes symptom:

- Pod remains `Pending`.
- Scheduler events mention insufficient CPU.

Expected AI RCA:

- Root cause: pod requests `64` CPUs, more than a kind node can provide.
- Evidence: scheduler `FailedScheduling` events and container resource requests.
- Safe fix: lower CPU requests/limits or add node capacity.

Validate:

```bash
kubectl -n ai-demo describe pod -l app=pending-insufficient-cpu
```

Cleanup:

```bash
./demo/lab.sh cleanup pending-insufficient-cpu
```
