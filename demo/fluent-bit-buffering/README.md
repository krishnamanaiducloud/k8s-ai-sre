# Fluent Bit Buffering Simulation

This scenario does not install Fluent Bit. It simulates buffer growth and
backpressure with a small `emptyDir` and ephemeral-storage limit.

Deploy:

```bash
./demo/lab.sh deploy fluent-bit-buffering
```

Expected Kubernetes symptom:

- Pod writes buffer chunks until the volume or ephemeral storage limit is hit.
- Events may show write errors or eviction pressure depending on the kind node.

Expected AI RCA:

- Root cause: local buffer growth/backpressure consumes available ephemeral storage.
- Evidence: pod logs, volume settings, ephemeral-storage limits, and events.
- Safe fix: restore output connectivity, increase buffer capacity deliberately, or reduce input rate.

Validate:

```bash
kubectl -n ai-demo logs -l app=fluent-bit-buffering --tail=20
kubectl -n ai-demo describe pod -l app=fluent-bit-buffering
```

Cleanup:

```bash
./demo/lab.sh cleanup fluent-bit-buffering
```
