# PVC Pending

Deploy:

```bash
./demo/lab.sh deploy pvc-pending
```

Expected Kubernetes symptom:

- PVC `pvc-pending-data` remains `Pending`.
- Pod cannot start because the claim is unbound.

Expected AI RCA:

- Root cause: PVC requests StorageClass `demo-no-provisioner`, which does not exist.
- Evidence: PVC status, storage events, and pod volume dependency.
- Safe fix: use a valid StorageClass or create a matching PV.

Validate:

```bash
kubectl -n ai-demo get pvc
kubectl -n ai-demo describe pvc pvc-pending-data
```

Cleanup:

```bash
./demo/lab.sh cleanup pvc-pending
```
