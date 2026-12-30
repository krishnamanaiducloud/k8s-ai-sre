# Secret Missing

Deploy:

```bash
./demo/lab.sh deploy secret-missing
```

Expected Kubernetes symptom:

- Pod remains in `CreateContainerConfigError`.
- Events mention Secret `missing-demo-secret` was not found.

Expected AI RCA:

- Root cause: Deployment references a required Secret that does not exist.
- Evidence: pod events and `envFrom.secretRef`.
- Safe fix: create the Secret through the approved secret workflow or update the reference.

Validate:

```bash
kubectl -n ai-demo describe pod -l app=secret-missing
```

Cleanup:

```bash
./demo/lab.sh cleanup secret-missing
```
