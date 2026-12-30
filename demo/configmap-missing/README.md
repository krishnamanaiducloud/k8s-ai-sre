# ConfigMap Missing

Deploy:

```bash
./demo/lab.sh deploy configmap-missing
```

Expected Kubernetes symptom:

- Pod remains in `CreateContainerConfigError`.
- Events mention ConfigMap `missing-demo-config` was not found.

Expected AI RCA:

- Root cause: Deployment references a required ConfigMap that does not exist.
- Evidence: pod events and `envFrom.configMapRef`.
- Safe fix: create the ConfigMap or update the Deployment reference.

Validate:

```bash
kubectl -n ai-demo describe pod -l app=configmap-missing
```

Cleanup:

```bash
./demo/lab.sh cleanup configmap-missing
```
