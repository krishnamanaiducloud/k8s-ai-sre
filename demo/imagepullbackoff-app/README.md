# ImagePullBackOff App

Deploy:

```bash
./demo/lab.sh deploy imagepullbackoff-app
```

Expected Kubernetes symptom:

- Pod enters `ImagePullBackOff` or `ErrImagePull`.
- Events show image resolution or pull failure.

Expected AI RCA:

- Root cause: image `ghcr.io/k8s-ai-sre/does-not-exist:demo` cannot be pulled.
- Evidence: pod waiting reason and image pull events.
- Safe fix: correct image repository/tag or configure registry credentials.

Validate:

```bash
kubectl -n ai-demo describe pod -l app=imagepullbackoff-app
```

Cleanup:

```bash
./demo/lab.sh cleanup imagepullbackoff-app
```
