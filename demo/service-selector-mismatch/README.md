# Service Selector Mismatch

Deploy:

```bash
./demo/lab.sh deploy service-selector-mismatch
```

Expected Kubernetes symptom:

- Deployment pod is running.
- Service has no endpoints because it selects `app=selector-typo`.

Expected AI RCA:

- Root cause: Service selector does not match pod labels.
- Evidence: Service selector, pod labels, and empty Endpoints/EndpointSlice.
- Safe fix: change Service selector to `app=selector-backend` or relabel pods.

Validate:

```bash
kubectl -n ai-demo get svc,endpoints service-selector-mismatch
kubectl -n ai-demo get pod --show-labels -l demo.k8s-ai-sre.io/scenario=service-selector-mismatch
```

Cleanup:

```bash
./demo/lab.sh cleanup service-selector-mismatch
```
