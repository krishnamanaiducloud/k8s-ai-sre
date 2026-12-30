# CrashLoopBackOff App

Deploy:

```bash
./demo/lab.sh deploy crashloop-app
```

Expected Kubernetes symptom:

- Pod enters `CrashLoopBackOff`.
- Events show repeated container backoff.
- Logs contain `intentional pilot failure`.

Expected AI RCA:

- Summary: `crashloop-app` is broken in namespace `ai-demo`.
- Root cause: the container command exits with status 1.
- Evidence: waiting reason, restart count, BackOff events, and pod logs.
- Safe fix: fix the command or image, review the manifest in Git,
  and roll out the corrected Deployment after approval.

Ask for RCA:

```bash
POD="$(kubectl -n ai-demo get pod -l app=crashloop-app -o jsonpath='{.items[0].metadata.name}')"
curl -s http://localhost:8800/api/analyze \
  -H 'Content-Type: application/json' \
  -d "{\"question\":\"Why is pod ai-demo/${POD} failing? Include evidence, safest fix, validation command, and rollback cleanup command.\",\"stream\":false}" | jq
```

Validate:

```bash
kubectl -n ai-demo describe pod -l app=crashloop-app
kubectl -n ai-demo logs -l app=crashloop-app --previous
kubectl -n ai-demo rollout status deployment/crashloop-app
```

Rollback or Cleanup:

```bash
kubectl -n ai-demo rollout undo deployment/crashloop-app
./demo/lab.sh cleanup crashloop-app
```

Prevention:

- Add a pre-deploy smoke test that verifies the container command starts.
- Avoid shipping demo/failing commands without a readiness check.
