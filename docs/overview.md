# Overview

K8s AI SRE is an on-prem Kubernetes SRE assistant. It combines deterministic
cluster diagnostics, signal correlation, incident timelines, and local/on-prem
LLM support to answer:

- What is broken?
- Why is it broken?
- What evidence proves it?
- What is the safest fix?
- How do we validate the fix?
- How do we roll back?

The product story for the first pilot is intentionally focused:

1. Install with Helm.
2. Open the dashboard/API.
3. Create or detect a broken workload.
4. Generate RCA.
5. Show evidence and timeline.
6. Recommend a safe dry-run fix.
7. Store/audit the action.
8. Uninstall cleanly.

K8s AI SRE does not replace an observability platform. It is designed to reduce
investigation time by turning Kubernetes evidence into actionable RCA.
