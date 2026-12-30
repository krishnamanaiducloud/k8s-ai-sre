# RCA Workflow

The first pilot workflow is intentionally narrow:

1. Install with Helm.
2. Open dashboard/API.
3. Create or detect a broken workload.
4. Generate RCA.
5. Show evidence and timeline.
6. Recommend a safe dry-run fix.
7. Store/audit the action.
8. Uninstall cleanly.

## Demo

Static contract check, no cluster required:

```bash
python scripts/demo_rca_smoke.py --static-only
```

Live rehearsal later:

```bash
kubectl apply -f demo/crashloop-app/
python scripts/demo_rca_smoke.py --base-url http://localhost:8800 --strict-live
kubectl delete -f demo/crashloop-app/
```

## RCA Response Format

Structured incident responses from `POST /api/analyze` include the existing
backward-compatible fields (`content`, `response_type`, `intent`, `actions`,
`evidence`, `causal_chain`, `summary`, and related metadata) plus an additive
`rca` object for incident-oriented answers.

The `rca` object is intentionally shaped around the first pilot workflow:

```json
{
  "summary": "What is broken.",
  "severity": "critical|high|medium|low|info",
  "root_cause": "Why it is broken.",
  "confidence_score": 0.82,
  "evidence": [],
  "timeline": [],
  "blast_radius": {
    "scope": "Known impact scope.",
    "affected_entities": []
  },
  "recommended_fix": "The safest next action.",
  "validation_commands": ["kubectl get pods -A"],
  "rollback_plan": "How to back out safely.",
  "prevention_recommendation": "How to reduce recurrence."
}
```

For generic non-incident answers, `rca` is an empty object. For incident
answers, the API fills the contract from deterministic facts, existing action
and evidence extraction, and structured sections in the analysis text. The live
timeline remains available through `GET /api/incidents/timeline` for deeper
event context.

## Generic Assistant Guardrails

The RCA assistant is optimized for Kubernetes operations. Generic or off-domain
questions such as company lookups and technology definitions are routed through
a bounded generic-answer path so they do not trigger a slow cluster RCA scan.
Known local profiles and curated definitions return immediately without an LLM.
Unknown generic questions may use the configured generic LLM, but only within
`GENERIC_LLM_BUDGET_SECONDS`; oversized generic prompts fall back with guidance
instead of waiting for the UI timeout.

The deterministic generic catalog includes common demo/reference answers such
as Blue Cross/BCBS, Centene, Brillio, insurance, Docker, Dockerfile, Docker
Compose, Docker Swarm, Kubernetes objects, Prometheus, Grafana, and
photosynthesis. Company profiles should avoid volatile figures and should be
reviewed against official sources during release validation.

`POST /analyze` preserves its legacy `response` field and now also returns
additive `intent` and `response_type` fields. The UI uses these fields instead
of scanning answer text for words such as `RCA`, so a general answer or model
availability message is labeled as an Assistant response.

The kind profile uses `qwen3:1.7b` for laptop demos, gives CPU-only generation
up to 105 seconds, and warms the model after Helm pulls it. The browser allows
120 seconds. Production values retain `qwen3:8b`. For arbitrary open-world or
fast-changing questions, configure a reachable local model, RAG knowledge
base, or approved external LLM; the app does not invent an answer
when every configured source is unavailable.

Useful knobs:

```bash
GENERIC_PROFILE_FAST_PATH=true
GENERIC_LLM_ENABLED=true
GENERIC_LLM_MAX_INPUT_CHARS=4000
GENERIC_LLM_BUDGET_SECONDS=120
GENERIC_LLM_READ_TIMEOUT=90
GENERIC_LLM_REPAIR_ENABLED=false
```

Use `OPERATIONAL_LLM_ENABLED=true` only when Ollama has enough CPU for RCA
narrative polish. Deterministic RCA, service selector checks, and Istio
VirtualService/Gateway evidence do not require LLM polish.

## Mesh And Service Routing Evidence

The deterministic RCA path can use live Kubernetes service-routing evidence:

- Service selector health: Services with selectors that match zero pods,
  Services with no ready Endpoints/EndpointSlices, and partially ready
  backends.
- Istio mesh routing: VirtualServices that reference missing Gateways,
  missing Services, Services with no ready endpoints, undefined
  DestinationRule subsets, and DestinationRule subsets whose labels match no
  backend pods.

Kubernetes Service and Deployment names do not need to match. The important
contract is `Service.spec.selector` matching pod labels produced by the
Deployment, StatefulSet, or DaemonSet template.

## Legacy Endpoint Compatibility

`POST /analyze`, `POST /api/chat`, `POST /api/chat/completions`,
`POST /v1/chat/completions`, and `POST /api/generate` keep their existing
response shapes by default. Callers that need the pilot RCA contract from those
compatibility endpoints can add one of these request fields:

```json
{
  "structured": true,
  "include_rca": true,
  "include_metadata": true
}
```

When requested, the endpoint adds an additive `metadata` object plus a top-level
`rca` shortcut. Streaming responses remain unchanged to preserve Ollama and
OpenAI-compatible clients.
