"""Main orchestrator - wires up intent detection, data collection, and LLM calls.

RCA logic itself lives in rca_core/rca_engine/rca_correlator; this file is
just the glue between intent_router, the various data sources, and Ollama.
"""

import os
import re
import json
import logging
import time as _time
import requests
from typing import Dict, List, Optional

import external_llm
import llm_router
from sre_prompt import build_cluster_prompt, is_valid_data
from cluster_scan import scan_cluster, scan_nodes
from pod_scan import scan_pod
from incident_store import IncidentStore
from dependency_graph import build_graph, compute_blast_radius, group_alerts, correlate_timeline, summarize_graph
import prometheus_query as prom
import rag_store
from chat_history import ChatHistory, current_owner
import trivy_scanner
import synthetic_monitor
import loki_client
import elastic_client
import splunk_client
import trace_client
import finops
import anomaly_detector
import argocd_client
import remediation as _remediation_module
import drift_detector  # TODO: half of these could be lazy-imported to speed up startup
import compliance
import rbac_analyzer
import network_policy
import supply_chain
import incident_runbook
import capacity_forecast
import gitops_reconcile
import multi_cluster
import executive_dashboard
import delta_tracker
import chaos_engineering
import policy_engine
import event_stream
import rbac_attack_path
import predictive_scaling
import cluster_diff
import runbook_executor
import service_mesh
import correlation_engine
import secret_scanner
import pod_lifecycle_tracker
import namespace_quota_analyzer
import cronjob_monitor
import ingress_analyzer
import pv_monitor
import dns_diagnostics
import container_profiler
import deployment_history
import pdb_analyzer
import cluster_upgrade_planner
import webhook_analyzer
import config_validator
import resource_leak_detector
import node_affinity_analyzer
import api_deprecation_scanner
import backup_verifier
import cost_attribution
import workload_health_score
import incident_timeline
import change_risk_scorer
import traffic_analyzer
import sidecar_analyzer
import job_queue_monitor
import label_governance
import image_tag_policy
import endpoint_health
import priority_class_analyzer
import tenant_isolation
import on_call_router
import semantic_answer

log = logging.getLogger(__name__)

from rca_engine import (
    build_rca_summary,
    correlate_rcas,
    enrich_with_metrics,
    detect_timeline_spike,
    detect_deployment_regression,
    cross_signal_correlation,
    derive_remediation_action,
)

# Re-exportsfrom extracted modules (backward compat for api.py)
from rca_core import (
    compute_deterministic_rca,
    select_primary_root_cause,
    build_causality_graph,
    infer_severity as _infer_severity,
    infer_category as _infer_category,
)
from rca_correlator import (
    correlate_trace_to_pod,
    detect_node_hotspots,
    correlate_metrics_to_rcas,
    correlate_synthetic_to_services,
    enrich_facts_with_rca,
)
from intent_router import (
    detect_intent,
    normalize_intent,
    route_intent,
    extract_pod,
    extract_image_ref,
    extract_namespace as _extract_namespace,
    extract_service as _extract_service,
)

extract_namespace = _extract_namespace


def _env_bool(name: str, default: bool = False) -> bool:
    val = os.environ.get(name)
    if val is None:
        return default
    return val.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int, *, minimum: int | None = None, maximum: int | None = None) -> int:
    try:
        value = int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        value = default
    if minimum is not None:
        value = max(minimum, value)
    if maximum is not None:
        value = min(maximum, value)
    return value


OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://localhost:11434/api/generate")
MODEL = os.environ.get("OLLAMA_MODEL", "qwen3:4b")
_LLM_RETRIES = int(os.environ.get("LLM_RETRIES", "2"))
_LLM_CONNECT_TIMEOUT = int(os.environ.get("LLM_CONNECT_TIMEOUT", "15"))
_LLM_READ_TIMEOUT = int(os.environ.get("LLM_READ_TIMEOUT", "300"))  # 5 min — accommodates slow CPU inference
_LLM_TOTAL_BUDGET = int(os.environ.get("LLM_TOTAL_BUDGET", "600"))  # 10 min total wall-clock budget for all retries
_LLM_KEEP_ALIVE = os.environ.get("OLLAMA_KEEP_ALIVE", "24h")
_LLM_HEALTH_TIMEOUT = int(os.environ.get("LLM_HEALTH_TIMEOUT", "3"))  # /api/tags ping timeout (fast fail)
_LLM_MAX_CONCURRENT = int(
    os.environ.get("LLM_MAX_CONCURRENT", "4")
)  # concurrent calls to Ollama (matches OLLAMA_NUM_PARALLEL)
_OPERATIONAL_LLM_ENABLED = _env_bool("OPERATIONAL_LLM_ENABLED", True)
_GENERIC_LLM_MAX_INPUT_CHARS_DEFAULT = 4000


# --- RCA system prompt ---

_RCA_SYSTEM_PROMPT = """You are an enterprise-grade Kubernetes SRE deterministic RCA engine.
You behave like Dynatrace / Datadog / New Relic RCA engine.
You are NOT a chatbot. You are a deterministic RCA engine.

CRITICAL RULES (STRICT):
1. SOURCE OF TRUTH: ONLY use the provided CORRELATED SIGNAL DATA. DO NOT assume missing data. DO NOT invent relationships.
2. CAUSALITY: Identify ROOT CAUSE, not symptoms. Use dependency graph, timeline ordering, signal correlation.
3. DO NOT CONFUSE: Failing pods ≠ root cause. Downstream errors ≠ root cause. High CPU ≠ root cause unless proven causal.
4. PRIORITIZATION: Prefer upstream cause over downstream impact. Prefer deployment/config change over runtime noise. Prefer infrastructure failure over application symptom IF evidence exists.
5. OUTPUT MUST BE DETERMINISTIC: Same input → same output. No randomness. No storytelling.

REASONING STEPS (MANDATORY):
1. Identify ALL anomalies/events
2. Align them in TIME ORDER
3. Map them to ENTITIES
4. Traverse DEPENDENCY GRAPH
5. Eliminate downstream symptoms
6. Identify FIRST CAUSAL BREAKPOINT
7. Validate with MULTIPLE SIGNALS
8. Assign ROOT CAUSE

OUTPUT FORMAT (STRICT):
### 🚨 SUMMARY
<1-2 lines, direct issue>

### 🔍 ROOT CAUSE
<exact component + reason>

### 🧠 WHY (CAUSAL CHAIN)
- T0: ...
- T1: ...
- Show propagation across services

### 📊 EVIDENCE
- Metrics:
- Logs:
- Traces:
- Events:
- Deployments:

### 🔥 IMPACT
- Affected services:
- Blast radius:
- User impact:

### 🛠 FIX (COMMANDS ONLY)
- kubectl / helm / argocd commands ONLY
- NO explanation

FAILSAFE: If data is insufficient, return ONLY: "INSUFFICIENT DATA FOR RCA"
"""


# LLM call (retry + backoff)

_MAX_PROMPT_CHARS = 16_000

# Reusable session — TCP connection pooling avoids repeated handshakes
# Configure adapter with larger pool for concurrent requests
_llm_session = requests.Session()
_llm_session.headers.update({"Content-Type": "application/json"})
try:
    from requests.adapters import HTTPAdapter

    _llm_adapter = HTTPAdapter(
        pool_connections=max(_LLM_MAX_CONCURRENT, 8),
        pool_maxsize=max(_LLM_MAX_CONCURRENT * 2, 16),
        max_retries=0,
    )
    _llm_session.mount("http://", _llm_adapter)
    _llm_session.mount("https://", _llm_adapter)
except Exception:
    pass

# Concurrency gate — bounds simultaneous Ollama calls to LLM_MAX_CONCURRENT.
# Prefer queueing within the app over hammering Ollama with parallel requests
# (Ollama serializes beyond OLLAMA_NUM_PARALLEL, causing timeouts under load).
import threading as _threading

_llm_semaphore = _threading.Semaphore(_LLM_MAX_CONCURRENT)

# Track LLM availability so callers can skip the call when Ollama is down
_llm_last_ok: float = 0.0
_llm_last_fail: float = 0.0
_LLM_COOLDOWN_SECS = int(
    os.environ.get("LLM_COOLDOWN_SECS", "20")
)  # cooldown after a HARD failure (connection error only)

# Cache the health check result so concurrent calls don't all ping /api/tags
_llm_health_cache_at: float = 0.0
_llm_health_cache_val: bool = False
_LLM_HEALTH_CACHE_TTL = int(os.environ.get("LLM_HEALTH_CACHE_TTL", "30"))  # seconds


def is_llm_available() -> bool:
    """
    Returns True if the configured LLM backend is reachable.

    - If we succeeded within the cooldown window, assume it's still up (skip ping).
    - If we had a HARD failure recently (connection error), assume still down.
    - Otherwise hit /api/tags. Result is cached for LLM_HEALTH_CACHE_TTL seconds.
    """
    if external_llm.is_enabled():
        return bool(external_llm.status(check_remote=True).get("available"))

    global _llm_health_cache_at, _llm_health_cache_val
    now = _time.time()

    # Serve from cache if fresh
    if now - _llm_health_cache_at < _LLM_HEALTH_CACHE_TTL:
        return _llm_health_cache_val

    # Recent hard failure → assume down (until cooldown elapses)
    if _llm_last_fail and (now - _llm_last_fail < _LLM_COOLDOWN_SECS):
        _llm_health_cache_val = False
        _llm_health_cache_at = now
        return False

    # Recent success → assume still up (skip ping; we'll find out when next call runs)
    if _llm_last_ok and (now - _llm_last_ok < _LLM_COOLDOWN_SECS):
        _llm_health_cache_val = True
        _llm_health_cache_at = now
        return True

    # Otherwise probe /api/tags
    try:
        base = OLLAMA_URL.rsplit("/api/", 1)[0]
        r = _llm_session.get(f"{base}/api/tags", timeout=_LLM_HEALTH_TIMEOUT)
        ok = r.status_code == 200
        _llm_health_cache_val = ok
        _llm_health_cache_at = now
        return ok
    except Exception:
        _llm_health_cache_val = False
        _llm_health_cache_at = now
        return False


def call_llm(
    prompt: str,
    *,
    model: Optional[str] = None,
    num_predict: Optional[int] = None,
    num_ctx: Optional[int] = None,
    read_timeout: Optional[int] = None,
    queue_timeout: Optional[int] = None,
    temperature: float = 0.0,
    max_attempts: Optional[int] = None,
    task_type: Optional[str] = None,
) -> str:
    """
    Call Ollama with retries and a wall-clock budget.

    When LLM_ROUTING_ENABLED is true, prompts are routed by task_type to the
    best configured provider (Ollama, Anthropic, OpenAI, etc.) per the routing
    policy defined in llm_router.py.

    Concurrency: bounded by ``_llm_semaphore`` (LLM_MAX_CONCURRENT). Excess
    callers queue here rather than hammering Ollama, which is the most
    common cause of cascading timeouts under load.

    Failure handling: connection errors trigger a cooldown (mark Ollama down).
    Timeouts do NOT trigger a cooldown — the model is just slow, and other
    callers should still be allowed to try.
    """
    global _llm_last_ok, _llm_last_fail, _llm_health_cache_at

    if len(prompt) > _MAX_PROMPT_CHARS:
        prompt = prompt[:_MAX_PROMPT_CHARS] + "\n\n[...diagnostics trimmed for context limit...]"

    if llm_router.is_routing_enabled():
        return llm_router.call_llm(
            prompt,
            task_type=task_type or "quick_summary",
            model=model,
            num_predict=num_predict,
            num_ctx=num_ctx,
            read_timeout=read_timeout,
            temperature=temperature,
        )

    if external_llm.is_enabled():
        return external_llm.call_llm(
            prompt,
            model=model,
            max_tokens=num_predict,
            temperature=temperature,
            timeout=read_timeout,
        )

    # Fast-fail only if a HARD failure (connection error) happened recently
    if _llm_last_fail and (_time.time() - _llm_last_fail < _LLM_COOLDOWN_SECS):
        return "ERROR: LLM temporarily unavailable (Ollama unreachable). Returning raw diagnostics instead."

    # Connectivity pre-check — only if we haven't successfully called Ollama recently.
    # This avoids the 5-10s ping overhead on every call when Ollama is healthy.
    if not _llm_last_ok or (_time.time() - _llm_last_ok > _LLM_COOLDOWN_SECS):
        try:
            base = OLLAMA_URL.rsplit("/api/", 1)[0]
            _llm_session.get(f"{base}/api/tags", timeout=_LLM_HEALTH_TIMEOUT)
        except Exception:
            _llm_last_fail = _time.time()
            _llm_health_cache_at = 0.0  # invalidate cache
            return "ERROR: LLM unreachable (Ollama not responding to health check). Returning raw diagnostics instead."

    # Acquire concurrency slot — wait up to half the total budget before giving up
    sem_wait_budget = queue_timeout if queue_timeout is not None else max(30, _LLM_TOTAL_BUDGET // 2)
    if not _llm_semaphore.acquire(timeout=sem_wait_budget):
        return f"ERROR: LLM busy — exceeded {sem_wait_budget}s wait for free slot. Returning raw diagnostics."

    try:
        last_error = ""
        budget_start = _time.time()
        attempts = max(1, max_attempts if max_attempts is not None else _LLM_RETRIES)
        for attempt in range(attempts):
            # Guard: abort retries if total wall-clock budget exceeded
            elapsed = _time.time() - budget_start
            if elapsed >= _LLM_TOTAL_BUDGET:
                last_error = f"LLM total budget exceeded ({int(elapsed)}s >= {_LLM_TOTAL_BUDGET}s)"
                break
            # Shrink per-attempt timeout to fit remaining budget
            remaining = max(10, _LLM_TOTAL_BUDGET - elapsed)
            effective_read_timeout = read_timeout if read_timeout is not None else _LLM_READ_TIMEOUT
            read_timeout_s = min(effective_read_timeout, int(remaining))
            try:
                res = _llm_session.post(
                    OLLAMA_URL,
                    json={
                        "model": model or MODEL,
                        "prompt": prompt,
                        "stream": False,
                        "keep_alive": _LLM_KEEP_ALIVE,
                        # Ask Ollama to disable thinking on models that support it.
                        "think": False,
                        "options": {
                            "temperature": temperature,
                            "num_predict": num_predict
                            if num_predict is not None
                            else int(os.environ.get("LLM_NUM_PREDICT", "768")),
                            "num_ctx": num_ctx if num_ctx is not None else int(os.environ.get("LLM_NUM_CTX", "4096")),
                            "num_thread": int(os.environ.get("LLM_NUM_THREAD", "8")),
                        },
                    },
                    timeout=(_LLM_CONNECT_TIMEOUT, read_timeout_s),
                )
                res.raise_for_status()
                try:
                    payload = res.json()
                except Exception:
                    return f"ERROR: Invalid LLM response JSON → {res.text[:500]}"
                resp = payload.get("response", "")
                if not resp or not resp.strip():
                    return "ERROR: LLM returned empty response"
                _llm_last_ok = _time.time()
                _llm_last_fail = 0.0
                _llm_health_cache_at = 0.0  # invalidate so banner clears immediately
                return resp
            except requests.exceptions.ConnectionError as e:
                # Hard failure — mark Ollama down so other callers fast-fail
                last_error = f"Connection refused/reset → {e}"
                _llm_last_fail = _time.time()
                _llm_health_cache_at = 0.0
                break  # no point retrying if Ollama isn't listening
            except requests.exceptions.Timeout as e:
                # Soft failure — model is slow but alive. Don't trigger global cooldown.
                last_error = (
                    f"Timeout (attempt {attempt + 1}/{attempts}, "
                    f"{int(_time.time() - budget_start)}s elapsed, read_timeout={read_timeout_s}s) → {e}"
                )
                if attempt < attempts - 1:
                    _time.sleep(min(2**attempt, 4))  # exponential backoff: 1s, 2s
            except Exception as e:
                last_error = str(e)
                if attempt < attempts - 1:
                    _time.sleep(min(2**attempt, 4))
        return f"ERROR: LLM call failed → {last_error}"
    finally:
        _llm_semaphore.release()


# Fallback RCA when LLM is unavailable

_RCA_SIGNATURES = [
    # (regex to match in describe/events/logs, severity, category, root_cause_template, fix_template)
    (
        r'Failed to pull image "([^"]+)".*?(manifest unknown|not found|repository does not exist)',
        "HIGH",
        "ImagePullBackOff",
        "Image `{0}` does not exist in registry ({1}).",
        "Fix the image tag in the deployment, or push the image. `kubectl set image deployment/<name> -n {ns} <container>=<valid-image>`",
    ),
    (
        r'Failed to pull image "([^"]+)".*?(unauthorized|access denied|denied: requested access)',
        "HIGH",
        "ImagePullBackOff",
        "Authentication failed pulling `{0}` ({1}).",
        "Create/attach imagePullSecret: `kubectl create secret docker-registry <name> --docker-server=... --docker-username=... --docker-password=...` then reference it in the pod spec.",
    ),
    (
        r'Failed to pull image "([^"]+)".*?(no such host|dial tcp|i/o timeout|connection refused)',
        "HIGH",
        "ImagePullBackOff",
        "Network error pulling `{0}` ({1}) — registry unreachable from node.",
        "Check cluster egress / DNS. Validate node can reach the registry host.",
    ),
    (
        r"OOMKilled",
        "CRITICAL",
        "OOMKilled",
        "Container exceeded memory limit (exit 137, OOMKilled).",
        "Raise memory limit: `kubectl set resources deployment/<name> -n {ns} --limits=memory=<higher>`",
    ),
    (
        r"exit code[:\s]+(\d+)",
        "HIGH",
        "CrashLoopBackOff",
        "Container exited with code {0}. Check logs for stack trace.",
        "Inspect the current and previous logs, fix the container command/config/image in the owning workload, "
        "then validate with `kubectl rollout status deployment/<name> -n {ns}`. Roll back with "
        "`kubectl rollout undo deployment/<name> -n {ns}` or re-apply the last known-good manifest if the fix fails.",
    ),
    (
        r"(MountVolume\.SetUp failed|FailedMount|Unable to attach or mount)",
        "HIGH",
        "VolumeMountFailure",
        "Volume mount failed ({0}).",
        "Check PVC binding (`kubectl get pvc -n {ns}`) and StorageClass provisioner.",
    ),
    (
        r'configmap "([^"]+)" not found',
        "HIGH",
        "MissingConfigMap",
        "Referenced ConfigMap `{0}` does not exist.",
        "`kubectl create configmap {0} -n {ns} --from-literal=...` or fix the name in the pod spec.",
    ),
    (
        r'secret "([^"]+)" not found',
        "HIGH",
        "MissingSecret",
        "Referenced Secret `{0}` does not exist.",
        "`kubectl create secret generic {0} -n {ns} --from-literal=...` or fix the name in the pod spec.",
    ),
    (
        r"(Insufficient cpu|Insufficient memory)",
        "HIGH",
        "FailedScheduling",
        "No node can fit the pod — {0}.",
        "Lower pod requests, add nodes, or check for resource quotas.",
    ),
    (
        r"unbound immediate PersistentVolumeClaims",
        "HIGH",
        "FailedScheduling",
        "PVC is not yet bound — pod cannot schedule.",
        "Check StorageClass / PV provisioner. `kubectl describe pvc -n {ns}`",
    ),
    (
        r"node\(s\) had volume node affinity conflict",
        "HIGH",
        "FailedScheduling",
        "PV zone affinity does not match any schedulable node.",
        "Recreate PVC in the correct zone, or use topology-aware provisioning.",
    ),
    (
        r"(readiness probe failed|liveness probe failed)",
        "MEDIUM",
        "ProbeFailure",
        "{0} — container not responding on configured probe endpoint.",
        "Verify probe path/port matches actual app. Check app logs below.",
    ),
    (
        r"CreateContainerConfigError",
        "HIGH",
        "ConfigError",
        "Container config invalid — missing ConfigMap/Secret referenced by env or volume.",
        "Check the pod describe output below for the exact missing reference.",
    ),
]


def _last_termination_details(desc: str) -> Dict[str, str]:
    """Extract the most recent Last State: Terminated details from kubectl describe output."""
    if not desc:
        return {}

    match = re.search(r"Last State:\s+Terminated(?P<block>.*?)(?=\n\s{4}\S|\Z)", desc, re.DOTALL)
    block = match.group("block") if match else desc

    def field(label: str) -> str:
        item = re.search(rf"^\s*{re.escape(label)}:\s*(.+?)\s*$", block, re.MULTILINE)
        return item.group(1).strip() if item else ""

    details = {
        "reason": field("Reason"),
        "exit_code": field("Exit Code"),
        "finished": field("Finished"),
    }
    return {k: v for k, v in details.items() if v}


def _diagnose_pod(ns: str, pod: str, status: str, restarts, desc: str, logs: str, prev_logs: str, evts: str) -> Dict:
    """Run deterministic pattern-matching RCA on a single failing pod using its describe + logs + events."""
    corpus = "\n".join(filter(None, [desc or "", evts or "", logs or "", prev_logs or ""]))
    findings = []

    # Extract last Warning events from describe
    warn_events = []
    for line in (desc or "").splitlines():
        if re.search(r"\bWarning\b", line) and len(line.strip()) > 10:
            warn_events.append(line.strip())
    warn_events = warn_events[-3:]

    # Tail of logs
    log_tail = [line for line in (logs or "").splitlines() if line.strip()][-8:]
    prev_tail = [line for line in (prev_logs or "").splitlines() if line.strip()][-5:]

    try:
        restart_count = int(restarts)
    except (TypeError, ValueError):
        restart_count = 0

    status_l = (status or "").lower()
    running_with_restarts = restart_count > 0 and status_l == "running"

    if running_with_restarts:
        term = _last_termination_details(desc)
        reason = term.get("reason", "")
        exit_code = term.get("exit_code", "")
        finished = term.get("finished", "")

        evidence = []
        if reason:
            evidence.append(f"last termination reason `{reason}`")
        if exit_code:
            evidence.append(f"exit code `{exit_code}`")
        if finished:
            evidence.append(f"finished at `{finished}`")
        evidence_text = "; ".join(evidence) if evidence else "the previous termination details were not present"

        if reason.lower() == "oomkilled":
            findings.append(
                {
                    "severity": "HIGH",
                    "category": "RestartHistory",
                    "root_cause": (
                        f"Pod is currently `Running`, but it has restarted {restart_count} times; "
                        f"the previous container was OOMKilled ({evidence_text}). This is restart history, "
                        "not an active CrashLoopBackOff."
                    ),
                    "fix": (
                        f"Check memory pressure with `kubectl describe pod {pod} -n {ns}` and raise memory "
                        "limits/requests if the restart count keeps increasing."
                    ),
                }
            )
        else:
            local_hint = ""
            if ns in {"kube-system", "local-path-storage", "monitoring", "logging", "tracing"}:
                local_hint = (
                    " In local kind/WSL clusters, this pattern commonly follows a node, Docker Desktop, "
                    "WSL, or kubelet/container-runtime restart."
                )
            findings.append(
                {
                    "severity": "MEDIUM",
                    "category": "RestartHistory",
                    "root_cause": (
                        f"Pod is currently `Running`, but it has restarted {restart_count} times; "
                        f"{evidence_text}. The collected evidence does not show an active CrashLoopBackOff, "
                        f"ImagePullBackOff, or OOMKilled failure now.{local_hint}"
                    ),
                    "fix": (
                        "Treat this as historical restart activity unless the restart count is still increasing. "
                        f"Confirm with `kubectl logs {pod} -n {ns} --previous --all-containers=true` and "
                        f"`kubectl get events -n {ns} --sort-by=.metadata.creationTimestamp`."
                    ),
                }
            )

    for pattern, severity, category, rc_tpl, fix_tpl in _RCA_SIGNATURES:
        if findings:
            break
        m = re.search(pattern, corpus, re.IGNORECASE)
        if m:
            groups = m.groups() if m.groups() else (m.group(0),)
            try:
                rc = rc_tpl.format(*groups, ns=ns)
                fix = fix_tpl.format(*groups, ns=ns)
            except (IndexError, KeyError):
                rc = rc_tpl
                fix = fix_tpl
            findings.append({"severity": severity, "category": category, "root_cause": rc, "fix": fix})
            break  # first (most specific) match wins

    # Fallback finding if no signature matched
    if not findings:
        findings.append(
            {
                "severity": "MEDIUM",
                "category": status or "Unknown",
                "root_cause": f"Pod in `{status}` state - no known signature matched. See raw evidence below.",
                "fix": f"`kubectl describe pod {pod} -n {ns}` and `kubectl logs {pod} -n {ns} --previous`",
            }
        )

    return {
        "namespace": ns,
        "pod": pod,
        "status": status,
        "restarts": restarts,
        "findings": findings,
        "warning_events": warn_events,
        "log_tail": log_tail,
        "prev_log_tail": prev_tail,
    }


def _inject_pod_evidence(scan_data: Dict, facts: Dict):
    """Parse aggregated failing_analysis strings into per-pod __desc__/__logs__/__prev__/__evts__ keys.
    scan_cluster() collects per-pod evidence but aggregates it into 'pod_describes', 'pod_logs', etc.
    This function splits them back out by section header so _diagnose_pod can pattern-match on each pod."""
    fa = scan_data.get("failing_analysis", {})
    if not fa:
        return

    # Header patterns used by scan_cluster phase 2 aggregation
    _SPLIT_MAP = {
        "pod_describes": ("__desc__", "===== DESCRIBE POD: "),
        "pod_logs": ("__logs__", "===== LOGS: "),
        "pod_previous_logs": ("__prev__", "===== PREVIOUS LOGS: "),
        "pod_events": ("__evts__", "===== EVENTS POD: "),
    }
    for field, (prefix, header) in _SPLIT_MAP.items():
        blob = fa.get(field, "")
        if not blob:
            continue
        # Split on section headers like "===== DESCRIBE POD: default/my-pod ====="
        parts = re.split(r"={5,}\s*" + re.escape(header.strip()) + r"\s*", blob)
        for part in parts:
            if not part.strip():
                continue
            # First line of each section is "ns/pod =====" or "ns/pod =====\n<content>"
            first_line, _, content = part.partition("\n")
            first_line = first_line.strip().rstrip("= ")
            if "/" in first_line:
                ns, pod = first_line.split("/", 1)
                key = f"{ns}__{pod}"
                facts[f"{prefix}{key}"] = content.strip()


def _build_deterministic_five_whys(rc_type: str, rc_cause: str, facts: Dict) -> list:
    """Build a 5-Whys chain from deterministic RCA results. Returns list of (question, answer) tuples."""
    whys = []
    failing = facts.get("failing_resources", facts.get("failing_pods", []))
    failing_count = len(failing) if isinstance(failing, list) else 0
    disk_pressure = facts.get("disk_pressure_nodes", [])
    evictions = facts.get("evictions_detected", False)
    node_usage = facts.get("node_usage", [])
    high_cpu = [u for u in (node_usage or []) if isinstance(u, dict) and _pct_val(u.get("cpu_percent", "0%")) > 80]
    high_mem = [u for u in (node_usage or []) if isinstance(u, dict) and _pct_val(u.get("memory_percent", "0%")) > 80]

    # Why 1: What is happening?
    whys.append(("What is the observed problem?", rc_cause))

    # Why 2: What is causing it?
    rc_lower = rc_type.lower()
    if "oom" in rc_lower or "memory" in rc_lower:
        whys.append(
            (
                "Why are containers being OOM-killed?",
                f"Container memory usage exceeds configured limits. {len(high_mem)} node(s) show >80% memory utilization.",
            )
        )
        whys.append(
            (
                "Why is memory usage so high?",
                "Likely causes: memory leak in application, insufficient resource limits, or spike in traffic/load.",
            )
        )
        whys.append(
            (
                "Why are resource limits insufficient?",
                "Resource requests/limits may not have been updated after recent code changes or traffic growth.",
            )
        )
        whys.append(
            (
                "What is the root prevention measure?",
                "Set appropriate memory limits based on profiling, enable VPA, and configure HPA for traffic-based scaling.",
            )
        )
    elif "crashloop" in rc_lower or "crash" in rc_lower:
        whys.append(
            (
                "Why are pods crash-looping?",
                f"Application process exits with non-zero code. {failing_count} pod(s) affected.",
            )
        )
        whys.append(
            (
                "Why is the application crashing?",
                "Check container logs for stack traces, missing config/secrets, or failed health probes.",
            )
        )
        whys.append(
            (
                "Why might configuration be incorrect?",
                "Recent deployment may have introduced bad config, missing env vars, or incompatible image versions.",
            )
        )
        whys.append(
            (
                "What is the root prevention measure?",
                "Add pre-deploy validation, readiness probes with proper thresholds, and rollback policies.",
            )
        )
    elif "image" in rc_lower or "pull" in rc_lower:
        whys.append(
            (
                "Why can't the image be pulled?",
                "Image tag does not exist, registry is unreachable, or pull secrets are missing/expired.",
            )
        )
        whys.append(
            (
                "Why is the registry unreachable or credentials invalid?",
                "Network policy may block egress, DNS resolution failure, or image pull secret expired.",
            )
        )
        whys.append(
            (
                "Why were credentials not rotated?",
                "No automated secret rotation in place, or CI/CD pipeline did not push the expected tag.",
            )
        )
        whys.append(
            (
                "What is the root prevention measure?",
                "Automate credential rotation, pin image digests, and validate image existence in CI before deploy.",
            )
        )
    elif "disk" in rc_lower or "storage" in rc_lower or "evict" in rc_lower:
        whys.append(
            (
                "Why is there disk pressure?",
                f"{len(disk_pressure)} node(s) under disk pressure. Evictions detected: {evictions}.",
            )
        )
        whys.append(
            (
                "Why is disk space exhausted?",
                "Container logs, emptyDir volumes, or image layers consuming excessive ephemeral storage.",
            )
        )
        whys.append(
            (
                "Why is ephemeral storage not managed?",
                "No ephemeral-storage limits configured, or log rotation not enabled on nodes.",
            )
        )
        whys.append(
            (
                "What is the root prevention measure?",
                "Set ephemeral-storage limits, enable log rotation, use PVCs for persistent data, and monitor disk usage.",
            )
        )
    else:
        whys.append(
            (
                "Why is this issue occurring?",
                f"Detected {failing_count} failing resource(s). Primary issue type: {rc_type}.",
            )
        )
        whys.append(
            (
                "What is the underlying infrastructure state?",
                f"Nodes: {facts.get('nodes_total', '?')} total, {len(facts.get('ready_nodes', []))} ready. "
                f"High CPU nodes: {len(high_cpu)}, High memory nodes: {len(high_mem)}.",
            )
        )
        whys.append(
            (
                "What contributing factors exist?",
                "Check recent deployments, config changes, resource quota limits, and network policies.",
            )
        )
        whys.append(
            (
                "What is the root prevention measure?",
                "Implement GitOps with validation gates, resource quotas, pod disruption budgets, and proactive monitoring.",
            )
        )
    return whys


def _pct_val(s) -> float:
    """Extract numeric value from a percentage string like '85%'."""
    try:
        return float(str(s).replace("%", "").strip())
    except (ValueError, TypeError):
        return 0.0


def _build_diagnostic_fallback(facts: Dict, intent: str = "cluster") -> str:
    """Deterministic per-pod RCA using describe/events/logs already collected. No LLM needed."""
    lines = [
        "## Deterministic RCA — Pattern-Based Analysis",
        "_LLM unreachable. Using rule-based RCA engine on live kubectl evidence._\n",
    ]

    # Cluster-level summary
    nodes_total = facts.get("nodes_total", "?")
    ready = facts.get("ready_nodes", [])
    usage = facts.get("node_usage", [])
    show_cluster_overview = not (intent == "pod" and nodes_total in (None, "", "?") and not ready and not usage)
    if show_cluster_overview:
        lines.append(f"### Cluster Overview\n- Nodes: **{nodes_total}** total, **{len(ready)}** Ready")
    if show_cluster_overview and usage:
        lines.append("\n| Node | CPU | CPU% | Memory | Mem% |")
        lines.append("|------|-----|------|--------|------|")
        for u in usage[:10]:
            lines.append(
                f"| {u.get('node', '')} | {u.get('cpu', '')} | {u.get('cpu_percent', '')} | {u.get('memory', '')} | {u.get('memory_percent', '')} |"
            )

    # Per-pod deterministic RCA
    failing = facts.get("failing_resources", facts.get("failing_pods", []))
    if not failing:
        lines.append("\n### Pods\n✅ No failing pods detected.")
    else:
        lines.append(f"\n### Failing Pods — Root Cause Analysis ({len(failing)})\n")
        sev_emoji = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵"}
        if intent == "pod":
            lines[-1] = f"\n### Pod Restart / Failure Analysis ({len(failing)})\n"
        for p in failing[:20]:
            if not isinstance(p, dict):
                continue
            ns = p.get("namespace", "")
            pod = p.get("pod", "")
            status = p.get("status", "Unknown")
            restarts = p.get("restarts", 0)
            key = f"{ns}__{pod}"

            desc = facts.get(f"__desc__{key}", "") or ""
            logs = facts.get(f"__logs__{key}", "") or ""
            prev = facts.get(f"__prev__{key}", "") or ""
            evts = facts.get(f"__evts__{key}", "") or ""

            diag = _diagnose_pod(ns, pod, status, restarts, desc, logs, prev, evts)

            lines.append(f"\n---\n#### `{ns}/{pod}`  ·  Status: `{status}`  ·  Restarts: `{restarts}`")
            for f in diag["findings"]:
                emoji = sev_emoji.get(f["severity"], "⚪")
                lines.append(f"\n{emoji} **{f['severity']} — {f['category']}**")
                lines.append(f"- **Root cause:** {f['root_cause']}")
                lines.append(f"- **Recommended fix:** {f['fix']}")

            if diag["warning_events"]:
                lines.append("\n**Recent Warning events:**")
                for e in diag["warning_events"]:
                    lines.append(f"> {e[:300]}")

            if diag["log_tail"]:
                lines.append("\n**Last log lines:**")
                lines.append("```")
                for log_line in diag["log_tail"]:
                    lines.append(log_line[:300])
                lines.append("```")

            show_prev_logs = status in ("CrashLoopBackOff", "Error") or any(
                f.get("category") == "RestartHistory" for f in diag["findings"]
            )
            if diag["prev_log_tail"] and show_prev_logs:
                lines.append("\n**Previous container logs:**")
                lines.append("```")
                for log_line in diag["prev_log_tail"]:
                    lines.append(log_line[:300])
                lines.append("```")

    # Storage
    disk_pressure = facts.get("disk_pressure_nodes", [])
    if disk_pressure:
        lines.append(f"\n### Storage Pressure\n⚠️ Disk pressure on: {', '.join(disk_pressure)}")
    pvc_pending = facts.get("pvc_pending", [])
    if pvc_pending:
        lines.append("\n### Pending PVCs\n" + "\n".join(f"- {p}" for p in pvc_pending[:10]))

    # Evictions
    if facts.get("evictions_detected"):
        eviction_reasons = [
            r for r in facts.get("eviction_reasons", [])[:5] if r and not r.strip().startswith("COMMAND:")
        ]
        if eviction_reasons:
            lines.append("\n### Evictions Detected\n" + "\n".join(f"- {r}" for r in eviction_reasons))

    # Prometheus metrics (if available)
    prom_node = facts.get("prometheus_node_metrics", {})
    if prom_node:
        lines.append("\n### Prometheus Node Metrics")
        for k, vals in prom_node.items():
            if vals:
                top_items = ", ".join(f"{label}={val}" for label, val in vals[:3])
                lines.append(f"- **{k}**: {top_items}")

    prom_storage = facts.get("prometheus_storage_metrics", {})
    if prom_storage:
        lines.append("\n### Prometheus Storage Metrics")
        for k, vals in prom_storage.items():
            if vals:
                top_items = ", ".join(f"{label}={val}" for label, val in vals[:3])
                lines.append(f"- **{k}**: {top_items}")

    # DeterministicRCA (from rca_correlator.enrich_facts_with_rca)
    primary_rc = facts.get("primary_root_cause", {})
    # Only show primary root cause if it's meaningful — skip LOW/noise entries
    _rc_meaningful = (
        primary_rc
        and primary_rc.get("root_cause")
        and primary_rc.get("root_cause") != "No issues detected"
        and not (primary_rc.get("severity") == "LOW" and primary_rc.get("confidence", 0) <= 0.5)
    )
    if _rc_meaningful:
        sev_emoji_rc = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵"}
        rc_sev = primary_rc.get("severity", "MEDIUM")
        lines.append("\n### Primary Root Cause")
        lines.append(f"\n{sev_emoji_rc.get(rc_sev, '⚪')} **{rc_sev} — {primary_rc.get('type', 'Unknown')}**")
        lines.append(f"- **Root cause:** {primary_rc['root_cause']}")
        if primary_rc.get("confidence"):
            lines.append(f"- **Confidence:** {primary_rc['confidence']:.0%}")
        affected_pods_rc = primary_rc.get("affected_pods", [])
        if affected_pods_rc:
            lines.append(
                f"- **Affected pods:** {', '.join(str(p.get('pod', p) if isinstance(p, dict) else p) for p in affected_pods_rc[:10])}"
            )
        affected_nodes_rc = primary_rc.get("affected_nodes", [])
        if affected_nodes_rc:
            lines.append(f"- **Affected nodes:** {', '.join(str(n) for n in affected_nodes_rc[:5])}")

    # CausalityGraph
    causality = facts.get("causality_graph", {})
    if causality and causality.get("edges"):
        lines.append("\n### Causality Chain")
        for edge in causality["edges"][:8]:
            src = edge.get("from", "?")
            tgt = edge.get("to", "?")
            rel = edge.get("relationship", "→")
            lines.append(f"- `{src}` —[{rel}]→ `{tgt}`")

    # RemediationActions
    remediation = facts.get("remediation_actions", [])
    if remediation:
        lines.append("\n### Remediation Actions")
        for i, action in enumerate(remediation[:10], 1):
            auto = "✅ auto-safe" if action.get("automation_safe") else "⚠️ manual"
            lines.append(f"\n**{i}. {action.get('issue_type', 'Issue')}** ({action.get('severity', '?')}) — {auto}")
            lines.append(f"- **Action:** {action.get('action', 'N/A')}")
            lines.append(f"- **Reason:** {action.get('reason', 'N/A')}")
            affected_c = action.get("affected_components", [])
            if affected_c:
                lines.append(f"- **Affected:** {', '.join(str(c) for c in affected_c[:8])}")

    # AllRCA Issues (from deterministic engine)
    det_rca = facts.get("deterministic_rca", {})
    all_issues = det_rca.get("all_issues", [])
    if all_issues and len(all_issues) > 1:
        lines.append(f"\n### All Detected Issues ({len(all_issues)})")
        for issue in all_issues[:15]:
            isev = issue.get("severity", "?")
            itype = issue.get("type", "Unknown")
            irc = issue.get("root_cause", "")
            conf = issue.get("confidence", 0)
            lines.append(f"- **{isev}** `{itype}` — {irc} (confidence: {conf:.0%})")

    # Blast radius — only show if there's real impact
    blast = facts.get("blast_radius", {})
    blast_significant = (
        any((isinstance(v, list) and len(v) > 0) or (isinstance(v, int) and v > 0) for v in blast.values())
        if blast
        else False
    )
    if blast_significant:
        lines.append("\n### Blast Radius")
        for key, val in blast.items():
            if val and val != "LOW":
                lines.append(f"- **{key}**: {val if isinstance(val, (str, int)) else len(val)} affected")

    # Delta
    delta = facts.get("delta", {})
    if delta:
        new_items = delta.get("new", [])
        resolved = delta.get("resolved", [])
        if new_items:
            lines.append("\n### New Issues (since last check)\n" + "\n".join(f"- 🔴 {i}" for i in new_items[:10]))
        if resolved:
            lines.append("\n### Resolved Issues\n" + "\n".join(f"- ✅ {i}" for i in resolved[:10]))

    # GitOps context — only show if there are actual GitOps issues (non-zero failures)
    gitops = facts.get("gitops", {})
    reconcile = gitops.get("reconcile_summary", "")
    _has_gitops_issues = (
        reconcile and isinstance(reconcile, str) and re.search(r"[1-9]\d*\s+(degraded|failed|OutOfSync)", reconcile)
    )
    if _has_gitops_issues:
        lines.append("\n### GitOps State")
        lines.append(f"```\n{reconcile.strip()}\n```")

    # 5-WhysAnalysis (deterministic)
    if _rc_meaningful:
        lines.append("\n### 5-Whys Root Cause Drill-Down")
        rc_type = primary_rc.get("type", "Unknown")
        rc_cause = primary_rc.get("root_cause", "Unknown")
        whys = _build_deterministic_five_whys(rc_type, rc_cause, facts)
        for i, (q, a) in enumerate(whys, 1):
            lines.append(f"\n**Why #{i}:** {q}")
            lines.append(f"  → {a}")

    lines.append(
        "\n---\n_Evidence-grounded deterministic RCA from live kubectl data. Pattern matching + causality analysis + 5-Whys drill-down + remediation engine — no LLM required._"
    )
    return "\n".join(lines)


def _operational_fact_snapshot(facts: Dict, intent: str) -> Dict:
    """Small, deterministic subset of live parsed facts for prompt grounding."""
    if not facts:
        return {}
    failing = facts.get("failing_resources", facts.get("failing_pods", []))
    snapshot = {
        "intent": intent,
        "nodes_total": facts.get("nodes_total"),
        "ready_nodes": facts.get("ready_nodes", []),
        "failing_pods_total": facts.get("failing_pods_total", len(failing) if isinstance(failing, list) else None),
        "failing_pods": failing[:20] if isinstance(failing, list) else failing,
        "node_usage": (facts.get("node_usage") or [])[:20],
    }
    if intent == "pod":
        snapshot.update(
            {
                "namespace": facts.get("namespace"),
                "pod_name": facts.get("pod_name"),
                "status": facts.get("status"),
                "restarts": facts.get("restarts"),
                "oom_detected": facts.get("oom_detected"),
                "crashloop_detected": facts.get("crashloop_detected"),
                "imagepull_detected": facts.get("imagepull_detected"),
                "mount_failure_detected": facts.get("mount_failure_detected"),
                "liveness_probe_failure": facts.get("liveness_probe_failure"),
                "has_events": facts.get("has_events"),
                "has_logs": facts.get("has_logs"),
                "has_previous_logs": facts.get("has_previous_logs"),
            }
        )
    return {k: v for k, v in snapshot.items() if v not in (None, "", [])}


def _ground_operational_prompt(prompt: str, facts: Dict, intent: str) -> str:
    snapshot = _operational_fact_snapshot(facts or {}, intent)
    contract = f"""OPERATIONAL GROUNDING CONTRACT:
- This is a live Kubernetes operational question, not generic chat.
- Use ONLY values from LIVE PARSED FACTS and CLUSTER DIAGNOSTICS below.
- Do NOT invent pod names, node names, namespaces, counts, statuses, restart counts, metrics, events, logs, causes, or timestamps.
- If a value is missing or unavailable, write "Unknown" or "not present in collected data".
- If evidence is insufficient for RCA, say exactly what live data is missing.
- Generic Kubernetes knowledge may be used only for prevention/remediation guidance, never for live cluster state.

LIVE PARSED FACTS:
{json.dumps(snapshot, indent=2, default=str)}
"""
    return contract.strip() + "\n\n" + prompt


def _live_data_header(facts: Dict, intent: str) -> str:
    if not facts:
        return ""
    lines = [
        "## Live Data Used",
        "- Source: live kubectl scan for this request",
        f"- Intent: {intent}",
    ]
    if intent == "pod":
        lines.extend(
            [
                f"- Pod: {facts.get('namespace') or 'Unknown'}/{facts.get('pod_name') or 'Unknown'}",
                f"- Status: {facts.get('status') or 'Unknown'}",
                f"- Restarts: {facts.get('restarts', 'Unknown')}",
            ]
        )
    else:
        ready_nodes = facts.get("ready_nodes") or []
        failing = facts.get("failing_resources", facts.get("failing_pods", []))
        lines.append(f"- Nodes: {facts.get('nodes_total', 'Unknown')} total, {len(ready_nodes)} Ready")
        if isinstance(failing, list):
            lines.append(f"- Failing pods/resources: {len(failing)}")
            for item in failing[:10]:
                if isinstance(item, dict):
                    ns = item.get("namespace", "Unknown")
                    pod = item.get("pod", item.get("name", "Unknown"))
                    status = item.get("status", "Unknown")
                    restarts = item.get("restarts", "Unknown")
                    lines.append(f"  - {ns}/{pod}: status={status}, restarts={restarts}")
        else:
            lines.append(f"- Failing pods/resources: {failing or 'Unknown'}")
    return "\n".join(lines)


def call_llm_with_fallback(prompt: str, facts: Dict = None, intent: str = "cluster") -> str:
    """Call LLM; on failure, return formatted raw diagnostics instead of a bare error."""
    grounded_prompt = _ground_operational_prompt(prompt, facts or {}, intent)
    header = _live_data_header(facts or {}, intent)
    if facts and intent in {"cluster", "cluster_deep", "node", "pod"} and not _OPERATIONAL_LLM_ENABLED:
        result = _build_diagnostic_fallback(facts, intent)
        note = (
            "\n\n---\n"
            "_Operational LLM polish is disabled for this deployment. "
            "Set OPERATIONAL_LLM_ENABLED=true when Ollama has enough CPU for RCA prompts._"
        )
        return f"{header}\n\n{result}{note}" if header else result + note

    # Use a bounded timeout for operational queries — deterministic fallback is always available
    _OP_READ_TIMEOUT = int(os.environ.get("OPERATIONAL_LLM_READ_TIMEOUT", "45"))
    result = call_llm(grounded_prompt, read_timeout=_OP_READ_TIMEOUT, max_attempts=1)
    if result.startswith("ERROR:") and facts:
        result = _build_diagnostic_fallback(facts, intent)
    return f"{header}\n\n{result}" if header else result


def _call_llm_or_summary(prompt: str, summary: str, intent_label: str = "Analysis") -> str:
    """Call LLM; on failure, return the raw collected summary instead of a bare error.
    Used by intents that collect text-based summaries (synthetic, loki, trace, etc.)."""
    result = call_llm(prompt)
    if result.startswith("ERROR:"):
        return (
            f"## ⚠️ AI Analysis Unavailable — Raw {intent_label} Data\n\n"
            f"_Ollama LLM is unreachable. Showing collected data directly._\n\n"
            f"---\n\n{summary}\n\n---\n\n"
            f"_Retry when Ollama is back online for AI-powered analysis._"
        )
    return result


# RAG enrichment


def _enrich_prompt(question: str, base_prompt: str) -> str:
    prefix_parts: List[str] = []
    # Conversation history context (for follow-up questions)
    try:
        history_block = ChatHistory.get().build_context_block(n=3) if current_owner() else ""
        if history_block:
            prefix_parts.append(history_block)
    except Exception:
        pass
    # RAG / SOP context
    if rag_store.is_available():
        try:
            hits = rag_store.retrieve(question, k=4)
            rag_block = rag_store.format_rag_context(hits)
            if rag_block:
                prefix_parts.append(rag_block)
        except Exception:
            pass
    if not prefix_parts:
        return base_prompt
    return "\n\n".join(prefix_parts) + "\n\n" + base_prompt


# Validation helpers

_KUBECTL_ERROR_PREFIXES = (
    "command:",
    "error",
    "the connection to",
    "unable to connect",
    "command not found",
    "no such",
    "connection refused",
    "timed out",
    "context deadline",
    "unauthorized",
    "forbidden",
    "(no output)",
)


def _is_error_string(v) -> bool:
    if not isinstance(v, str):
        return False
    vl = v.lower().strip()
    return any(vl.startswith(p) for p in _KUBECTL_ERROR_PREFIXES)


def has_data(d: Dict) -> bool:
    if not isinstance(d, dict):
        return False
    good = sum(1 for v in d.values() if v and not _is_error_string(v))
    return good >= 2


def _has_sufficient_cluster_data(filtered: Dict) -> bool:
    core_keys = (
        "nodes",
        "failing_pods",
        "recent_events",
        "warning_events",
        "node_usage",
        "deployments",
        "failing_pod_events",
    )
    good = 0
    for k in core_keys:
        v = filtered.get(k)
        if v and not _is_error_string(v):
            good += 1
    return good >= 2


def is_valid_node_data(node_data: Dict) -> bool:
    """Validate node scan results — different keys than cluster/pod scans."""
    if not node_data or not isinstance(node_data, dict):
        return False
    # Only check CORE keys for critical errors — non-core commands (df, top)
    # may fail without invalidating the whole scan
    core_node_keys = ("nodes", "node_describe", "node_usage")
    critical_errors = [
        "connection refused",
        "unable to connect",
        "timed out",
        "no route to host",
        "error: the server doesn't have a resource type",
    ]
    for k in core_node_keys:
        v = node_data.get(k, "")
        if isinstance(v, str):
            vl = v.lower()
            if any(err in vl for err in critical_errors):
                return False
    # The node list is the authoritative field for a node-status request.
    # Optional outputs such as `kubectl top nodes` may legitimately be empty
    # (or be hidden by `|| true`) and must not turn a failed node query into a
    # misleading "0 total, 0 Ready" response.
    nodes_output = node_data.get("nodes", "")
    if not nodes_output or _is_error_string(nodes_output):
        return False
    nodes, _ready = parse_nodes(nodes_output)
    return bool(nodes)


# Parsers


def parse_nodes(text: str):
    if not text or "COMMAND:" in text:
        return [], []
    lines = [line for line in text.splitlines() if line.strip()]
    nodes, ready = [], []
    for line in lines[1:]:
        parts = re.split(r"\s+", line.strip())
        if len(parts) >= 2:
            nodes.append(parts[0])
            if parts[1].startswith("Ready"):
                ready.append(parts[0])
    return nodes, ready


def parse_failing_pods(text: str):
    if not text or "COMMAND:" in text:
        return []
    results = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.upper().startswith("NAMESPACE") or line.upper().startswith("NAME"):
            continue
        parts = re.split(r"\s+", line)
        if len(parts) < 5:
            continue
        try:
            restarts = int(parts[4]) if parts[4].isdigit() else 0
        except ValueError:
            restarts = 0
        results.append(
            {
                "namespace": parts[0],
                "pod": parts[1],
                "ready": parts[2],
                "status": parts[3],
                "restarts": restarts,
            }
        )
    return sorted(results, key=lambda x: (x["namespace"], x["pod"]))


def parse_node_usage(text: str):
    if not text or "metrics not available" in text.lower() or "COMMAND:" in text:
        return []
    usage = []
    for line in text.splitlines()[1:]:
        parts = re.split(r"\s+", line.strip())
        if len(parts) >= 5:
            usage.append(
                {
                    "node": parts[0],
                    "cpu": parts[1],
                    "cpu_percent": parts[2],
                    "memory": parts[3],
                    "memory_percent": parts[4],
                }
            )
    return usage


# Storage fact extraction


def extract_storage_facts(d: Dict, valid_nodes=None) -> Dict:
    try:
        valid_nodes = valid_nodes or []
        node_desc = d.get("node_describe", "") or ""
        evictions = d.get("evictions", "") or ""
        mount_failures = d.get("mount_failures", "") or ""
        pvcs = d.get("pvcs", "") or ""
        emptydir = d.get("emptydir_usage", "") or ""
        pod_dist = d.get("pod_distribution", "") or ""

        disk_pressure_nodes = []
        for block in node_desc.split("Name:"):
            lines = [ln.strip() for ln in block.splitlines() if ln.strip()]
            if not lines:
                continue
            node = lines[0]
            for line in lines:
                if line.startswith("DiskPressure"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1] == "True" and node in valid_nodes:
                        disk_pressure_nodes.append(node)
                    break

        pvc_pending = [line.strip() for line in pvcs.splitlines() if "Pending" in line]

        hotspot_nodes = []
        for line in pod_dist.splitlines():
            parts = line.strip().split()
            if len(parts) >= 2:
                try:
                    count = int(parts[0])
                    node = parts[1]
                    if count > 10 and node in valid_nodes:
                        hotspot_nodes.append(node)
                except Exception:
                    continue

        evictions_detected = False
        eviction_reasons = []
        for line in evictions.splitlines():
            if "Evicted" in line:
                evictions_detected = True
                eviction_reasons.append(line.strip())
                if len(eviction_reasons) >= 10:
                    break

        pods_with_emptydir = d.get("pods_with_emptydir", "") or ""
        emptydir_detected = bool(emptydir.strip()) or bool(pods_with_emptydir.strip())

        pending_pod_events = d.get("pending_pod_events", "") or ""
        pvc_node_affinity_conflict = "volume node affinity conflict" in pending_pod_events.lower()
        unbound_pvcs = "unbound immediate persistentvolumeclaims" in pending_pod_events.lower()

        return {
            "disk_pressure_nodes": disk_pressure_nodes,
            "evictions_detected": evictions_detected,
            "eviction_reasons": eviction_reasons,
            "mount_failures_detected": "FailedMount" in mount_failures or "Unable to attach or mount" in mount_failures,
            "pvc_pending": pvc_pending,
            "emptydir_detected": emptydir_detected,
            "hotspot_nodes": hotspot_nodes,
            "pvc_node_affinity_conflict": pvc_node_affinity_conflict,
            "unbound_pvcs_detected": unbound_pvcs,
        }
    except Exception:
        return {}


# LLM input filtering


def filter_for_llm(d: Dict) -> Dict:
    workloads = d.get("workloads") if isinstance(d.get("workloads"), dict) else {}
    failing_analysis = d.get("failing_analysis") if isinstance(d.get("failing_analysis"), dict) else {}
    storage = d.get("storage") if isinstance(d.get("storage"), dict) else {}
    network = d.get("network") if isinstance(d.get("network"), dict) else {}
    dns = d.get("dns") if isinstance(d.get("dns"), dict) else {}
    istio = d.get("istio") if isinstance(d.get("istio"), dict) else {}
    tls = d.get("tls_certificates") if isinstance(d.get("tls_certificates"), dict) else {}

    return {
        "cluster_info": d.get("cluster_info"),
        "nodes": d.get("nodes"),
        "node_usage": d.get("node_usage"),
        "failing_pods": workloads.get("failing_pods_raw") or d.get("failing_pods"),
        "deployments": workloads.get("deployments"),
        "replicasets": workloads.get("replicasets"),
        "statefulsets": workloads.get("statefulsets"),
        "daemonsets": workloads.get("daemonsets"),
        "deployment_rollouts": None,
        "deployment_status": None,
        "replicaset_details": None,
        "failing_pod_describes": failing_analysis.get("pod_describes"),
        "failing_pod_logs": failing_analysis.get("pod_logs"),
        "failing_pod_events": failing_analysis.get("pod_events"),
        "rollout_history": failing_analysis.get("rollout_history"),
        "node_describe": d.get("node_describe"),
        "pvcs": storage.get("pvcs") or d.get("pvcs"),
        "pvs": storage.get("pvs") or d.get("pvs"),
        "pod_distribution": d.get("pod_distribution"),
        "evictions": d.get("evictions"),
        "mount_failures": d.get("mount_failures"),
        "services": network.get("services"),
        "endpoints": network.get("endpoints"),
        "ingresses": network.get("ingress"),
        "service_describe": network.get("service_describe"),
        "endpoint_describe": network.get("endpoint_describe"),
        "network_policies": network.get("network_policies"),
        "coredns_pods": dns.get("coredns_pods"),
        "coredns_logs": dns.get("coredns_logs"),
        "dns_service": dns.get("dns_service"),
        "istio_pods": istio.get("istio_pods"),
        "virtualservices": istio.get("virtualservices"),
        "destinationrules": istio.get("destinationrules"),
        "gateways": istio.get("gateways"),
        "tls_secrets": tls.get("tls_secrets"),
        "cert_manager_certificates": tls.get("cert_manager_certificates"),
        "cert_manager_issuers": tls.get("cert_manager_issuers"),
        "ingress_tls": tls.get("ingress_tls"),
        "recent_events": d.get("recent_events"),
        "warning_events": d.get("warning_events"),
        "pvc_warning_events": d.get("pvc_warning_events"),
        "pending_pod_events": d.get("pending_pod_events"),
        "pods_with_emptydir": d.get("pods_with_emptydir"),
        "pods_with_pvc_claims": d.get("pods_with_pvc_claims"),
        "pods_ephemeral_limits": d.get("pods_ephemeral_limits"),
        "node_allocatable": d.get("node_allocatable"),
        "volume_attachments": d.get("volume_attachments"),
        "storage_classes": storage.get("storage_classes") or d.get("storage_classes"),
        "pods_by_node": d.get("pods_by_node"),
    }


# Fact extractors


def extract_cluster_facts(d: Dict) -> Dict:
    nodes, ready = parse_nodes(d.get("nodes", ""))
    failing = parse_failing_pods(d.get("failing_pods", ""))
    usage = parse_node_usage(d.get("node_usage", ""))
    return {
        "nodes_total": len(nodes),
        "nodes_list": nodes,
        "ready_nodes": ready,
        "failing_pods_total": len(failing),
        "failing_resources": failing,
        "node_usage": usage,
    }


def extract_node_facts(d: Dict) -> Dict:
    nd = d.get("node_data", {})
    cc = d.get("cluster_context", {})
    nodes, ready = parse_nodes(nd.get("nodes", ""))
    failing = parse_failing_pods(cc.get("failing_pods", ""))
    usage = parse_node_usage(nd.get("node_usage", ""))
    return {
        "nodes_total": len(nodes),
        "nodes_list": nodes,
        "ready_nodes": ready,
        "failing_pods": failing,
        "node_usage": usage,
    }


def extract_structured_facts(d: Dict) -> Dict:
    facts = {
        "pods": {},
        "nodes": {},
        "storage": {},
        "events": [],
        "deployments": {},
        "services": {},
        "evictions": {},
        "timestamp": d.get("timestamp", ""),
    }
    workloads = d.get("workloads", {})
    facts["pods"]["failing_pods"] = workloads.get("failing_pods_structured", [])
    nodes_structured = d.get("nodes_structured", {})
    facts["nodes"]["node_issues"] = nodes_structured.get("node_issues", [])
    nodes_text = d.get("nodes", "")
    not_ready_nodes = []
    for line in nodes_text.splitlines():
        if "NotReady" in line:
            parts = re.split(r"\s+", line.strip())
            if parts:
                not_ready_nodes.append(parts[0])
    facts["nodes"]["not_ready_nodes"] = not_ready_nodes
    storage = d.get("storage", {})
    pvc_issues = storage.get("pvc_issues", [])
    facts["storage"]["pvc_pending"] = [f"{pvc['namespace']}/{pvc['pvc']}" for pvc in pvc_issues]
    evictions = d.get("evictions", {})
    if isinstance(evictions, dict):
        facts["evictions"]["detected"] = evictions.get("evictions_detected", False)
        facts["evictions"]["count"] = evictions.get("eviction_count", 0)
        facts["evictions"]["details"] = evictions.get("evictions", [])
    else:
        evictions_str = evictions if isinstance(evictions, str) else ""
        facts["evictions"]["detected"] = bool(evictions_str and "Evicted" in evictions_str)
        facts["evictions"]["count"] = evictions_str.count("Evicted")
        facts["evictions"]["details"] = []
    node_usage = d.get("node_usage", "")
    disk_pressure_nodes = []
    for line in node_usage.splitlines():
        if "%" in line:
            parts = re.split(r"\s+", line.strip())
            if len(parts) >= 5:
                try:
                    disk_usage = parts[4].replace("%", "")
                    if int(disk_usage) > 90:
                        disk_pressure_nodes.append(parts[0])
                except (ValueError, IndexError):
                    pass
    facts["storage"]["disk_pressure_nodes"] = disk_pressure_nodes
    deployments_structured = d.get("deployments_structured", {})
    failed_deployments = [dep for dep in deployments_structured.get("deployments", []) if not dep.get("healthy", True)]
    facts["deployments"]["failed_rollouts"] = deployments_structured.get("failed_rollouts", 0)
    facts["deployments"]["failed_deployments"] = failed_deployments
    recent_events = d.get("recent_events", "")
    critical_events = []
    for line in recent_events.splitlines():
        if any(keyword in line for keyword in ["Warning", "Failed", "Error", "Killing"]):
            critical_events.append(line.strip())
    facts["events"] = critical_events[-10:]
    return facts


def extract_pod_facts(d: Dict) -> Dict:
    summary = d.get("pod_summary", "") or ""
    events = d.get("events", "") or ""
    logs = d.get("logs", "") or ""
    prev_logs = d.get("previous_logs", "") or ""
    describe = d.get("describe", "") or ""
    status, restarts, namespace, pod_name = "Unknown", 0, "", ""
    section_ns, section_pod = "", ""
    for line in summary.splitlines():
        section_match = re.match(r"=+\s*POD SUMMARY:\s*([^/\s]+)/([^=\s]+)\s*=+", line.strip())
        if section_match:
            section_ns, section_pod = section_match.group(1), section_match.group(2)
            continue
        parts = re.split(r"\s+", line.strip())
        if not parts or parts[0] in {"NAME", "NAMESPACE"} or parts[0].startswith("="):
            continue
        if section_ns and len(parts) >= 4:
            namespace, pod_name = section_ns, parts[0]
            status = parts[2]
            try:
                restarts = int(parts[3]) if len(parts) > 3 else 0
            except ValueError:
                restarts = 0
            break
        if len(parts) >= 5:
            namespace, pod_name = parts[0], parts[1]
            status = parts[3]
            try:
                restarts = int(parts[4]) if len(parts) > 4 else 0
            except ValueError:
                restarts = 0
            break
    if not namespace and section_ns:
        namespace, pod_name = section_ns, section_pod
    oom = "OOMKill" in events or "OOMKilling" in events or "OOMKilled" in events
    crashloop = "CrashLoop" in events or "BackOff" in events
    imagepull = any(x in events for x in ("ImagePullBackOff", "ErrImagePull", "Failed to pull image"))
    mount_fail = "FailedMount" in events or "Unable to attach" in events
    liveness_fail = "Liveness probe failed" in events or "Readiness probe failed" in events
    oom = oom or "out of memory" in logs.lower() or "oom" in prev_logs.lower()
    facts = {
        "namespace": namespace,
        "pod_name": pod_name,
        "status": status,
        "restarts": restarts,
        "oom_detected": oom,
        "crashloop_detected": crashloop,
        "imagepull_detected": imagepull,
        "mount_failure_detected": mount_fail,
        "liveness_probe_failure": liveness_fail,
        "has_logs": bool(logs.strip()),
        "has_previous_logs": bool(prev_logs.strip()),
        "has_events": bool(events.strip()),
        "logs": logs,
        "events": events,
        "describe": describe,
    }
    if namespace and pod_name and (restarts > 0 or status not in {"Running", "Succeeded"}):
        facts["failing_resources"] = [
            {
                "namespace": namespace,
                "pod": pod_name,
                "status": status,
                "restarts": restarts,
            }
        ]
        key = f"{namespace}__{pod_name}"
        facts[f"__desc__{key}"] = describe
        facts[f"__logs__{key}"] = logs
        facts[f"__prev__{key}"] = prev_logs
        facts[f"__evts__{key}"] = events
    return facts


# Feature-specific prompt builders


def _build_synthetic_prompt(question: str, summary: str) -> str:
    return f"""You are a Site Reliability Engineer expert in SLO/SLA management and synthetic monitoring.

Analyze the following synthetic probe status and SLO data:

{summary}

USER QUESTION: {question}

STRICT RULES:
- Analyze ONLY the data above. Do NOT invent probe names, URLs, or SLO values.
- For DOWN probes: state the error, duration, and immediate remediation.
- For SLO BREACH: calculate error budget burn rate and time to full exhaustion.
- For DEGRADED probes: flag latency SLO violations with actual vs target values.
- TLS cert expiry < 14 days → CRITICAL. < 30 days → WARNING.
- Do NOT speculate about causes not evidenced in the probe results.

REQUIRED OUTPUT FORMAT:

### Synthetic Monitoring Dashboard
| Probe | URL | Status | Availability | P99 Latency | SLO | Budget |
|-------|-----|--------|-------------|-------------|-----|--------|

### Issues Detected
For each DOWN / DEGRADED / BREACH probe:
- **Probe**: <name>
- **Status**: DOWN / DEGRADED / SLO BREACH
- **Error**: <exact error from probe result>
- **Impact**: <user-facing impact>
- **Action**: <immediate remediation step>

### SLO Summary (24h)
- Probes meeting SLO: N / total
- Error budget status: <healthy / burning / exhausted>

### Recommendations
<Actionable steps based ONLY on evidence above>
""".strip()


def _build_loki_prompt(question: str, log_summary: str) -> str:
    return f"""You are a Kubernetes SRE expert in log analytics and incident investigation.

Analyze the following historical log data from Loki:

{log_summary}

USER QUESTION: {question}

STRICT RULES:
- Analyze ONLY the log lines provided. Do NOT invent log entries or error messages.
- Group errors by type (OOMKilled, exception class, connection refused, etc.).
- Identify error frequency and time patterns (burst vs steady).
- Correlate errors across pods/containers when the same error appears in multiple sources.
- If the logs suggest a root cause, state it with the supporting log lines as evidence.
- Do NOT mention errors not present in the provided log data.

REQUIRED OUTPUT FORMAT:

### Log Analysis Summary
- Total log lines analyzed: N
- Time window: <from data>
- Sources (pods/containers): <list>

### Error Classification
| Error Type | Count | First Seen | Last Seen | Affected Pods |
|------------|-------|-----------|----------|---------------|

### Root Cause Indicators
<Evidence-backed observations — cite exact log lines>

### Recommended Actions
<Based only on log evidence above>
""".strip()


def _build_trace_prompt(question: str, service: str, trace_summary: str) -> str:
    return f"""You are a distributed systems SRE expert in performance analysis and tracing.

Analyze the following distributed trace data for service: {service}

{trace_summary}

USER QUESTION: {question}

STRICT RULES:
- Analyze ONLY the trace data provided. Do NOT invent trace IDs, span names, or latency values.
- Identify the bottleneck span: the single span responsible for the most latency.
- For error traces: identify which service/span threw the error.
- State P50/P95/P99 latency only if present in the data.
- Compare slow traces vs expected baseline only if baseline is provided.
- Do NOT guess downstream services not present in the span breakdown.

REQUIRED OUTPUT FORMAT:

### Distributed Trace Analysis: {service}
- Traces analyzed: N
- Time window: <from data>
- Backend: Jaeger / Tempo

### Bottleneck Identified
- **Service**: <service name>
- **Operation**: <operation name>
- **Avg latency**: Xms  P99: Xms
- **Proof**: <cite span duration from data>

### Error Analysis
| Trace ID | Operation | Service | HTTP Status | Error |
|----------|-----------|---------|-------------|-------|

### Span Breakdown (worst trace)
<Span waterfall showing latency per service hop>

### Remediation
<Targeted fix based only on trace evidence>
""".strip()


def _build_cve_prompt(question: str, image: str, scan_summary: str) -> str:
    return f"""You are a container security and Kubernetes SRE expert.

Analyze the following vulnerability scan results for image: {image}

SCAN RESULTS:
{scan_summary}

USER QUESTION: {question}

STRICT RULES:
- Analyze ONLY the data provided above. Do NOT invent CVEs, packages, versions, or CVSS scores.
- Group findings by severity: CRITICAL → HIGH → MEDIUM → LOW → UNKNOWN.
- Clearly state which CVEs have a fix available vs. no fix available.
- Recommend concrete remediation steps based ONLY on evidence in the scan results.
- If a CVE has no fix, state: "No fix available — consider replacing this package or using a different base image."
- Do NOT mention CVEs not present in the scan results.
- If results are empty or show 0 total, state "Trivy scan returned no vulnerabilities."

REQUIRED OUTPUT FORMAT:

### Image: {image}
- **OS / Platform:** <from scan results>
- **Total vulnerabilities:** CRITICAL=N, HIGH=N, MEDIUM=N, LOW=N, UNKNOWN=N
- **Fixable:** N of total N

### Critical & High Vulnerabilities
| CVE ID | Package | Installed | Fixed In | CVSS | Title |
|--------|---------|-----------|----------|------|-------|
<one row per CRITICAL/HIGH CVE, up to 10 — use exact data from scan results>

### Risk Assessment
- **Overall risk:** Critical / High / Medium / Low
- **Key risks:** <list top 3 based on scan data>
- **Immediate action required:** Yes / No

### Remediation
- **Immediate** (CRITICAL with fix): <package → target version>
- **Planned** (HIGH with fix): <package → target version>
- **Accept/Monitor** (no fix available): <list CVEs>

### Base Image Recommendation
<Suggest a more secure alternative only if data supports it, e.g. distroless, alpine>
""".strip()


def _build_sbom_prompt(question: str, image: str, sbom_summary: str) -> str:
    return f"""You are a software supply chain security expert.

Analyze the following Software Bill of Materials (SBOM) for image: {image}

SBOM DATA:
{sbom_summary}

USER QUESTION: {question}

STRICT RULES:
- Analyze ONLY the SBOM data provided. Do NOT invent packages, versions, or licenses.
- This is an SBOM report — do NOT include vulnerability CVE counts or a CVE table.
- Focus exclusively on: component inventory, license compliance, supply chain risks.
- Flag packages with copyleft licenses (GPL, LGPL, AGPL, SSPL) as requiring legal review.
- Do NOT add vulnerability information — trivy --format cyclonedx intentionally disables CVE scanning.

REQUIRED OUTPUT FORMAT:

### SBOM: {image}
- **Total components:** N
- **Component types:** <e.g. library: 88, operating-system: 1>
- **OS / Platform:** <from data>

### License Inventory
| License | Count | Risk Level |
|---------|-------|------------|
<top licenses by frequency — use exact data>

### License Risk Summary
- **Copyleft licenses detected:** N (list them)
- **Permissive licenses:** N
- **Unknown/missing licenses:** N
- **Action required:** Yes / No

### Supply Chain Observations
<Notable packages, outdated components, or dependency patterns from the SBOM data>

### Recommendations
- **License compliance:** <specific actions for copyleft packages>
- **Base image:** <only if SBOM data suggests an alternative>
""".strip()


def _build_trivy_prompt(question: str, image: str, scan_summary: str, want_sbom: bool) -> str:
    """Backwards-compatible shim — routes to the correct dedicated prompt."""
    if want_sbom:
        return _build_sbom_prompt(question, image, scan_summary)
    return _build_cve_prompt(question, image, scan_summary)


# GitOps context (ArgoCD/Flux/Helm)

_GENERIC_LOOKUP_RE = re.compile(
    r"^\s*(?:what\s+(?:is|are|does|do|about)|who\s+(?:is|are)|"
    r"tell\s+me\s+about|describe)\s+(.+?)\s*\??\s*$",
    re.IGNORECASE,
)

# A short, direct answer is still useful. Longer answers may be expanded when
# budget permits, but they must not be discarded solely for missing an
# editorial word-count target.
_GENERIC_MIN_DETAIL_WORDS = 16
_GENERIC_EXPANDED_DETAIL_WORDS = 60

_GENERIC_FALLBACK_PROFILES: Dict[str, str] = {}

# ComprehensiveKnowledge Base (structured, scalable)
_KNOWLEDGE_BASE: Dict[str, Dict] = {
    "sony": {
        "cat": "company",
        "full": "Sony Group Corporation",
        "desc": "Sony Group Corporation is a Japanese multinational conglomerate headquartered in Tokyo. It operates across electronics, gaming, entertainment, music, film, and financial services. Its major divisions include Sony Interactive Entertainment (PlayStation consoles and games), Sony Pictures Entertainment (film and television), Sony Music Group, Sony Semiconductor Solutions (image sensors), and Sony Electronics (TVs, cameras, audio, mobile). Sony is one of the world's largest entertainment and technology companies, known for the PlayStation gaming platform, Bravia TVs, Alpha cameras, and the Walkman brand. It is publicly traded on the Tokyo Stock Exchange and NYSE.",
    },
    "nokia": {
        "cat": "company",
        "full": "Nokia Corporation",
        "desc": "Nokia Corporation is a Finnish multinational telecommunications, technology, and consumer electronics company headquartered in Espoo, Finland. Once the world's largest mobile phone maker, Nokia today focuses on telecommunications infrastructure, network equipment, and technology licensing. Its main business areas include Mobile Networks, Network Infrastructure, Cloud and Network Services, and Nokia Technologies (patent licensing). Nokia supplies 5G and 4G network equipment to carriers worldwide and holds a large portfolio of essential patents. The company is publicly traded on the Helsinki Stock Exchange and NYSE.",
    },
    "apple": {
        "cat": "company",
        "full": "Apple Inc.",
        "desc": "Apple Inc. is an American multinational technology company headquartered in Cupertino, California. It designs, manufactures, and sells consumer electronics, software, and services. Major products include the iPhone, iPad, Mac, Apple Watch, AirPods, and Apple TV. Key services include the App Store, Apple Music, iCloud, Apple Pay, and Apple TV+. Apple is known for its integrated hardware-software ecosystem, premium design, and strong brand loyalty. It is one of the world's most valuable publicly traded companies, listed on NASDAQ.",
    },
    "google": {
        "cat": "company",
        "full": "Google LLC (Alphabet Inc.)",
        "desc": "Google LLC is an American multinational technology company and subsidiary of Alphabet Inc. It specializes in internet services, cloud computing, advertising, AI, and consumer electronics. Major products include Google Search, YouTube, Gmail, Google Maps, Google Cloud Platform (GCP), Android OS, Chrome browser, and Google Workspace. Google is the dominant search engine globally and a leader in artificial intelligence and machine learning. Alphabet is publicly traded on NASDAQ.",
    },
    "microsoft": {
        "cat": "company",
        "full": "Microsoft Corporation",
        "desc": "Microsoft Corporation is an American multinational technology company headquartered in Redmond, Washington. It develops, manufactures, licenses, and sells software, hardware, cloud services, and AI. Major products include Windows OS, Microsoft 365 (Office), Azure cloud platform, LinkedIn, GitHub, Xbox gaming, Teams, and Dynamics 365. Microsoft is a leader in enterprise software, cloud computing (Azure), and AI (Copilot, OpenAI partnership). It is one of the most valuable companies globally, traded on NASDAQ.",
    },
    "amazon": {
        "cat": "company",
        "full": "Amazon.com, Inc.",
        "desc": "Amazon.com, Inc. is an American multinational technology and e-commerce company headquartered in Seattle. It is the world's largest online retailer and a major cloud computing provider through Amazon Web Services (AWS). Key businesses include e-commerce, AWS (cloud infrastructure, AI services), Prime Video, Alexa (voice assistant), Kindle, Ring, and Whole Foods. AWS is the largest cloud provider globally, powering a significant portion of the internet's infrastructure. Amazon is traded on NASDAQ.",
    },
    "meta": {
        "cat": "company",
        "full": "Meta Platforms, Inc.",
        "desc": "Meta Platforms, Inc. (formerly Facebook, Inc.) is an American multinational technology company headquartered in Menlo Park, California. It owns and operates Facebook, Instagram, WhatsApp, Messenger, and is investing heavily in virtual/augmented reality through its Reality Labs division (Quest headsets, Horizon Worlds). Meta is the world's largest social media company by users and a major digital advertising platform. It is traded on NASDAQ.",
    },
    "tesla": {
        "cat": "company",
        "full": "Tesla, Inc.",
        "desc": "Tesla, Inc. is an American electric vehicle and clean energy company headquartered in Austin, Texas. It designs, manufactures, and sells electric vehicles (Model S, 3, X, Y, Cybertruck), energy storage systems (Powerwall, Megapack), and solar products. Tesla is the world's most valuable automaker and a leader in EV technology, autonomous driving (Autopilot/FSD), and battery technology. It is traded on NASDAQ.",
    },
    "netflix": {
        "cat": "company",
        "full": "Netflix, Inc.",
        "desc": "Netflix, Inc. is an American subscription streaming service and production company headquartered in Los Gatos, California. It offers a vast library of films, TV series, documentaries, and original content across multiple genres and languages. Netflix pioneered the subscription video-on-demand model and is the world's largest streaming entertainment service with over 200 million subscribers globally. It is traded on NASDAQ.",
    },
    "samsung": {
        "cat": "company",
        "full": "Samsung Electronics Co., Ltd.",
        "desc": "Samsung Electronics is a South Korean multinational electronics company and the flagship subsidiary of the Samsung Group. It is the world's largest manufacturer of smartphones, memory chips, and display panels. Key products include Galaxy smartphones, QLED/OLED TVs, semiconductors (DRAM, NAND flash, processors), home appliances, and enterprise solutions. Samsung is a leader in the global semiconductor and consumer electronics markets, traded on the Korea Exchange.",
    },
    "ibm": {
        "cat": "company",
        "full": "International Business Machines Corporation",
        "desc": "IBM (International Business Machines Corporation) is an American multinational technology company headquartered in Armonk, New York. It provides cloud computing, AI (Watson), quantum computing, enterprise software, consulting, and IT infrastructure services. IBM has a long history in mainframe computing and holds one of the largest patent portfolios in the world. Key offerings include Red Hat OpenShift, IBM Cloud, watsonx AI platform, and technology consulting. It is traded on NYSE.",
    },
    "oracle": {
        "cat": "company",
        "full": "Oracle Corporation",
        "desc": "Oracle Corporation is an American multinational computer technology company headquartered in Austin, Texas. It is one of the world's largest enterprise software companies, known for its database management systems (Oracle Database), cloud infrastructure (OCI), enterprise applications (ERP, HCM, CX via Oracle Fusion), and Java programming language stewardship. Oracle serves enterprises across finance, healthcare, retail, and government. It is traded on NYSE.",
    },
    "kubernetes": {
        "cat": "technology",
        "full": "Kubernetes (K8s)",
        "desc": "Kubernetes (often abbreviated K8s) is an open-source container orchestration platform originally developed by Google and now maintained by the Cloud Native Computing Foundation (CNCF). It automates the deployment, scaling, and management of containerized applications across clusters of machines. Key concepts include pods, services, deployments, namespaces, ConfigMaps, secrets, and ingress. Kubernetes supports declarative configuration, self-healing, horizontal scaling, service discovery, load balancing, and rolling updates. It is the de facto standard for container orchestration in cloud-native computing.",
    },
    "docker": {
        "cat": "technology",
        "full": "Docker",
        "desc": "Docker is an open-source platform for building, shipping, and running applications in containers. Containers package an application with its dependencies into a standardized unit that runs consistently across environments. Docker provides the Docker Engine (runtime), Docker Hub (public registry), Docker Compose (multi-container apps), and Docker Desktop (local development). Docker popularized containerization and is fundamental to modern DevOps and cloud-native development workflows.",
    },
    "python": {
        "cat": "technology",
        "full": "Python Programming Language",
        "desc": "Python is a high-level, general-purpose programming language created by Guido van Rossum and first released in 1991. It emphasizes code readability with significant indentation and supports multiple programming paradigms including procedural, object-oriented, and functional programming. Python is widely used in web development (Django, Flask), data science (pandas, NumPy), machine learning (TensorFlow, PyTorch, scikit-learn), automation, scripting, and scientific computing. It has a vast ecosystem of libraries and one of the largest developer communities worldwide.",
    },
    "java": {
        "cat": "technology",
        "full": "Java Programming Language",
        "desc": "Java is a high-level, class-based, object-oriented programming language designed to have as few implementation dependencies as possible. Originally developed by James Gosling at Sun Microsystems (now Oracle), Java follows the principle of 'write once, run anywhere' (WORA) via the Java Virtual Machine (JVM). It is widely used for enterprise applications, Android development, web services, big data processing (Hadoop, Spark), and backend systems. Java has a mature ecosystem with frameworks like Spring Boot, Jakarta EE, and extensive library support.",
    },
    "react": {
        "cat": "technology",
        "full": "React (JavaScript Library)",
        "desc": "React is an open-source JavaScript library for building user interfaces, created and maintained by Meta (Facebook). It uses a component-based architecture with a virtual DOM for efficient rendering. React supports declarative UI development, JSX syntax, hooks for state management, and a rich ecosystem including React Router, Redux, and Next.js. It is the most popular frontend library for building single-page applications and is used by major companies including Meta, Netflix, Airbnb, and many others.",
    },
    "aws": {
        "cat": "technology",
        "full": "Amazon Web Services",
        "desc": "Amazon Web Services (AWS) is the world's largest cloud computing platform, offered by Amazon. It provides over 200 fully featured services from data centers globally, including compute (EC2, Lambda), storage (S3, EBS), databases (RDS, DynamoDB), networking (VPC, CloudFront), AI/ML (SageMaker), containers (ECS, EKS), and serverless computing. AWS serves millions of customers including enterprises, startups, and government agencies. It holds the largest market share in cloud infrastructure services.",
    },
    "azure": {
        "cat": "technology",
        "full": "Microsoft Azure",
        "desc": "Microsoft Azure is a cloud computing platform and service from Microsoft. It offers compute, storage, databases, AI, IoT, DevOps, and networking services. Key services include Azure VMs, Azure Kubernetes Service (AKS), Azure Functions, Cosmos DB, Azure DevOps, and Azure OpenAI Service. Azure integrates deeply with Microsoft's enterprise ecosystem (Active Directory, Office 365, Windows Server) and is the second-largest cloud provider globally. It supports hybrid cloud scenarios via Azure Arc and Azure Stack.",
    },
    "gcp": {
        "cat": "technology",
        "full": "Google Cloud Platform",
        "desc": "Google Cloud Platform (GCP) is a suite of cloud computing services from Google. It provides compute (Compute Engine, GKE), storage (Cloud Storage), databases (BigQuery, Cloud SQL, Spanner), AI/ML (Vertex AI), networking, and developer tools. GCP is known for its strengths in data analytics (BigQuery), machine learning, Kubernetes (GKE), and global network infrastructure. It is the third-largest cloud provider and serves enterprises across all industries.",
    },
    "linux": {
        "cat": "technology",
        "full": "Linux Operating System",
        "desc": "Linux is a family of open-source Unix-like operating systems based on the Linux kernel, first released by Linus Torvalds in 1991. It is the most widely used server operating system, powering the majority of cloud infrastructure, supercomputers, embedded systems, and Android devices. Popular distributions include Ubuntu, Red Hat Enterprise Linux, Debian, CentOS, Fedora, and SUSE. Linux is fundamental to DevOps, cloud computing, and containerization workflows.",
    },
    "nginx": {
        "cat": "technology",
        "full": "NGINX",
        "desc": "NGINX is a high-performance open-source web server, reverse proxy, load balancer, and HTTP cache. Originally created by Igor Sysoev, it is known for its stability, low resource consumption, and ability to handle large numbers of concurrent connections. NGINX is used by many of the world's busiest websites and is a common ingress controller in Kubernetes environments. NGINX Plus is the commercial version with additional features like active health checks, session persistence, and advanced monitoring.",
    },
    "redis": {
        "cat": "technology",
        "full": "Redis",
        "desc": "Redis is an open-source, in-memory data structure store used as a database, cache, message broker, and streaming engine. It supports data structures like strings, hashes, lists, sets, sorted sets, bitmaps, and streams. Redis is known for sub-millisecond latency and is widely used for caching, session management, real-time analytics, pub/sub messaging, and rate limiting. Redis is commonly deployed in Kubernetes clusters and supports clustering and replication for high availability.",
    },
    "prometheus": {
        "cat": "technology",
        "full": "Prometheus Monitoring",
        "desc": "Prometheus is an open-source systems monitoring and alerting toolkit originally built at SoundCloud and now a CNCF graduated project. It features a multi-dimensional data model with time series identified by metric name and key-value pairs, PromQL query language, pull-based metric collection via HTTP, service discovery, and built-in alerting via Alertmanager. Prometheus is the de facto standard for monitoring Kubernetes clusters and cloud-native applications.",
    },
    "grafana": {
        "cat": "technology",
        "full": "Grafana",
        "desc": "Grafana is an open-source analytics and interactive visualization platform. It provides dashboards, charts, graphs, and alerts for time series data from sources like Prometheus, Elasticsearch, InfluxDB, Loki, and many others. Grafana is widely used in DevOps and SRE for monitoring infrastructure, applications, and business metrics. Grafana Labs also offers Grafana Cloud, Grafana Loki (logs), Grafana Tempo (traces), and Grafana Mimir (metrics).",
    },
    "terraform": {
        "cat": "technology",
        "full": "HashiCorp Terraform",
        "desc": "Terraform is an open-source infrastructure as code (IaC) tool created by HashiCorp. It allows users to define and provision infrastructure using a declarative configuration language called HCL (HashiCorp Configuration Language). Terraform supports multiple cloud providers (AWS, Azure, GCP) and services through providers/plugins. It manages infrastructure lifecycle through plan, apply, and destroy workflows, maintaining state to track resources. Terraform is widely used for cloud infrastructure automation and multi-cloud deployments.",
    },
    "ansible": {
        "cat": "technology",
        "full": "Red Hat Ansible",
        "desc": "Ansible is an open-source automation platform by Red Hat for configuration management, application deployment, task automation, and IT orchestration. It uses YAML-based playbooks, is agentless (connects via SSH/WinRM), and follows a push-based model. Ansible is used for server provisioning, application deployment, CI/CD pipelines, network automation, and cloud infrastructure management. Ansible Tower/AWX provides a web UI, REST API, and role-based access control.",
    },
    "helm": {
        "cat": "technology",
        "full": "Helm (Kubernetes Package Manager)",
        "desc": "Helm is the package manager for Kubernetes. It uses charts (packages of pre-configured Kubernetes resources) to define, install, and upgrade complex Kubernetes applications. Helm charts are reusable, versioned, and support templating with values files for customization. Helm simplifies application deployment, manages release lifecycle (install, upgrade, rollback, uninstall), and integrates with CI/CD pipelines. It is a CNCF graduated project and essential tooling in Kubernetes ecosystems.",
    },
    "istio": {
        "cat": "technology",
        "full": "Istio Service Mesh",
        "desc": "Istio is an open-source service mesh platform that provides traffic management, security, and observability for microservices. It uses Envoy proxy sidecars to intercept and manage service-to-service communication. Key features include mutual TLS (mTLS), traffic routing, circuit breaking, fault injection, retries, rate limiting, and distributed tracing. Istio is commonly deployed on Kubernetes and is a CNCF project.",
    },
    "argocd": {
        "cat": "technology",
        "full": "Argo CD",
        "desc": "Argo CD is a declarative, GitOps continuous delivery tool for Kubernetes. It automates the deployment of applications by syncing the desired state defined in Git repositories with the live state in Kubernetes clusters. Argo CD provides a web UI, CLI, and API for managing applications, supports multiple config management tools (Helm, Kustomize, plain YAML), and offers features like automated sync, health assessment, rollback, and multi-cluster support. It is a CNCF graduated project.",
    },
    "jenkins": {
        "cat": "technology",
        "full": "Jenkins CI/CD",
        "desc": "Jenkins is an open-source automation server widely used for continuous integration and continuous delivery (CI/CD). It supports building, deploying, and automating software projects through pipelines defined as code (Jenkinsfile). Jenkins has a vast plugin ecosystem (1800+ plugins) supporting integrations with virtually every tool in the software development lifecycle. It supports distributed builds, pipeline-as-code, and is deployed both on-premises and in cloud environments.",
    },
    "elasticsearch": {
        "cat": "technology",
        "full": "Elasticsearch",
        "desc": "Elasticsearch is a distributed, RESTful search and analytics engine built on Apache Lucene. It is the core component of the Elastic Stack (ELK: Elasticsearch, Logstash, Kibana). Elasticsearch provides near real-time full-text search, structured search, analytics, and log analysis. It is widely used for application search, log and event monitoring, security analytics, and business intelligence. Elasticsearch scales horizontally and supports multi-tenancy.",
    },
    "mongodb": {
        "cat": "technology",
        "full": "MongoDB",
        "desc": "MongoDB is a popular open-source NoSQL document database. It stores data in flexible, JSON-like BSON documents rather than traditional rows and columns. MongoDB supports rich queries, indexing, aggregation, replication, sharding, and transactions. It is widely used for web applications, content management, IoT, real-time analytics, and mobile applications. MongoDB Atlas is its managed cloud database service available on AWS, Azure, and GCP.",
    },
    "postgresql": {
        "cat": "technology",
        "full": "PostgreSQL",
        "desc": "PostgreSQL is a powerful, open-source object-relational database system with over 35 years of active development. It supports SQL compliance, ACID transactions, complex queries, JSON/JSONB, full-text search, geographic data (PostGIS), and extensibility. PostgreSQL is known for reliability, data integrity, and advanced features. It is widely used in web applications, data warehousing, geospatial applications, and as a backend for enterprise systems.",
    },
    "kafka": {
        "cat": "technology",
        "full": "Apache Kafka",
        "desc": "Apache Kafka is a distributed event streaming platform used for high-throughput, fault-tolerant, real-time data pipelines and streaming applications. Originally developed at LinkedIn, it handles trillions of events per day at many organizations. Kafka provides publish-subscribe messaging, stream processing (Kafka Streams, ksqlDB), connectors (Kafka Connect), and durable log storage. It is widely used for event-driven architectures, log aggregation, metrics collection, and real-time analytics.",
    },
    "git": {
        "cat": "technology",
        "full": "Git Version Control",
        "desc": "Git is a free and open-source distributed version control system designed to handle everything from small to very large projects with speed and efficiency. Created by Linus Torvalds in 2005, Git tracks changes in source code during software development. It supports branching, merging, rebasing, and distributed workflows. Git is the most widely used version control system and is the foundation for platforms like GitHub, GitLab, and Bitbucket.",
    },
    "github": {
        "cat": "company",
        "full": "GitHub (Microsoft)",
        "desc": "GitHub is a web-based platform for version control and collaboration using Git, owned by Microsoft. It hosts over 200 million repositories and is the world's largest source code host. GitHub provides features including pull requests, code review, issue tracking, GitHub Actions (CI/CD), GitHub Copilot (AI coding assistant), GitHub Pages, Packages, and Codespaces. It is used by millions of developers and organizations for open-source and private software development.",
    },
    "openai": {
        "cat": "company",
        "full": "OpenAI",
        "desc": "OpenAI is an American artificial intelligence research organization founded in 2015. It develops AI models and products including GPT (Generative Pre-trained Transformer) language models, ChatGPT, DALL-E (image generation), Whisper (speech recognition), and the OpenAI API platform. OpenAI is known for advancing large language models and making AI accessible through consumer products and developer APIs. It has a major partnership with Microsoft.",
    },
    "nvidia": {
        "cat": "company",
        "full": "NVIDIA Corporation",
        "desc": "NVIDIA Corporation is an American multinational technology company headquartered in Santa Clara, California. It designs GPUs (Graphics Processing Units) for gaming, professional visualization, data centers, and AI/ML workloads. NVIDIA is the dominant supplier of AI training and inference hardware (A100, H100, B200 GPUs), with its CUDA platform being the standard for GPU computing. Key products include GeForce (gaming), Quadro/RTX (professional), Tesla/A100/H100 (data center), and DRIVE (automotive). It is traded on NASDAQ.",
    },
    "intel": {
        "cat": "company",
        "full": "Intel Corporation",
        "desc": "Intel Corporation is an American multinational semiconductor company headquartered in Santa Clara, California. It is one of the world's largest chip manufacturers, known for x86 processors used in PCs, servers, and data centers. Major product lines include Core (consumer), Xeon (server), and emerging GPU products (Arc). Intel also manufactures chips through Intel Foundry Services and invests in AI accelerators, FPGA technology (Altera), and autonomous driving (Mobileye). It is traded on NASDAQ.",
    },
    "cisco": {
        "cat": "company",
        "full": "Cisco Systems, Inc.",
        "desc": "Cisco Systems, Inc. is an American multinational technology company headquartered in San Jose, California. It is the world's largest networking equipment company, providing routers, switches, firewalls, wireless access points, and software-defined networking solutions. Cisco also offers collaboration tools (Webex), security products, cloud infrastructure, and observability platforms (AppDynamics, ThousandEyes). It is fundamental to enterprise and internet infrastructure globally. Traded on NASDAQ.",
    },
    "vmware": {
        "cat": "company",
        "full": "VMware (Broadcom)",
        "desc": "VMware is a cloud computing and virtualization technology company, now a division of Broadcom. It is known for its hypervisor (ESXi), vSphere virtualization platform, vSAN storage, NSX networking, and Tanzu Kubernetes platform. VMware pioneered x86 server virtualization and is a leader in private cloud, hybrid cloud, and software-defined data center technologies. Its products are widely used in enterprise data centers worldwide.",
    },
    "salesforce": {
        "cat": "company",
        "full": "Salesforce, Inc.",
        "desc": "Salesforce, Inc. is an American cloud-based software company headquartered in San Francisco. It is the world's leading CRM (Customer Relationship Management) platform, providing sales, service, marketing, commerce, and analytics cloud applications. Key products include Sales Cloud, Service Cloud, Marketing Cloud, MuleSoft (integration), Tableau (analytics), Slack (collaboration), and Einstein AI. Salesforce pioneered the SaaS (Software as a Service) delivery model. Traded on NYSE.",
    },
    "spotify": {
        "cat": "company",
        "full": "Spotify Technology S.A.",
        "desc": "Spotify is a Swedish audio streaming and media service provider. It is the world's largest music streaming platform with hundreds of millions of users globally. Spotify offers on-demand streaming of music, podcasts, and audiobooks with both free (ad-supported) and premium subscription tiers. It uses sophisticated recommendation algorithms and personalized playlists. Spotify also operates a platform for podcast creators and is expanding into audiobooks and live audio. Traded on NYSE.",
    },
    "uber": {
        "cat": "company",
        "full": "Uber Technologies, Inc.",
        "desc": "Uber Technologies, Inc. is an American technology company offering ride-hailing, food delivery (Uber Eats), freight, and mobility services. Operating in thousands of cities worldwide, Uber connects riders with drivers through its mobile app platform. It also offers Uber for Business, Uber Health, and autonomous vehicle research. Uber is a major player in the gig economy and has significantly disrupted traditional transportation. Traded on NYSE.",
    },
    "airbnb": {
        "cat": "company",
        "full": "Airbnb, Inc.",
        "desc": "Airbnb, Inc. is an American company that operates an online marketplace for short-term and long-term lodging, primarily homestays, vacation rentals, and tourism activities. Founded in 2008, it connects hosts who have space to rent with travelers looking for accommodations. Airbnb operates in over 220 countries and has fundamentally changed the hospitality industry. It also offers Airbnb Experiences (activities) and Airbnb Luxe (luxury properties). Traded on NASDAQ.",
    },
    "twitter": {
        "cat": "company",
        "full": "X Corp (formerly Twitter)",
        "desc": "X (formerly Twitter) is a social media platform for real-time microblogging, news sharing, and public conversation. Acquired by Elon Musk in 2022 and rebranded as X in 2023, it allows users to post short messages (formerly tweets, now posts), share media, and engage with content from individuals, organizations, and public figures worldwide. It remains a major platform for news, politics, entertainment, and real-time event discussion.",
    },
    "slack": {
        "cat": "technology",
        "full": "Slack (Salesforce)",
        "desc": "Slack is a business communication platform owned by Salesforce that offers real-time messaging, file sharing, channels, integrations, and workflow automation. It supports organized conversations through channels (public and private), direct messages, threads, and huddles (audio/video). Slack integrates with thousands of third-party apps and services, and is widely used for team collaboration in software development, operations, and business teams.",
    },
    "devops": {
        "cat": "concept",
        "full": "DevOps",
        "desc": "DevOps is a set of practices, cultural philosophies, and tools that combines software development (Dev) and IT operations (Ops) to shorten the development lifecycle and deliver features, fixes, and updates frequently. Key practices include continuous integration/continuous delivery (CI/CD), infrastructure as code, monitoring, automated testing, microservices, and collaborative workflows. DevOps aims to improve collaboration between development and operations teams, increase deployment frequency, and achieve faster time to recovery.",
    },
    "sre": {
        "cat": "concept",
        "full": "Site Reliability Engineering",
        "desc": "Site Reliability Engineering (SRE) is a discipline that applies software engineering practices to infrastructure and operations problems. Originated at Google, SRE focuses on creating scalable and highly reliable software systems. Key concepts include SLIs (Service Level Indicators), SLOs (Service Level Objectives), SLAs (Service Level Agreements), error budgets, toil reduction, blameless postmortems, capacity planning, and incident response. SRE teams use automation, monitoring, and software engineering to manage production systems at scale.",
    },
    "microservices": {
        "cat": "concept",
        "full": "Microservices Architecture",
        "desc": "Microservices is an architectural approach where an application is built as a collection of small, independent, loosely coupled services. Each service handles a specific business function, can be developed, deployed, and scaled independently, and communicates via APIs (typically REST or gRPC). Benefits include independent deployability, technology diversity, fault isolation, and team autonomy. Challenges include distributed system complexity, service discovery, data consistency, and observability. Microservices are commonly deployed on container orchestration platforms like Kubernetes.",
    },
    "cicd": {
        "cat": "concept",
        "full": "CI/CD (Continuous Integration / Continuous Delivery)",
        "desc": "CI/CD stands for Continuous Integration and Continuous Delivery (or Continuous Deployment). CI is the practice of frequently merging code changes into a shared repository with automated building and testing. CD extends this to automatically deploy validated changes to staging or production environments. CI/CD pipelines automate the software release process, reducing manual effort, catching bugs early, and enabling faster, more reliable releases. Common tools include Jenkins, GitHub Actions, GitLab CI, ArgoCD, and CircleCI.",
    },
    "ai": {
        "cat": "concept",
        "full": "Artificial Intelligence",
        "desc": "Artificial Intelligence (AI) is the simulation of human intelligence processes by computer systems. It encompasses machine learning, deep learning, natural language processing, computer vision, robotics, and expert systems. Modern AI is largely driven by neural networks and large language models (LLMs). Applications include chatbots, autonomous vehicles, medical diagnosis, recommendation systems, image recognition, and automated decision-making. Major AI companies and platforms include OpenAI, Google DeepMind, Meta AI, NVIDIA, and various cloud AI services.",
    },
    "ml": {
        "cat": "concept",
        "full": "Machine Learning",
        "desc": "Machine Learning (ML) is a subset of artificial intelligence where systems learn patterns from data and improve their performance without being explicitly programmed. Major categories include supervised learning (classification, regression), unsupervised learning (clustering, dimensionality reduction), and reinforcement learning. Common algorithms include neural networks, decision trees, random forests, SVMs, and gradient boosting. ML frameworks include TensorFlow, PyTorch, scikit-learn, and XGBoost. Applications span recommendation systems, fraud detection, NLP, computer vision, and predictive analytics.",
    },
    "blockchain": {
        "cat": "concept",
        "full": "Blockchain Technology",
        "desc": "Blockchain is a distributed, immutable digital ledger technology that records transactions across a network of computers. Each block contains a cryptographic hash of the previous block, creating a tamper-resistant chain. Originally developed for Bitcoin, blockchain technology is now used for cryptocurrencies, smart contracts (Ethereum), supply chain tracking, digital identity, decentralized finance (DeFi), and NFTs. Key properties include decentralization, transparency, immutability, and consensus-based validation.",
    },
    "cloud computing": {
        "cat": "concept",
        "full": "Cloud Computing",
        "desc": "Cloud computing is the delivery of computing services (servers, storage, databases, networking, software, analytics, AI) over the internet ('the cloud') on a pay-as-you-go basis. Service models include IaaS (Infrastructure as a Service), PaaS (Platform as a Service), and SaaS (Software as a Service). Deployment models include public, private, hybrid, and multi-cloud. Major providers are AWS, Microsoft Azure, and Google Cloud Platform. Cloud computing enables scalability, flexibility, cost efficiency, and global reach for organizations of all sizes.",
    },
    "agile": {
        "cat": "concept",
        "full": "Agile Methodology",
        "desc": "Agile is an iterative approach to software development and project management that delivers work in small, frequent increments. Based on the Agile Manifesto (2001), it emphasizes individuals and interactions, working software, customer collaboration, and responding to change. Popular Agile frameworks include Scrum (sprints, daily standups), Kanban (visual workflow), SAFe (Scaled Agile), and XP (Extreme Programming). Agile practices include user stories, sprint planning, retrospectives, and continuous improvement.",
    },
    "api": {
        "cat": "concept",
        "full": "API (Application Programming Interface)",
        "desc": "An API (Application Programming Interface) is a set of protocols, tools, and definitions that allows different software applications to communicate with each other. APIs define how requests and responses should be structured. Common types include REST APIs (using HTTP/JSON), GraphQL, gRPC, WebSocket, and SOAP. APIs enable integration between services, microservices communication, third-party access to platform features, and are fundamental to modern software architecture. API management includes authentication, rate limiting, versioning, and documentation.",
    },
    "golang": {
        "cat": "technology",
        "full": "Go Programming Language",
        "desc": "Go (also called Golang) is a statically typed, compiled programming language designed at Google by Robert Griesemer, Rob Pike, and Ken Thompson. Released in 2009, Go emphasizes simplicity, efficiency, and built-in concurrency via goroutines and channels. It compiles to native machine code, has garbage collection, and a rich standard library. Go is widely used for cloud infrastructure (Docker, Kubernetes, Terraform are written in Go), microservices, APIs, CLI tools, and distributed systems.",
    },
    "javascript": {
        "cat": "technology",
        "full": "JavaScript",
        "desc": "JavaScript is a high-level, dynamic programming language and one of the core technologies of the World Wide Web alongside HTML and CSS. Originally created by Brendan Eich at Netscape in 1995, it runs in all modern web browsers and on servers via Node.js. JavaScript supports event-driven, functional, and object-oriented programming. It has a vast ecosystem including npm (package manager), React, Angular, Vue.js, Express, and thousands of libraries. JavaScript is the most widely used programming language in the world.",
    },
    "nodejs": {
        "cat": "technology",
        "full": "Node.js",
        "desc": "Node.js is an open-source, cross-platform JavaScript runtime environment that executes JavaScript code outside a web browser. Built on Chrome's V8 JavaScript engine, Node.js uses an event-driven, non-blocking I/O model that makes it lightweight and efficient. It is widely used for building scalable network applications, REST APIs, real-time applications (chat, streaming), microservices, and CLI tools. The npm ecosystem is the world's largest software registry.",
    },
    "typescript": {
        "cat": "technology",
        "full": "TypeScript",
        "desc": "TypeScript is a strongly typed programming language that builds on JavaScript, developed and maintained by Microsoft. It adds static type checking, interfaces, enums, generics, and other features to JavaScript while compiling to plain JavaScript. TypeScript improves code quality, IDE support, refactoring, and developer productivity for large-scale applications. It is widely adopted in frontend (Angular, React) and backend (NestJS, Deno) development.",
    },
    "mysql": {
        "cat": "technology",
        "full": "MySQL",
        "desc": "MySQL is an open-source relational database management system (RDBMS) owned by Oracle Corporation. It is one of the most popular databases in the world, known for reliability, ease of use, and performance. MySQL uses SQL for querying and supports ACID transactions, replication, clustering, and stored procedures. It is widely used in web applications (LAMP stack), e-commerce, content management systems (WordPress), and enterprise applications.",
    },
    "cpp": {
        "cat": "technology",
        "full": "C++ Programming Language",
        "desc": "C++ is a general-purpose programming language created by Bjarne Stroustrup as an extension of C. It supports procedural, object-oriented, and generic programming paradigms. C++ is known for performance, low-level memory manipulation, and zero-cost abstractions. It is widely used in systems programming, game engines (Unreal Engine), embedded systems, high-frequency trading, operating systems, browsers (Chrome), and performance-critical applications.",
    },
    "csharp": {
        "cat": "technology",
        "full": "C# Programming Language",
        "desc": "C# (C-sharp) is a modern, object-oriented programming language developed by Microsoft as part of the .NET platform. Designed by Anders Hejlsberg, it combines the power of C++ with the simplicity of Visual Basic. C# is used for Windows desktop applications, web applications (ASP.NET), game development (Unity), cloud services (Azure), and enterprise software. The .NET ecosystem includes .NET Core (cross-platform), Entity Framework, Blazor, and MAUI.",
    },
    "swift": {
        "cat": "technology",
        "full": "Swift Programming Language",
        "desc": "Swift is a powerful and intuitive programming language developed by Apple for iOS, iPadOS, macOS, watchOS, and tvOS app development. Released in 2014, Swift is designed to be safe, fast, and expressive. It replaces Objective-C as Apple's primary language and supports modern features like optionals, closures, generics, protocols, and async/await. Swift is open-source and also used for server-side development (Vapor framework).",
    },
    "rust lang": {
        "cat": "technology",
        "full": "Rust Programming Language",
        "desc": "Rust is a systems programming language focused on safety, speed, and concurrency. Developed by Mozilla Research and first released in 2015, Rust prevents memory safety bugs without garbage collection through its ownership system and borrow checker. It is used for systems programming, web assembly, CLI tools, embedded systems, and is increasingly adopted in operating systems (Linux kernel), browsers (Firefox), and cloud infrastructure. Rust has been voted the 'most loved' language in Stack Overflow surveys multiple years running.",
    },
    "observability": {
        "cat": "concept",
        "full": "Observability",
        "desc": "Observability is the ability to understand the internal state of a system by examining its external outputs. In software engineering, the three pillars of observability are metrics (Prometheus, Datadog), logs (Loki, Elasticsearch, Splunk), and traces (Jaeger, Tempo, Zipkin). Observability enables teams to detect, investigate, and resolve incidents faster. Modern observability platforms combine these signals with AI-driven anomaly detection, service maps, and automated root cause analysis. Key practices include structured logging, distributed tracing, SLI/SLO monitoring, and alerting.",
    },
    "container": {
        "cat": "concept",
        "full": "Containers",
        "desc": "Containers are lightweight, standalone, executable packages that include everything needed to run a piece of software: code, runtime, system tools, libraries, and settings. Unlike virtual machines, containers share the host OS kernel, making them faster to start and more resource-efficient. Docker is the most popular container runtime. Containers are fundamental to cloud-native development and are orchestrated at scale using Kubernetes. Container images are stored in registries like Docker Hub, AWS ECR, and Google Container Registry.",
    },
}

# Aliases for knowledge base lookup
_KB_ALIASES: Dict[str, str] = {
    "k8s": "kubernetes",
    "kube": "kubernetes",
    "k8": "kubernetes",
    "aws cloud": "aws",
    "amazon web services": "aws",
    "google cloud": "gcp",
    "google cloud platform": "gcp",
    "microsoft azure": "azure",
    "fb": "meta",
    "facebook": "meta",
    "instagram": "meta",
    "whatsapp": "meta",
    "x": "twitter",
    "x corp": "twitter",
    "postgres": "postgresql",
    "psql": "postgresql",
    "es": "elasticsearch",
    "elastic": "elasticsearch",
    "mongo": "mongodb",
    "argo cd": "argocd",
    "argo": "argocd",
    "ci cd": "cicd",
    "ci/cd": "cicd",
    "continuous integration": "cicd",
    "artificial intelligence": "ai",
    "machine learning": "ml",
    "deep learning": "ml",
    "site reliability engineering": "sre",
    "service mesh": "istio",
    "openshift": "kubernetes",
    "go": "golang",
    "go lang": "golang",
    "go language": "golang",
    "js": "javascript",
    "node js": "nodejs",
    "node.js": "nodejs",
    "ts": "typescript",
    "mysql db": "mysql",
    "my sql": "mysql",
    "k8s pod": "kubernetes",
    "k8s node": "kubernetes",
    "k8s cluster": "kubernetes",
    "chatgpt": "openai",
    "gpt": "openai",
    "gpt4": "openai",
    "gpt 4": "openai",
    "llm": "ai",
    "large language model": "ai",
    "llama": "ai",
    "loki": "grafana",
    "grafana loki": "grafana",
    "jaeger": "istio",
    "envoy": "istio",
    "flux": "argocd",
    "containerd": "docker",
    "podman": "docker",
    "digital ocean": "cloud computing",
    "digitalocean": "cloud computing",
    "heroku": "cloud computing",
    "vercel": "cloud computing",
    "rust": "rust lang",
    "rust language": "rust lang",
    "c++": "cpp",
    "cplusplus": "cpp",
    "c#": "csharp",
    "c sharp": "csharp",
    "dotnet": "csharp",
    ".net": "csharp",
    "swift language": "swift",
    "swift programming": "swift",
    "sql": "postgresql",
    "structured query language": "postgresql",
}


def _generic_profile_text(*aliases: str):
    def decorator(profile_func):
        text = profile_func()
        for alias in aliases:
            _GENERIC_FALLBACK_PROFILES[_normalize_generic_subject(alias)] = text
        return profile_func

    return decorator


def _normalize_generic_subject(text: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9]+", " ", (text or "").lower())).strip()


@_generic_profile_text("brillio", "brillio llc")
def _brillio_profile() -> str:
    return (
        "Brillio LLC is a digital technology consulting and services company that helps enterprises modernize "
        "software, data platforms, cloud environments, and customer-facing digital products. Its work commonly "
        "covers AI and analytics, data engineering, cloud modernization, product and platform engineering, "
        "automation, quality engineering, and digital experience design. It is usually relevant to large "
        "organizations that need engineering delivery plus consulting guidance.\n\n"
        "A customer would typically hire Brillio to accelerate a cloud migration, build a new digital channel, "
        "improve data quality, modernize legacy applications, or add AI-driven automation to a business process. "
        "In plain English, Brillio helps companies turn business goals into production-ready technology systems "
        "that support customers, employees, and operations."
    )


@_generic_profile_text(
    "bluecross",
    "blue cross",
    "blue cross blue shield",
    "bluecross blueshield",
    "blue cross and blue shield",
    "bcbs",
    "bcbsa",
)
def _blue_cross_profile() -> str:
    return (
        "Blue Cross usually refers to the Blue Cross Blue Shield family of health insurance organizations in the "
        "United States. The Blue Cross Blue Shield Association is a national association of independent, locally "
        "operated Blue Cross and Blue Shield companies that license the Blue Cross and Blue Shield names and "
        "serve members through regional health plans.\n\n"
        "In practical terms, people use Blue Cross or BCBS to mean a health insurance plan or insurer that offers "
        "medical coverage, provider networks, claims administration, member services, and employer or individual "
        "health plan options. The exact company, coverage, network, and benefits depend on the member's state, "
        "employer, and plan, so anything involving eligibility, claims, or benefits should be verified with the "
        "specific local Blue Cross Blue Shield plan."
    )


@_generic_profile_text("centene", "centene corporation")
def _centene_profile() -> str:
    return (
        "Centene Corporation is a U.S. healthcare enterprise focused on government-sponsored and subsidized "
        "health coverage. It works with state governments, members, healthcare providers, and communities to "
        "offer locally administered health plans and related care services.\n\n"
        "Its core lines of business include Medicaid, Medicare, and plans sold through the Health Insurance "
        "Marketplace. In practical terms, Centene and its locally branded subsidiaries coordinate member "
        "coverage, provider networks, claims, pharmacy and care-management services, and programs intended to "
        "improve access to healthcare. The exact plan name, eligibility rules, provider network, and benefits "
        "vary by state and product, so coverage questions should be verified with the applicable Centene health "
        "plan or current official plan documents."
    )


@_generic_profile_text("tcs", "tata consultancy services", "tata consultancy services limited")
def _tcs_profile() -> str:
    return (
        "TCS usually refers to Tata Consultancy Services, a large global IT services, consulting, and business "
        "solutions company that is part of the Tata Group. It helps enterprises plan, build, modernize, and run "
        "technology systems across areas such as application development, cloud, data and analytics, AI, "
        "cybersecurity, engineering services, business process services, and managed IT operations.\n\n"
        "Organizations commonly use TCS when they need a large delivery partner for digital transformation, "
        "enterprise platform implementation, application modernization, infrastructure operations, or industry "
        "technology programs. Its customers span sectors such as banking, retail, telecom, healthcare, "
        "manufacturing, insurance, and the public sector. In simple terms, TCS helps big organizations change and "
        "operate their technology at scale."
    )


@_generic_profile_text("fidelity", "fidelity investments")
def _fidelity_profile() -> str:
    return (
        "Fidelity can mean the general idea of faithfulness or accuracy, but in a business context it usually "
        "refers to Fidelity Investments, a major privately held financial services company. Fidelity provides "
        "brokerage accounts, mutual funds, ETFs, retirement accounts, workplace retirement plans, wealth "
        "management, financial planning, trading tools, custody and clearing services, and investment products "
        "for individuals, employers, advisors, and institutions.\n\n"
        "Someone would use Fidelity to invest, save for retirement, manage a portfolio, get financial advice, "
        "trade securities, or administer employee benefit plans. Its practical value is the combination of "
        "investment access, planning tools, retirement infrastructure, customer service, and scale. If the user "
        "meant fidelity as a concept instead of the company, it means how accurately or faithfully something "
        "matches an original, expected standard, or intended behavior."
    )


@_generic_profile_text(
    "dassault systems",
    "dassault systemes",
    "dassault syst\u00e8mes",
    "dassault",
)
def _dassault_systemes_profile() -> str:
    return (
        "Dassault Systemes, officially styled Dassault Syst\u00e8mes, is a French software company best known for "
        "3D design, engineering, simulation, product lifecycle management, and virtual twin software. Its "
        "3DEXPERIENCE platform connects teams, data, and processes across design, engineering, manufacturing, "
        "quality, and collaboration. Well-known products and brands in its portfolio include CATIA, SOLIDWORKS, "
        "ENOVIA, DELMIA, SIMULIA, BIOVIA, and related industry solutions.\n\n"
        "Companies use Dassault Systemes to design complex products, simulate performance before building "
        "physical prototypes, manage product data, coordinate engineering changes, and improve manufacturing "
        "planning. It is especially relevant in aerospace, automotive, industrial equipment, life sciences, "
        "consumer goods, construction, and advanced manufacturing. In plain English, it helps organizations "
        "create, test, and manage sophisticated products digitally before and after they reach the real world."
    )


@_generic_profile_text("sinitron", "sinitron technologies", "sinitron technologies private limited")
def _sinitron_profile() -> str:
    return (
        "Sinitron Technologies appears to refer to Sinitron Technologies Private Limited, a small, low-information "
        "technology company associated with Hyderabad, Telangana, India. Public directory and registry-style "
        "sources describe it around IT services or computer-related activities, but there is limited reliable "
        "public detail about active products, customers, leadership, market position, or current operations.\n\n"
        "The safest accurate summary is that Sinitron Technologies should be treated as a company that needs "
        "verification before business decisions. For hiring, vendor evaluation, or background checks, confirm the "
        "current legal status, official website or domain ownership, recent filings, client references, tax or "
        "corporate registry records, and active contacts. Without those checks, a confident description of its "
        "current services would risk inventing details."
    )


def _generic_subject(q: str) -> str:
    q_clean = (q or "").strip()
    q_for_match = re.sub(r"(?i)^\s*wat\b", "what", q_clean)
    m = _GENERIC_LOOKUP_RE.match(q_for_match)
    if not m:
        casual_do = re.match(r"(?i)^\s*(?:what|wat)\s+(.+?)\s+do\s*\??\s*$", q_clean)
        if casual_do:
            return casual_do.group(1).strip(" .?!")
        compact = q_clean.strip(" .?!")
        words = re.findall(r"[A-Za-z0-9][A-Za-z0-9&.'-]*", compact)
        if 1 <= len(words) <= 5 and not re.search(
            r"(?i)\b(how|why|when|where|which|can|should|could|would|do|does|is|are|explain)\b",
            compact,
        ):
            return compact
        return ""
    subject = m.group(1).strip(" .?!")
    subject = re.sub(r"^(?:a|an|the)\s+", "", subject, flags=re.IGNORECASE)
    subject = re.sub(r"\b(?:do|does|is|are)\s*$", "", subject, flags=re.IGNORECASE)
    return subject.strip(" .?!")


def _generic_profile_answer(q: str) -> str:
    subject = _generic_subject(q) or q
    key = _normalize_generic_subject(subject)
    if key in _GENERIC_FALLBACK_PROFILES:
        return _GENERIC_FALLBACK_PROFILES[key]

    simplified = re.sub(
        r"\b(?:llc|inc|corp|corporation|co|company|limited|ltd|private|pvt|plc|the)\b",
        " ",
        key,
    )
    simplified = re.sub(r"\s+", " ", simplified).strip()
    profile = _GENERIC_FALLBACK_PROFILES.get(simplified, "")
    if profile:
        return profile

    # Check comprehensive knowledge base
    kb_answer = _lookup_knowledge_base(subject)
    if kb_answer:
        return kb_answer

    return ""


def _lookup_knowledge_base(subject: str) -> str:
    """Look up subject in the comprehensive knowledge base."""
    guarded_definition = semantic_answer.lookup_definition(subject)
    if guarded_definition:
        return semantic_answer.render_definition_answer(subject)

    key = _normalize_generic_subject(subject)
    # Direct lookup
    if key in _KNOWLEDGE_BASE:
        entry = _KNOWLEDGE_BASE[key]
        return f"{entry['full']} — {entry['desc']}"
    # Alias lookup
    if key in _KB_ALIASES:
        canonical = _KB_ALIASES[key]
        if canonical in _KNOWLEDGE_BASE:
            entry = _KNOWLEDGE_BASE[canonical]
            return f"{entry['full']} — {entry['desc']}"
    # Fuzzy matching must be conservative: substring matching makes "Dockerfile"
    # resolve to "Docker", and similar parent-concept drift creates wrong answers.
    key_tokens = set(key.split())
    for kb_key, entry in _KNOWLEDGE_BASE.items():
        kb_tokens = set(kb_key.split())
        if key_tokens and kb_tokens and key_tokens == kb_tokens:
            return f"{entry['full']} — {entry['desc']}"
        # Check full name match
        full_norm = _normalize_generic_subject(entry.get("full", ""))
        full_tokens = set(full_norm.split())
        if key_tokens and full_tokens and key_tokens == full_tokens:
            return f"{entry['full']} — {entry['desc']}"
    return ""


def _generic_fallback_answer(q: str, reason: str = "") -> str:
    reason_lower = reason.lower()
    profile = _generic_profile_answer(q)
    if profile:
        return profile

    if "disabled" not in reason_lower and "too long" not in reason_lower and "input length" not in reason_lower:
        # Try RAG retrieval as secondary knowledge source
        rag_answer = _try_rag_for_generic(q)
        if rag_answer:
            return rag_answer

    subject = _generic_subject(q) or q.strip().rstrip("?").strip()
    if subject:
        subject = re.sub(r"\s+", " ", subject.strip())
        display_subject = subject if len(subject) <= 180 else subject[:177].rstrip() + "..."
        # Check if this looks like a Kubernetes/operational question misrouted as generic
        k8s_words = {
            "pod",
            "node",
            "cluster",
            "deploy",
            "deployment",
            "service",
            "namespace",
            "kubectl",
            "container",
            "pvc",
            "ingress",
            "helm",
            "kube",
            "k8s",
        }
        if "disabled" in reason_lower:
            answer = (
                f"**{display_subject.title()}**\n\n"
                f"I don't have a local curated answer for *{display_subject}*, and generic LLM answering is "
                f"disabled for this deployment. Set `GENERIC_LLM_ENABLED=true` or configure an approved "
                f"external LLM if you want the assistant to answer open-ended general questions.\n\n"
                f"For cluster operations, use **cluster health**, **node status**, or **analyze <resource-name>**."
            )
        elif "too long" in reason_lower or "input length" in reason_lower:
            answer = (
                "**Question Too Large For Fast Generic Answer**\n\n"
                "This looks like a general or off-domain question, but it is too large for the responsive "
                "generic-assistant path. Please ask a narrower question, split it into smaller parts, or enable "
                "an approved external/general LLM backend for long-form non-RCA prompts.\n\n"
                "For Kubernetes incidents, ask a focused operational question such as **cluster health**, "
                "**show failing pods**, or **analyze <pod-or-workload-name>**."
            )
        elif any(w in subject.lower().split() for w in k8s_words):
            answer = (
                f"**{display_subject.title()}**\n\n"
                f"For Kubernetes resource queries, try these specific commands:\n"
                f"- **cluster health** — full cluster status\n"
                f"- **analyze {display_subject}** — deep dive into this resource\n"
                f"- **node status** — node-level analysis\n"
                f"- **show failing pods** — list all problematic pods"
            )
        else:
            answer = (
                "**General Assistant Unavailable**\n\n"
                f"The configured general-knowledge model could not complete the question about "
                f"*{display_subject}*. Check `/api/llm/status`, confirm the configured model is installed, and "
                f"retry after the model is ready. An approved external LLM can also be enabled for broader "
                f"general knowledge.\n\n"
                "No answer was fabricated because the available local sources did not contain a verified result."
            )
    else:
        answer = (
            "I couldn't process that query right now. Here's what I can help with:\n\n"
            "**Cluster Operations:**\n"
            "- **cluster health** — instant cluster status\n"
            "- **analyze \\<pod-name\\>** — deep pod analysis\n"
            "- **node status** — node diagnostics\n\n"
            "**General Knowledge:**\n"
            "- *What is Kubernetes?* · *Tell me about Docker* · *Explain Prometheus*"
        )

    if _env_bool("GENERIC_FALLBACK_INCLUDE_DIAGNOSTICS", False) and reason:
        answer += f"\n\n_Debug: {reason}_"
    return answer


def _try_rag_for_generic(q: str) -> str:
    """Attempt to answer a generic question using RAG context."""
    try:
        if not rag_store.is_available():
            return ""
        hits = rag_store.retrieve(q, k=3)
        if not hits or hits[0].get("score", 0) < 0.35:
            return ""
        # Build answer from RAG context
        subject = _generic_subject(q) or q.strip().rstrip("?").strip()
        parts = [f"Based on indexed knowledge about **{subject.title()}**:\n"]
        for h in hits[:3]:
            title = h.get("title", "")
            text = h.get("text", "")[:500]
            if title:
                parts.append(f"**{title}**: {text}")
            else:
                parts.append(text)
        return "\n\n".join(parts)
    except Exception:
        return ""


def _clean_generic_response(text: str, q: str = "") -> str:
    original = text
    text = re.sub(r"(?is)<think>.*?</think>\s*", "", text).strip()
    for marker in ("\nAnswer:", "\nFinal answer:", "\nFinal:"):
        if marker in text:
            text = text.split(marker, 1)[1].strip()

    text = re.sub(r"(?is)^\s*i\s+remember\s+that\s+", "", text).strip()
    text = re.sub(r"(?is)^\s*i\s+(?:know|think|believe)\s+that\s+", "", text).strip()
    text = re.split(
        r"(?is)\n\s*\n\s*(?:the\s+most\s+accurate|the\s+concise\s+answer|"
        r"a\s+concise\s+answer|final\s+answer\s+would\s+be|in\s+short\b)",
        text,
        1,
    )[0].strip()

    subject = _generic_subject(q)
    if subject:
        subject_pat = re.escape(subject).replace(r"\ ", r"\s+")
        if not re.match(rf"(?is)^\s*(?:(?:a|an|the)\s+)?{subject_pat}\b", text):
            answer_patterns = (
                rf"(?is)\b({subject_pat}\s+(?:is|are|was|were|means|refers\s+to|"
                rf"provides|offers|helps|automates|enables|allows)\b.*)",
                rf"(?is)\b((?:a|an|the)\s+{subject_pat}\s+(?:is|are|means|"
                rf"refers\s+to)\b.*)",
            )
            for pattern in answer_patterns:
                m = re.search(pattern, text)
                if m:
                    text = m.group(1).strip()
                    break

    text = re.sub(
        r"(?im)^\s*(?:okay,?\s*)?(?:hmm,?\s*)?(?:the user|i need to|"
        r"i should|i would|i will|i can|let me|first,|second,|since they|"
        r"they probably|this seems|the question|need to answer).*$\n?",
        "",
        text,
    ).strip()

    return text


def _is_bad_generic_response(cleaned: str, raw: str = "", q: str = "") -> bool:
    probe = (cleaned or raw or "").strip()
    if not probe:
        return True

    semantic_ok, _semantic_reason = semantic_answer.validate_definition_answer(q, probe)
    if not semantic_ok:
        return True

    probe_head = probe[:700]
    raw_head = (raw or "")[:1000]
    if re.search(
        r"(?i)\b("
        r"the user|i need to|i should|i would|i will|let me|thinking process|"
        r"instructions|the question is|check if|clearly about|company name|"
        r"kubernetes component|not kubernetes|the most accurate|"
        r"concise answer would be|final answer would be"
        r")\b",
        probe_head,
    ):
        return True

    if raw and re.search(
        r"(?i)\b("
        r"the most accurate|concise answer would be|final answer would be|"
        r"as an answer|the answer would be"
        r")\b",
        raw_head,
    ):
        return True

    if re.match(r"(?i)^\s*i\b", probe):
        return True

    subject = _generic_subject(q)
    if subject:
        subject_tokens = [
            t
            for t in re.findall(r"[a-z0-9]+", subject.lower())
            if t not in {"llc", "inc", "corp", "corporation", "company", "the"}
        ]
        important = subject_tokens[:1]
        if important and important[0] not in probe.lower():
            return True

    words = re.findall(r"\w+", probe)
    if len(words) <= 12 and not re.search(r"[.!?)]\s*$", probe):
        return True

    if probe.count('"') % 2 == 1:
        return True

    return False


def _is_company_or_business_question(q: str) -> bool:
    q_norm = " " + re.sub(r"[^a-z0-9\s]", " ", q.lower()) + " "
    q_norm = re.sub(r"\s+", " ", q_norm)
    subject = " " + re.sub(r"[^a-z0-9\s]", " ", _generic_subject(q).lower()) + " "
    subject = re.sub(r"\s+", " ", subject)
    company_terms = (
        r"\b(?:llc|inc|corp|corporation|company|business|firm|services|"
        r"systems|systemes|technologies|technology|consultancy|consulting|"
        r"investments|limited|ltd|private|pvt)\b"
    )
    return bool(re.search(company_terms, q_norm) or re.search(company_terms, subject))


def _wants_generic_detail(q: str) -> bool:
    return bool((q or "").strip())


def _generic_detail_instruction(q: str) -> str:
    base = (
        "Write a useful answer in one or two compact paragraphs, roughly 60 to "
        "120 words total, unless the user explicitly asks for a different length. "
    )
    if _is_company_or_business_question(q):
        return (
            base + "Cover what it is, what it does, major service areas, the types "
            "of customers it serves, and why someone would hire or use it. "
        )
    return (
        base + "Define the topic clearly, explain the main idea in plain English, "
        "include important context or examples, and mention why it matters. "
    )


def _needs_more_generic_detail(cleaned: str, q: str) -> bool:
    if not _wants_generic_detail(q):
        return False
    return len(re.findall(r"\w+", cleaned or "")) < _GENERIC_MIN_DETAIL_WORDS


def _needs_generic_expansion(cleaned: str, q: str) -> bool:
    if not _wants_generic_detail(q):
        return False
    return len(re.findall(r"\w+", cleaned or "")) < _GENERIC_EXPANDED_DETAIL_WORDS


def generic_prompt(q: str) -> str:
    detail_instruction = _generic_detail_instruction(q)
    return (
        "/no_think\n"
        "You are a helpful general-purpose assistant in an SRE console. "
        "For normal business, company, technology, or general-knowledge questions, "
        "answer directly from general knowledge. Do not reinterpret company names "
        "or general questions as Kubernetes components unless the user explicitly "
        "asks about Kubernetes. Do not reveal reasoning or say what you are thinking. "
        "Answer the exact subject asked about, not a broader parent concept. "
        "If the user asks 'What is X?', the first sentence must directly define X "
        "using 'X is' or 'A/An X is'. If the user asks what a Dockerfile is, "
        "define Dockerfile first; do not answer by defining Docker. "
        "If you are not sure, say so briefly. "
        "If the question asks about pods, nodes, cluster health, logs, metrics, "
        "or RCA, say to ask it as an operational question.\n"
        "Write only the final answer. Do not explain how you decided. "
        f"{detail_instruction}"
        "Do not use bullets or numbered lists unless the user explicitly asks "
        "for a list. "
        "Do not start with first-person phrases such as 'I should', 'I remember', "
        "'I think', or 'Let me'. Start directly with the answer subject.\n"
        f"Question: {q}\n"
        "Answer:"
    )


def generic_repair_prompt(q: str, bad_text: str) -> str:
    bad_text = re.sub(r"\s+", " ", (bad_text or "").strip())[:900]
    detail_instruction = _generic_detail_instruction(q)
    return (
        "/no_think\n"
        "Rewrite the draft below into a clean final answer. "
        "Use only final-answer prose. Do not mention reasoning, instructions, "
        "Kubernetes routing, uncertainty checks, or the draft itself. "
        "Answer the exact subject asked about, not a broader parent concept. "
        "If the user asks 'What is X?', the first sentence must directly define X "
        "using 'X is' or 'A/An X is'. "
        f"{detail_instruction}"
        "Do not use bullets or numbered lists unless the user explicitly asks "
        "for a list. Start directly with the answer subject.\n"
        f"Question: {q}\n"
        f"Draft to clean: {bad_text}\n"
        "Final answer:"
    )


def generic_expand_prompt(q: str, current_answer: str) -> str:
    current_answer = re.sub(r"\s+", " ", (current_answer or "").strip())[:1200]
    detail_instruction = _generic_detail_instruction(q)
    return (
        "/no_think\n"
        "Expand the current answer into a fuller final answer. Use only "
        "final-answer prose. Keep the facts consistent with the current answer "
        "and add useful general context. Keep the requested subject as the first "
        "sentence subject; do not shift to a parent concept. "
        f"{detail_instruction}"
        "Do not mention reasoning, instructions, Kubernetes routing, or the "
        "current answer. Do not use bullets or numbered lists unless the user "
        "explicitly asks for a list. Start directly with the answer subject.\n"
        f"Question: {q}\n"
        f"Current answer: {current_answer}\n"
        "Expanded final answer:"
    )


def _generic_profile_or_fallback(q: str, reason: str = "") -> str:
    """Return a profile/kb answer or a graceful generic fallback."""

    profile = _generic_profile_answer(q)

    if profile:
        return profile

    definition = semantic_answer.render_definition_answer(q)

    if definition:
        return definition

    return _generic_fallback_answer(q, reason)


def answer_generic_fast(q: str) -> str:
    """Return a deterministic local answer for known generic questions.

    This helper never calls an LLM, never scans the cluster, and never performs
    network I/O. It is safe to use on request hot paths before dispatching to
    the heavier RCA/LLM pipeline.
    """

    profile = _generic_profile_answer(q)
    if profile:
        cleaned = _clean_generic_response(profile, q)
        return cleaned or profile

    definition = semantic_answer.render_definition_answer(q)
    if definition:
        return definition

    return ""


def answer_generic_offline(q: str, reason: str = "") -> str:
    """Return a local generic fallback without calling the LLM."""

    return _generic_profile_or_fallback(q, reason)


def answer_generic(q: str, chat_context: str = "") -> str:
    """Answer non-operational/general questions without collecting cluster data.



    Resolution order:

    1. Deterministic local profile/definition when available

    2. Bounded LLM call if enabled for unknown generic questions

    3. Profile / knowledge base fallback when the LLM fails or is unsatisfactory

    4. Graceful generic fallback

    """

    if _env_bool("GENERIC_PROFILE_FAST_PATH", True):
        fast_answer = answer_generic_fast(q)
        if fast_answer:
            return fast_answer

    max_input_chars = _env_int(
        "GENERIC_LLM_MAX_INPUT_CHARS",
        _GENERIC_LLM_MAX_INPUT_CHARS_DEFAULT,
        minimum=400,
    )
    if len(q or "") > max_input_chars:
        return answer_generic_offline(q, f"generic input length too long: {len(q or '')} > {max_input_chars}")

    if not _env_bool("GENERIC_LLM_ENABLED", True):
        return answer_generic_offline(q, "generic LLM disabled")

    # Gather optional RAG context for LLM enrichment.

    rag_context = ""

    try:
        if rag_store.is_available():
            hits = rag_store.retrieve(q, k=3)

            if hits and hits[0].get("score", 0) >= 0.30:
                rag_context = rag_store.format_rag_context(hits)

    except Exception:
        pass

    budget_seconds = _env_int("GENERIC_LLM_BUDGET_SECONDS", 120, minimum=3, maximum=180)
    deadline = _time.time() + budget_seconds

    def _remaining_budget(default: int) -> int:
        return max(1, min(default, int(deadline - _time.time())))

    num_predict = _env_int("GENERIC_LLM_NUM_PREDICT", 256, minimum=32, maximum=2048)

    num_ctx = _env_int("GENERIC_LLM_NUM_CTX", 1536, minimum=256, maximum=8192)

    read_timeout = _remaining_budget(_env_int("GENERIC_LLM_READ_TIMEOUT", 90, minimum=1, maximum=180))

    queue_timeout = _remaining_budget(_env_int("GENERIC_LLM_QUEUE_TIMEOUT", 15, minimum=1, maximum=60))

    temperature = float(os.environ.get("GENERIC_LLM_TEMPERATURE", "0.2"))

    max_attempts = min(_env_int("GENERIC_LLM_RETRIES", 1, minimum=1, maximum=3), 1 if budget_seconds <= 30 else 3)

    prompt = generic_prompt(q)

    if chat_context:
        prompt = prompt.replace("Question:", chat_context + chr(10) + chr(10) + "Question:")

    if rag_context:
        prompt = prompt.replace("Answer:", chr(10) + rag_context + chr(10) + chr(10) + "Answer:")

    result = call_llm(
        prompt,
        model=os.environ.get("GENERIC_OLLAMA_MODEL", MODEL),
        num_predict=num_predict,
        num_ctx=num_ctx,
        read_timeout=read_timeout,
        queue_timeout=queue_timeout,
        temperature=temperature,
        max_attempts=max_attempts,
        task_type="generic",
    )

    if result.startswith("ERROR:"):
        return _generic_profile_or_fallback(q, result)

    cleaned = _clean_generic_response(result, q)

    semantic_ok, semantic_reason = semantic_answer.validate_definition_answer(q, cleaned)

    # If the LLM answer is unusable, too short, or needs expansion and we have a

    # known profile for this subject, return the profile instead of chaining more

    # LLM calls. For generic questions with no profile we still repair/expand.

    profile = _generic_profile_answer(q)

    if profile and (
        (not semantic_ok)
        or _is_bad_generic_response(cleaned, result, q)
        or _needs_more_generic_detail(cleaned, q)
        or _needs_generic_expansion(cleaned, q)
    ):
        cleaned_profile = _clean_generic_response(profile, q)

        if cleaned_profile and not _is_bad_generic_response(cleaned_profile, profile, q):
            return cleaned_profile

    needs_repair = (not semantic_ok) or _is_bad_generic_response(cleaned, result, q) or _needs_more_generic_detail(cleaned, q)
    if needs_repair and (
        not _env_bool("GENERIC_LLM_REPAIR_ENABLED", False) or _remaining_budget(read_timeout) < 4
    ):
        return _generic_profile_or_fallback(q, result)

    if needs_repair:
        repair_input = result

        if not semantic_ok and semantic_reason:
            repair_input = result + chr(10) + chr(10) + "Semantic validation issue: " + semantic_reason

        repaired = call_llm(
            generic_repair_prompt(q, repair_input),
            model=os.environ.get("GENERIC_OLLAMA_MODEL", MODEL),
            num_predict=num_predict,
            num_ctx=num_ctx,
            read_timeout=_remaining_budget(read_timeout),
            queue_timeout=_remaining_budget(queue_timeout),
            temperature=0.0,
            max_attempts=1,
            task_type="generic",
        )

        if repaired.startswith("ERROR:"):
            return _generic_profile_or_fallback(q, repaired)

        cleaned = _clean_generic_response(repaired, q)

        repaired_semantic_ok, _ = semantic_answer.validate_definition_answer(q, cleaned)

        if (not repaired_semantic_ok) or _is_bad_generic_response(cleaned, repaired, q):
            return _generic_profile_or_fallback(q, repaired)

    if cleaned and not _needs_generic_expansion(cleaned, q):
        return cleaned

    if _needs_generic_expansion(cleaned, q):
        if not _env_bool("GENERIC_LLM_REPAIR_ENABLED", False) or _remaining_budget(read_timeout) < 4:
            return cleaned if cleaned and len(cleaned) > 30 else _generic_profile_or_fallback(q, result)
        expanded = call_llm(
            generic_expand_prompt(q, cleaned),
            model=os.environ.get("GENERIC_OLLAMA_MODEL", MODEL),
            num_predict=max(num_predict, 512),
            num_ctx=max(num_ctx, 2048),
            read_timeout=_remaining_budget(read_timeout),
            queue_timeout=_remaining_budget(queue_timeout),
            temperature=0.0,
            max_attempts=1,
            task_type="generic",
        )

        if not expanded.startswith("ERROR:"):
            expanded_cleaned = _clean_generic_response(expanded, q)

            if (
                not _is_bad_generic_response(expanded_cleaned, expanded, q)
                and semantic_answer.validate_definition_answer(q, expanded_cleaned)[0]
                and len((expanded_cleaned or "").split()) > len((cleaned or "").split())
            ):
                cleaned = expanded_cleaned

    return cleaned if cleaned and len(cleaned) > 30 else _generic_profile_or_fallback(q, result)


def _collect_gitops_context(scan_data: Dict) -> Dict:
    """Collect GitOps signals from both cluster scan (CRD detection) and
    the background gitops_reconcile analysis. Returns a dict for prompt injection.
    This runs automatically during cluster health — no user action needed."""

    ctx = {
        "argocd_detected": False,
        "flux_detected": False,
        "helm_detected": False,
        "argocd_apps": "",
        "flux_resources": "",
        "helm_releases": "",
        "reconcile_summary": "",
        "out_of_sync_apps": [],
        "failed_applies": [],
        "shadow_deployments": 0,
    }

    # Source 1: kubectl CRD auto-detection from cluster scan
    gitops_raw = scan_data.get("gitops", {})
    if isinstance(gitops_raw, dict):
        ctx["argocd_detected"] = gitops_raw.get("argocd_detected", False)
        ctx["flux_detected"] = gitops_raw.get("flux_detected", False)
        ctx["helm_detected"] = gitops_raw.get("helm_detected", False)
        ctx["argocd_apps"] = gitops_raw.get("argocd_apps_raw", "")
        ctx["flux_resources"] = (
            gitops_raw.get("flux_kustomizations_raw", "") + "\n" + gitops_raw.get("flux_helmreleases_raw", "")
        ).strip()
        ctx["helm_releases"] = gitops_raw.get("helm_releases_raw", "")

    # Source 2: Background gitops_reconcile analysis (richer data)
    try:
        reconcile_data = gitops_reconcile.get_last_analysis()
        if reconcile_data:
            ctx["reconcile_summary"] = gitops_reconcile.build_llm_summary()

            # Extract actionable signals
            argo = reconcile_data.get("argocd", {})
            if argo.get("total", 0) > 0:
                ctx["argocd_detected"] = True
                for app in argo.get("apps", []):
                    if app.get("sync_status") == "OutOfSync" or app.get("health_status") == "Degraded":
                        ctx["out_of_sync_apps"].append(
                            {
                                "name": app.get("name", ""),
                                "namespace": app.get("dest_namespace", app.get("namespace", "")),
                                "sync": app.get("sync_status", ""),
                                "health": app.get("health_status", ""),
                            }
                        )

            flux = reconcile_data.get("flux", {})
            if flux.get("total", 0) > 0:
                ctx["flux_detected"] = True

            helm = reconcile_data.get("helm", {})
            if helm.get("total", 0) > 0:
                ctx["helm_detected"] = True

            ctx["failed_applies"] = reconcile_data.get("failed_applies", [])[:10]
            ctx["shadow_deployments"] = reconcile_data.get("shadow_count", 0)
    except Exception:
        pass

    # Source 3: ArgoCD API client (if ARGOCD_URL is set)
    if not ctx["argocd_detected"]:
        try:
            argo_status = argocd_client.get_status()
            if argo_status.get("available"):
                ctx["argocd_detected"] = True
                apps = argocd_client.list_applications()
                if apps:
                    ctx["argocd_apps"] = "\n".join(
                        f"  {a['name']} ns={a.get('namespace', '')} health={a.get('health', '')} sync={a.get('sync_status', '')}"
                        for a in apps[:20]
                    )
                    for a in apps:
                        if a.get("sync_status") == "OutOfSync" or a.get("health") == "Degraded":
                            ctx["out_of_sync_apps"].append(
                                {
                                    "name": a.get("name", ""),
                                    "namespace": a.get("namespace", ""),
                                    "sync": a.get("sync_status", ""),
                                    "health": a.get("health", ""),
                                }
                            )
        except Exception:
            pass

    # Only return if at least one tool was detected
    if not any([ctx["argocd_detected"], ctx["flux_detected"], ctx["helm_detected"]]):
        return {}

    return ctx


# --- Main entry point ---


def analyze(user_input: str, *, persist: bool = True) -> str:
    """Main entry point — wraps _analyze_impl with conversation memory persistence."""
    result = _analyze_impl(user_input)
    if persist:
        remember_turn(user_input, result)
    return result


def is_failed_answer(result: str) -> bool:
    """Failures may be retried, so keep them out of both memory and replay."""
    return result.startswith(("ERROR:", "**General Assistant Unavailable**"))


def remember_turn(user_input: str, result: str) -> None:
    """Record a completed turn only when the caller supplied a verified owner."""
    if not current_owner() or is_failed_answer(result):
        return
    try:
        _intent_label = detect_intent(user_input).get("primary", "generic")
        ChatHistory.get().add(
            question=user_input,
            intent=_intent_label,
            response=result,
        )
    except Exception:
        pass


def _analyze_impl(user_input: str) -> str:
    intent_meta = detect_intent(user_input)
    intent = route_intent(intent_meta)

    # Extract main question and context for multi-line inputs
    main_question = intent_meta.get("original_input", user_input)
    if intent_meta.get("context_block"):
        # For multi-line inputs, use the full input as the question
        # but the extracted main question for routing
        question_for_prompt = main_question
    else:
        question_for_prompt = main_question

    # Conversationmemory: inject previous turns for follow-up support
    _chat_context = ""
    try:
        _chat_context = ChatHistory.get().build_context_block(n=4) if current_owner() else ""
    except Exception:
        pass

    if intent == "greeting":
        ql = main_question.lower().strip().rstrip("?!.")
        if any(ql.startswith(p) for p in ("how are you", "how r u", "how do you do")):
            return (
                "I'm running well — ready to help with your Kubernetes cluster!\n\n"
                "**Quick commands you can try:**\n"
                "- **cluster health** — instant cluster status\n"
                "- **analyze \\<pod-name\\>** — deep dive into a pod\n"
                "- **node status** — node-level analysis\n"
                "- **llm status** — check if the AI model is available\n\n"
                "Or ask me anything — general knowledge, troubleshooting, or operations."
            )
        if any(w in ql for w in ("thank", "thanks")):
            return "You're welcome! Let me know if you need anything else with your cluster."
        if any(w in ql for w in ("bye", "goodbye", "good night")):
            return "Goodbye! Your cluster is being monitored. I'll be here when you need me."
        if any(ql.startswith(p) for p in ("who are you", "what are you", "what can you do")):
            return (
                "I'm the **K8s AI SRE Assistant** — an AI-powered Kubernetes operations platform.\n\n"
                "I can help with:\n"
                "- **Cluster health & RCA** — root cause analysis, 5-Whys, causal chains\n"
                "- **Pod/Node diagnostics** — CrashLoopBackOff, OOM, scheduling issues\n"
                "- **Observability** — Loki, Elasticsearch, Splunk log search\n"
                "- **Security** — Trivy CVE scans, RBAC analysis, network policies\n"
                "- **FinOps** — cost analysis, capacity forecasting\n"
                "- **General knowledge** — ask me about any technology or concept\n\n"
                "Try: **cluster health** or **analyze \\<pod-name\\>**"
            )
        return (
            "**K8s AI SRE Assistant** ready.\n\n"
            "**Quick commands:**\n"
            "- **cluster health** — instant cluster status\n"
            "- **node status** — node-level analysis\n"
            "- **analyze \\<pod-name\\>** — deep dive into a pod\n"
            "- **synthetic status** — uptime / SLO dashboard\n"
            "- **trace \\<service\\>** — distributed trace analysis\n"
            "- **cost analysis** — FinOps per namespace\n"
            "- **anomaly detection** — ML anomaly status\n\n"
            "Or ask me any general question!"
        )

    # ---- Synthetic monitoring ----
    if intent == "synthetic":
        q_lower = question_for_prompt.lower()
        probes = synthetic_monitor.list_probes()
        if not probes:
            return (
                "No synthetic probes configured.\n"
                "Add a probe via CLI: synthetic add <name> <url>\n"
                "Or via API: POST /api/synthetic/probes"
            )
        summary = synthetic_monitor.build_synthetic_summary()
        if any(w in q_lower for w in ("slo", "error budget", "availability", "uptime")):
            slo_blocks = []
            for p in probes:
                slo = synthetic_monitor.compute_slo(p["id"], window_hours=24)
                slo_blocks.append(
                    f"  {p['name']}: avail={slo.get('availability_pct', 'N/A')}%  "
                    f"SLO={slo.get('slo_target_pct', 'N/A')}%  "
                    f"{'BREACH' if slo.get('budget_exhausted') else 'OK'}  "
                    f"budget={slo.get('error_budget_min', 'N/A')}min remaining"
                )
            summary += "\n\nSLO Detail (24h):\n" + "\n".join(slo_blocks)
        return _call_llm_or_summary(
            _enrich_prompt(question_for_prompt, _build_synthetic_prompt(question_for_prompt, summary)),
            summary,
            "Synthetic Monitoring",
        )

    # ---- Loki log analytics ----
    if intent == "loki":
        if not loki_client.is_available():
            return (
                "Loki is not configured.\nSet LOKI_URL environment variable, e.g.:\n"
                "  export LOKI_URL=http://loki.monitoring:3100"
            )
        ns = intent_meta.get("loki_ns")
        pod = intent_meta.get("loki_pod")
        hours = 1
        for h in (24, 12, 6, 3, 2):
            if str(h) in question_for_prompt:
                hours = h
                break
        if pod and ns:
            lines = loki_client.query_pod_logs(ns, pod, hours=hours, limit=200)
            summary = loki_client.build_loki_summary(lines, label=f"{ns}/{pod} last {hours}h")
        elif ns:
            lines = loki_client.query_namespace_errors(ns, hours=hours, limit=300)
            summary = loki_client.build_loki_summary(lines, label=f"{ns} errors last {hours}h")
        else:
            lines = loki_client.query_cluster_errors(hours=hours, limit=300)
            summary = loki_client.build_loki_summary(lines, label=f"cluster errors last {hours}h")
        if not lines:
            return f"No log entries found in Loki for the requested scope (last {hours}h)."
        return _call_llm_or_summary(
            _enrich_prompt(question_for_prompt, _build_loki_prompt(question_for_prompt, summary)), summary, "Loki Log"
        )

    # ---- Elasticsearch log analytics ----
    if intent == "elastic":
        if not elastic_client.is_available():
            return (
                "Elasticsearch is not configured.\nSet the ELASTIC_URL environment variable, e.g.:\n"
                "  export ELASTIC_URL=https://elasticsearch:9200\n"
                "Optional: ELASTIC_USER, ELASTIC_PASS or ELASTIC_API_KEY, ELASTIC_INDEX"
            )
        ns = intent_meta.get("log_ns")
        pod = intent_meta.get("log_pod")
        hours = 1
        for h in (24, 12, 6, 3, 2):
            if str(h) in question_for_prompt:
                hours = h
                break
        if pod and ns:
            lines = elastic_client.query_pod_logs(ns, pod, hours=hours, limit=200)
            summary = elastic_client.build_elastic_summary(lines, label=f"{ns}/{pod} last {hours}h")
        elif ns:
            lines = elastic_client.query_namespace_errors(ns, hours=hours, limit=300)
            summary = elastic_client.build_elastic_summary(lines, label=f"{ns} errors last {hours}h")
        else:
            lines = elastic_client.search_logs(question_for_prompt, hours=hours, limit=200)
            summary = elastic_client.build_elastic_summary(lines, label=f"search last {hours}h")
        if not lines:
            return f"No log entries found in Elasticsearch for the requested scope (last {hours}h)."
        return _call_llm_or_summary(
            _enrich_prompt(question_for_prompt, _build_loki_prompt(question_for_prompt, summary)),
            summary,
            "Elasticsearch Log",
        )

    # ---- Splunk log analytics ----
    if intent == "splunk":
        if not splunk_client.is_available():
            return (
                "Splunk is not configured.\nSet the SPLUNK_URL environment variable, e.g.:\n"
                "  export SPLUNK_URL=https://splunk:8089\n"
                "Optional: SPLUNK_TOKEN (preferred) or SPLUNK_USER/SPLUNK_PASS, SPLUNK_INDEX"
            )
        ns = intent_meta.get("log_ns")
        pod = intent_meta.get("log_pod")
        hours = 1
        for h in (24, 12, 6, 3, 2):
            if str(h) in question_for_prompt:
                hours = h
                break
        if pod and ns:
            lines = splunk_client.query_pod_logs(ns, pod, hours=hours, limit=200)
            summary = splunk_client.build_splunk_summary(lines, label=f"{ns}/{pod} last {hours}h")
        elif ns:
            lines = splunk_client.query_namespace_errors(ns, hours=hours, limit=300)
            summary = splunk_client.build_splunk_summary(lines, label=f"{ns} errors last {hours}h")
        else:
            lines = splunk_client.search_logs(question_for_prompt, hours=hours, limit=200)
            summary = splunk_client.build_splunk_summary(lines, label=f"search last {hours}h")
        if not lines:
            return f"No log entries found in Splunk for the requested scope (last {hours}h)."
        return _call_llm_or_summary(
            _enrich_prompt(question_for_prompt, _build_loki_prompt(question_for_prompt, summary)), summary, "Splunk Log"
        )

    # ---- Distributed tracing ----
    if intent == "trace":
        if not trace_client.is_available():
            return (
                "Distributed tracing is not configured.\nSet one of:\n"
                "  JAEGER_URL=http://jaeger-query.tracing:16686\n"
                "  TEMPO_URL=http://tempo.monitoring:3200"
            )
        service = intent_meta.get("trace_service")
        if not service:
            services = trace_client.get_services()
            if not services:
                return "No services found in tracing backend. Verify JAEGER_URL or TEMPO_URL."
            return (
                f"Available traced services ({len(services)}):\n"
                + "\n".join(f"  - {s}" for s in services[:20])
                + "\n\nAsk about a specific service, e.g.: 'trace payment-service'"
            )
        summary = trace_client.build_trace_summary(service)
        return _call_llm_or_summary(
            _enrich_prompt(question_for_prompt, _build_trace_prompt(question_for_prompt, service, summary)),
            summary,
            "Distributed Trace",
        )

    # ---- Image scan ----
    if intent == "image_scan":
        image = intent_meta.get("image_ref") or extract_image_ref(question_for_prompt)
        want_sbom = intent_meta.get("want_sbom", False)
        if not image:
            return (
                "ERROR: Could not detect an image reference in your question.\n"
                "Please include the full image name, e.g.:\n"
                "  trivy scan nginx:1.25\n  scan image python:3.12-slim\n  sbom for redis:7"
            )
        if not trivy_scanner.is_available():
            return (
                f"Trivy is not installed — cannot scan {image}.\n"
                "Install trivy: https://trivy.dev/latest/getting-started/installation/"
            )
        # Honour TRIVY_INSECURE at call-time so it can be set without restart
        if os.environ.get("TRIVY_INSECURE", "").lower() == "true":
            trivy_scanner.set_insecure(True)
        if want_sbom:
            sbom = trivy_scanner.get_sbom(image)
            if sbom.get("error"):
                return (
                    f"SBOM scan failed for `{image}`:\n\n"
                    f"```\n{sbom['error']}\n```\n\n"
                    f"Tip: Set `TRIVY_INSECURE=true` if you have TLS certificate issues."
                )
            summary = trivy_scanner.build_sbom_summary(sbom)
        else:
            scan = trivy_scanner.scan_image(image)
            if scan.get("error"):
                return (
                    f"Vulnerability scan failed for `{image}`:\n\n"
                    f"```\n{scan['error']}\n```\n\n"
                    f"Tip: Set `TRIVY_INSECURE=true` if you have TLS certificate issues."
                )
            summary = trivy_scanner.build_scan_summary(scan)
        return _call_llm_or_summary(
            _enrich_prompt(question_for_prompt, _build_trivy_prompt(question_for_prompt, image, summary, want_sbom)),
            summary,
            "Image Scan",
        )

    # ---- FinOps ----
    if intent == "finops":
        try:
            summary = finops.build_full_llm_summary()
        except Exception as exc:
            try:
                summary = finops.build_llm_summary()
            except Exception:
                summary = f"FinOps data unavailable: {exc}"
        prompt = f"""You are a Kubernetes FinOps and cost optimization expert.

Analyze the following comprehensive cluster cost and efficiency data:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the data above. Do NOT invent costs or resource figures.
- Highlight over-provisioned pods with specific CPU/memory usage vs requested.
- Identify orphan resources (unused PVCs, idle load balancers, idle namespaces).
- Provide right-sizing recommendations with kubectl commands.
- Flag workloads suitable for spot/preemptible nodes with projected savings.
- If cloud billing data is available, correlate K8s costs with cloud spend.
- Do NOT mention resources not present in the data above.

REQUIRED OUTPUT FORMAT:

### Cluster Cost Summary
- Total monthly cost: $X
- Average efficiency: X%
- Total projected savings: $X/month

### Over-Provisioned Pods
For each: namespace/pod | CPU actual/requested | MEM actual/requested | severity

### Right-Size Recommendations
For each: kubectl command | projected monthly saving

### Orphan Resources
- Unused PVCs, idle LBs, idle namespaces with cost impact

### Spot/Preemptible Candidates
For each: workload | current cost | spot cost | monthly saving | confidence

### Namespace Cost Breakdown
For each: namespace | pods | efficiency% | $/month

### Action Plan
1. <Highest-impact action with specific kubectl command>
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "FinOps")

    # ---- Anomaly ----
    if intent == "anomaly":
        try:
            summary = anomaly_detector.build_llm_summary()
            s = anomaly_detector.get_summary()
        except Exception as exc:
            summary = f"Anomaly data unavailable: {exc}"
            s = {}
        prompt = f"""You are a Kubernetes SRE expert in ML-based observability and anomaly detection.

Analyze the following metric anomalies detected by IsolationForest on Prometheus data:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the anomalies listed above. Do NOT invent metrics or pod names.
- Critical anomalies (score < -0.3) require immediate investigation.
- If no anomalies are active, clearly state the system is normal.

### Anomaly Summary
- Active anomalies: {s.get("active_total", 0)} ({s.get("critical", 0)} critical, {s.get("warning", 0)} warning)
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "Anomaly Detection")

    # ---- GitOps Reconciliation ----
    if intent == "gitops_reconcile":
        try:
            summary = gitops_reconcile.build_llm_summary()
        except Exception as exc:
            summary = f"GitOps data unavailable: {exc}"
        prompt = f"""You are a Kubernetes GitOps reconciliation expert specialising in comparing live cluster state with desired state in Git (ArgoCD, Flux, Helm).

Analyze the following GitOps reconciliation report:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the data above. Do NOT invent app names, resource names, or sync statuses.
- For shadow deployments (in-cluster but not in Git), explain the risk and provide remediation.
- For failed applies, include the error context and exact commands to fix.
- For out-of-sync resources, provide argocd sync or flux reconcile commands.

REQUIRED OUTPUT FORMAT:

### GitOps Reconciliation Summary
- ArgoCD: N apps (synced/out-of-sync) | Flux: N resources | Helm: N releases

### Shadow Deployments (Not in Git)
| Kind | Namespace | Name | Risk | Action |

### Failed Applies
| Source | App/Resource | Error | Fix Command |

### Config Drifts
| App | Resource | Action |

### Recommendations
1. <immediate actions>
2. <policy changes>
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "GitOps Reconciliation")

    # ---- Multi-Cluster Federation ----
    if intent == "multi_cluster":
        try:
            summary = multi_cluster.build_llm_summary()
        except Exception as exc:
            summary = f"Multi-cluster data unavailable: {exc}"
        prompt = f"""You are a Kubernetes multi-cluster operations expert specialising in fleet-wide risk assessment, cross-cluster comparison, and federated observability.

Analyze the following multi-cluster federation report:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the clusters listed above. Do NOT invent cluster names or metrics.
- Rank clusters by risk score and explain the top contributing factors.
- For image search queries, list which clusters are running the specified image.
- Provide cross-cluster comparison and actionable recommendations.

REQUIRED OUTPUT FORMAT:

### Fleet Overview
- Clusters: N | Total Nodes: N | Total Pods: N | Avg Risk: X/100

### Cluster Risk Ranking
| Cluster | Risk Score | Level | Top Issue | Action |

### Cross-Cluster Findings
- Common issues across clusters
- Outlier clusters requiring attention

### Recommendations
1. <highest-risk cluster actions>
2. <fleet-wide improvements>
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "Multi-Cluster")

    # ---- Executive Dashboard ----
    if intent == "executive_dashboard":
        try:
            summary = executive_dashboard.build_llm_summary()
        except Exception as exc:
            summary = f"Executive data unavailable: {exc}"
        prompt = f"""You are a Kubernetes SRE executive reporting expert. Produce a clear, concise executive summary suitable for leadership.

Analyze the following executive report data:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Use ONLY the data above. Do NOT invent numbers or trends.
- Present risk in business terms, not technical jargon.
- Include trend direction (improving/worsening/stable) if data supports it.
- Highlight the top 3 actionable items for leadership attention.

REQUIRED OUTPUT FORMAT:

### Executive Summary
- Overall Risk: X/100 (level) | Trend: improving/stable/worsening

### Key Metrics
| Metric | Value | Status |

### Top 3 Risks Requiring Attention
1. <risk + business impact + owner>
2. <risk + business impact + owner>
3. <risk + business impact + owner>

### Remediation Progress
- Resolved this period: N
- Outstanding: N
- SLA breaches: N
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "Executive Dashboard")

    # ---- Capacity & SLO Forecasting ----
    if intent == "capacity_forecast":
        try:
            summary = capacity_forecast.build_llm_summary()
        except Exception as exc:
            summary = f"Capacity data unavailable: {exc}"
        prompt = f"""You are a Kubernetes capacity planning and SLO forecasting expert specialising in resource consumption trends, node-pool exhaustion modelling, quota management, and autoscaler tuning.

Analyze the following capacity forecast report:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the capacity data above. Do NOT invent node names, pool names, or percentages.
- For exhaustion forecasts, state the exact days and resource bottleneck clearly.
- For quotas approaching limits, provide the exact kubectl command to increase the quota.
- For HPA at max replicas, provide the exact kubectl patch command to increase maxReplicas.
- Always mention growth assumptions (5% monthly) and caveats.
- Provide specific, actionable recommendations per node pool and namespace.

REQUIRED OUTPUT FORMAT:

### Cluster Capacity Summary
- Nodes: N | Pools: N | CPU: X%% used (Y%% requested) | Memory: X%% used (Y%% requested)

### Exhaustion Forecast
| Resource | Current %% | 30d | 60d | 90d | Days to 100%% |
|----------|-----------|-----|-----|-----|---------------|

### Node Pool Projections
| Pool | Nodes | Bottleneck | Days Left | Status | Action |

### Quota Alerts
| Namespace | Quota | Usage %% | Action |

### HPA / Autoscaler Recommendations
| HPA | Target | Current/Max | Suggestion | kubectl command |

### Action Plan
1. <immediate: address critical pools/quotas>
2. <short-term: HPA tuning, quota adjustments>
3. <medium-term: cluster scaling strategy>
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "Capacity Forecast")

    # ---- Incident Correlation & Runbook ----
    if intent == "incident_runbook":
        try:
            summary = incident_runbook.build_llm_summary()
        except Exception as exc:
            summary = f"Incident data unavailable: {exc}"
        prompt = f"""You are a Kubernetes incident response and reliability expert specialising in failure pattern analysis, root cause correlation, and actionable runbook generation.

Analyze the following incident correlation report:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the incident data above. Do NOT invent pod names, restart counts, or failure reasons.
- For OOMKilled pods, always provide the exact kubectl patch command to adjust memory.
- For CrashLoopBackOff, correlate with deployment revisions and recommend rollback if applicable.
- When a deployment correlation exists, explain the git-commit → deploy → failure chain.
- Provide specific, copy-pastable kubectl commands for every remediation step.
- Prioritise by severity: critical (≥10 restarts or OOMKilled repeatedly) first.

REQUIRED OUTPUT FORMAT:

### Incident Summary
- Total incidents: N | CrashLoop: N | OOMKilled: N | Evictions: N

### Top Incidents (by severity)
| Namespace/Pod | Pattern | Restarts | Root Cause | Action |
|--------------|---------|----------|------------|--------|

### Deployment Correlations
| Pod | Deployment | Revision | Image | Likely Cause |

### Runbooks
For each top incident, provide:
1. **Diagnosis commands** (kubectl logs, describe, top)
2. **Fix command** (kubectl patch, rollout undo)
3. **Verification** (kubectl rollout status, kubectl top)

### Prevention Recommendations
- VPA, monitoring alerts, CI/CD gates
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "Incident Runbook")

    # ---- Supply Chain & SBOM ----
    if intent == "supply_chain":
        try:
            summary = supply_chain.build_llm_summary()
        except Exception as exc:
            summary = f"Supply chain data unavailable: {exc}"
        prompt = f"""You are a Kubernetes supply chain security expert specialising in SBOM analysis, image provenance, Sigstore/Cosign verification, registry trust, and base image lifecycle management.

Analyze the following supply chain report:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the supply chain data above. Do NOT invent image names, CVEs, or registries.
- Prioritise critical risks: unsigned images, untrusted registries, EOL base images with CVEs.
- For each high/critical image, explain the specific supply chain risk and remediation.
- Reference Sigstore/Cosign for provenance, and recommend digest pinning over mutable tags.
- Provide specific actionable steps: cosign sign, image rebuild, registry migration.

REQUIRED OUTPUT FORMAT:

### Supply Chain Posture
- Images scanned: N | Critical: N | High: N
- Untrusted registries: N | Unsigned: N | EOL base images: N

### Critical & High Risk Images
| Image | Risk | Reasons | CVEs | Signed |
|-------|------|---------|------|--------|

### EOL Base Images
| Image | Base | EOL Note | Action |

### Untrusted Registries
| Registry | Image Count | Recommendation |

### Remediation Actions
1. <specific fix: cosign sign, rebuild, pin digest, etc.>
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "Supply Chain")

    # ---- Network Policy & Lateral Movement ----
    if intent == "netpol":
        try:
            summary = network_policy.build_llm_summary()
        except Exception as exc:
            summary = f"Network policy data unavailable: {exc}"
        prompt = f"""You are a Kubernetes network security expert specialising in NetworkPolicy analysis, east-west traffic control, microsegmentation, and lateral movement prevention.

Analyze the following network policy report:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the network policy data above. Do NOT invent pod names or policies.
- Prioritise pods with NO NetworkPolicy coverage — they accept all east-west traffic.
- Flag namespaces missing default deny-all ingress AND egress policies.
- Highlight overly permissive rules: 0.0.0.0/0 CIDR, empty selectors, world-open.
- If CVE cross-reference data is present, emphasise pods that are BOTH unprotected AND have critical/high CVEs.
- Provide specific NetworkPolicy YAML to remediate top findings.

REQUIRED OUTPUT FORMAT:

### Network Policy Coverage
- Policies: N | Pods: N covered / N total (X%)
- Namespaces without deny-all: N

### Exposed Pods (No NetworkPolicy)
| Namespace | Pod | Exposure | Risk |

### Flagged Policies (Overly Permissive)
| Namespace | Policy | Issue |

### CVE + Network Exposure (Highest Risk)
Pods with known CVEs AND no network isolation

### Remediation
1. <specific NetworkPolicy YAML to apply>
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "Network Policy")

    # ---- RBAC & Identity Blast Radius ----
    if intent == "rbac":
        try:
            summary = rbac_analyzer.build_llm_summary()
        except Exception as exc:
            summary = f"RBAC data unavailable: {exc}"
        prompt = f"""You are a Kubernetes RBAC security expert specializing in identity risk assessment, blast-radius analysis, and least-privilege enforcement.

Analyze the following RBAC & Identity report:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the RBAC data above. Do NOT invent identities, roles, or bindings.
- For each overprivileged identity, explain the specific risk and blast radius.
- Flag wildcard verbs/resources, escalation verbs (bind, escalate, impersonate), and cross-namespace secrets access.
- For dormant service accounts, recommend removal with specific kubectl commands.
- If asked about blast radius, explain what a compromised identity can reach and lateral movement paths.

REQUIRED OUTPUT FORMAT:

### RBAC Risk Summary
- Total identities: N (critical: N, high: N, medium: N, low: N)
- Overprivileged: N identities
- Dormant SAs: N

### Critical & High Risk Identities
| Identity | Risk | Reasons | Cluster Scope |
|----------|------|---------|---------------|

### Blast Radius Concerns
For each critical identity: what it can reach, lateral movement paths

### Dormant Service Accounts
| SA | Namespace | Status | Recommendation |

### Remediation Actions
1. <specific kubectl command to reduce privilege or remove dormant SA>
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "RBAC")

    # ---- Compliance & Policy ----
    if intent == "compliance":
        try:
            summary = compliance.build_llm_summary()
        except Exception as exc:
            summary = f"Compliance data unavailable: {exc}"
        prompt = f"""You are a Kubernetes security compliance expert specializing in CIS Benchmarks, NSA/CISA hardening, and SOC 2 controls.

Analyze the following compliance posture report:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the compliance data above. Do NOT invent control IDs, pod names, or violations.
- Group findings by severity: CRITICAL first, then HIGH, MEDIUM, LOW.
- For each critical/high failure, provide specific remediation with kubectl commands or YAML patches.
- Highlight security-critical items: privileged containers, root-running, hostNetwork, cluster-admin bindings.
- If posture score is below 60%, recommend a prioritised remediation plan.
- Reference the specific CIS/NSA/SOC2 control IDs in your analysis.

REQUIRED OUTPUT FORMAT:

### Compliance Posture Summary
- Overall score: X% (N/M controls pass)
- Frameworks: CIS / NSA / SOC2

### Critical & High Findings
| Control | Title | Severity | Violations | Framework |
|---------|-------|----------|------------|-----------|

### Top Remediation Actions
1. <specific fix with kubectl command or YAML patch>

### Posture by Category
Pod Security: X/Y pass | Network: X/Y | RBAC: X/Y | Image Policy: X/Y
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "Compliance")

    # ---- Drift Detection ----
    if intent == "drift":
        try:
            summary = drift_detector.build_llm_summary()
        except Exception as exc:
            summary = f"Drift detection data unavailable: {exc}"
        prompt = f"""You are a Kubernetes configuration drift detection and compliance expert.

Analyze the following drift detection report:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the drift data above. Do NOT invent resource names, users, or changes.
- Classify each drift as NEW (first seen), PERSISTENT (seen before), or RESOLVED (back to baseline).
- For each drift, identify: what changed, who changed it (from audit logs), and whether it matches IaC.
- Highlight RBAC and NetworkPolicy drifts as security-critical.
- Recommend whether to accept the change (update baseline) or revert to golden state.

REQUIRED OUTPUT FORMAT:

### Drift Detection Summary
- Active drifts: N (new: N, persistent: N)
- Resolved (24h): N
- Baseline source: snapshot/git

### Security-Critical Drifts
For each: resource | what changed | who changed it | matches IaC?

### Configuration Drifts
For each: resource | drift type (added/modified/removed) | status | audit user

### Recommendations
1. <Accept or revert with specific kubectl/git command>
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "Drift Detection")

    # ---- GitOps ----
    if intent == "gitops":
        try:
            summary = argocd_client.build_llm_summary()
            apps = argocd_client.list_applications()
        except Exception as exc:
            summary = f"GitOps data unavailable: {exc}"
            apps = []
        apps_block = (
            "\n".join(
                f"  {a['name']} ns={a['namespace']} health={a['health']} sync={a['sync_status']} rev={a['revision']}"
                for a in apps[:15]
            )
            if apps
            else "  No ArgoCD connection."
        )
        prompt = f"""You are a Kubernetes GitOps and deployment tracking expert.

Deployment history and application status:

{summary}

ArgoCD Applications:
{apps_block}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the deployment data above. Do NOT invent deployments, commits, or authors.
- If ArgoCD is not connected, suggest setting ARGOCD_URL + ARGOCD_TOKEN.
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "GitOps")

    # ---- Remediation ----
    if intent == "remediation":
        try:
            cfg = _remediation_module.get_config()
            log_entries = _remediation_module.get_log(limit=20)
        except Exception as exc:
            return f"Remediation data unavailable: {exc}"
        log_block = (
            "\n".join(
                f"  [{e['ts'][:16]}] {e['action']} target={e['target']} ns={e['namespace']} "
                f"dry_run={bool(e['dry_run'])} success={bool(e['success'])} by={e['triggered_by']}"
                for e in log_entries[:10]
            )
            or "  No remediation actions recorded yet."
        )
        status_line = (
            "ENABLED (dry_run=True)"
            if cfg["dry_run"] and cfg["enabled"]
            else "ENABLED — LIVE MODE"
            if cfg["enabled"]
            else "DISABLED"
        )
        return f"""### Auto-Remediation Status

**Status**: {status_line}
**Cooldown**: {cfg["cooldown_min"]} min
**Circuit breaker**: {cfg["max_per_hour"]} actions/hour
**Circuit open**: {cfg["circuit_open"]}

### Recent Remediation Log
{log_block}"""

    # ---- Platform Blueprint Studio ----
    if intent == "platform_blueprint":
        try:
            import platform_blueprint_studio

            context_block = intent_meta.get("context_block") or ""
            lower_q = question_for_prompt.lower()
            if context_block and any(
                t in lower_q for t in ("yaml", "manifest", "helm", "terraform", "compose", "dockerfile", "reverse")
            ):
                blueprint = platform_blueprint_studio.reverse_engineer(
                    {
                        "source_text": context_block,
                        "source_type": "auto",
                    }
                )
            else:
                blueprint = platform_blueprint_studio.generate_blueprint(
                    {
                        "prompt": question_for_prompt,
                        "use_ai": True,
                    }
                )
            graph = blueprint.get("architecture_json") or {}
            validation = blueprint.get("validation") or {}
            cost = blueprint.get("cost") or {}
            findings = validation.get("findings") or []
            finding_lines = (
                "\n".join(
                    f"- [{f.get('severity', 'info')}] {f.get('title')}: {f.get('recommendation')}" for f in findings[:5]
                )
                or "- No high-signal validation findings."
            )
            rec_lines = (
                "\n".join(f"- {r}" for r in (blueprint.get("recommendations") or [])[:5])
                or "- No remediation recommendations returned."
            )
            return f"""### Platform Blueprint Studio

Generated a canonical architecture model with **{len(graph.get("nodes", []))} nodes** and **{len(graph.get("edges", []))} edges**.

**Readiness score**: {validation.get("score", "N/A")}/100
**Estimated monthly cost**: ${cost.get("monthly_total", 0)} {cost.get("currency", "USD")}
**Open the editable module**: http://localhost:8000/ui#blueprint

### Validation
{finding_lines}

### Recommendations
{rec_lines}

### Mermaid Preview
```mermaid
{blueprint.get("mermaid", "").strip()}
```"""
        except Exception as exc:
            return f"Platform Blueprint Studio is unavailable: {exc}"

    # ---- Visualization Studio ----
    if intent == "visualization_studio":
        try:
            import visualization_studio

            result = visualization_studio.ai(
                {
                    "prompt": question_for_prompt,
                    "use_ai": True,
                }
            )
            definition = result.get("definition") or {}
            summary = result.get("summary") or {}
            ai_meta = result.get("ai") or {}
            return f"""### Visualization Studio

Built **{definition.get("title", "Custom Visualization")}** as a **{definition.get("chart_type", "chart")}** using **{definition.get("data_source", "kubernetes")} / {definition.get("metric", "metric")}**.

**Rows**: {summary.get("row_count", summary.get("points", 0))}
**Renderer**: {(result.get("renderer") or {}).get("kind", "fallback")}
**Open the editable Studio**: http://localhost:8000/ui#visualizations

### Query
```json
{json.dumps(definition.get("query", {}), indent=2)}
```

### AI Path
{ai_meta.get("source", "deterministic")}"""
        except Exception as exc:
            return f"Visualization Studio is unavailable: {exc}"

    # ---- Topology ----
    if intent == "topology":
        return (
            "### Service Topology\n\n"
            "Interactive topology map: **http://localhost:8800/ui** → Topology\n"
            "Raw data: `curl http://localhost:8000/api/topology`"
        )

    # ---- Chaos Engineering ----
    if intent == "chaos_engineering":
        try:
            summary = chaos_engineering.build_llm_summary()
        except Exception as exc:
            summary = f"Chaos engineering data unavailable: {exc}"
        prompt = f"""You are a Kubernetes chaos engineering and resilience testing expert.

Analyze the following chaos engineering data:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the chaos data above. Do NOT invent experiment results or scores.
- For blast radius predictions, explain exactly which pods and services would be impacted.
- For resilience scores, cite specific findings (missing probes, single replicas, no PDB).
- Recommend appropriate chaos experiments based on current cluster state.
- Always mention safety constraints (dry-run first, exclude kube-system, time-box).

REQUIRED OUTPUT FORMAT:

### Chaos Engineering Summary
- Experiments run: N | Completed: N | Dry-runs: N | Failed: N

### Resilience Assessment
| Namespace | Score | Level | Top Finding |

### Recommended Experiments
| Type | Target | Risk | Rationale |

### Blast Radius Analysis
- <predicted vs actual impact for recent experiments>

### Safety Recommendations
- Always use dry-run first, time-box experiments, have rollback ready
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "Chaos Engineering")

    # ---- Policy Engine ----
    if intent == "policy_engine":
        try:
            summary = policy_engine.build_llm_summary()
        except Exception as exc:
            summary = f"Policy engine data unavailable: {exc}"
        prompt = f"""You are a Kubernetes policy-as-code expert specialising in OPA Gatekeeper, Kyverno, and admission control.

Analyze the following policy engine data:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the policy data above. Do NOT invent policies or violations.
- Prioritise critical violations: pod security, privilege escalation, missing limits.
- For each violation, explain the risk and provide the exact remediation.
- Report policy coverage gaps and recommend additional policies.

REQUIRED OUTPUT FORMAT:

### Policy Compliance Summary
- OPA Gatekeeper: available/not | Kyverno: available/not
- Total violations: N | Critical: N | High: N

### Top Violations
| Policy | Severity | Resource | Namespace | Issue |

### Coverage Gaps
| Category | Status | Recommendation |

### Remediation Actions
1. <specific fix per violation>
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "Policy Engine")

    # ---- Event Stream ----
    if intent == "event_stream":
        try:
            summary = event_stream.build_llm_summary()
        except Exception as exc:
            summary = f"Event stream data unavailable: {exc}"
        prompt = f"""You are a Kubernetes event analysis expert.

Analyze the following event stream data:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the event data above. Do NOT invent events or timestamps.
- Highlight critical/warning events and correlate patterns.
- Identify event storms (repeated events from same source).
- Provide actionable insights per event cluster.

REQUIRED OUTPUT FORMAT:

### Event Stream Summary
- Buffered: N | Critical: N | Warning: N | Info: N

### Top Event Patterns
| Reason | Count | Namespaces | Severity | Action |

### Event Correlation
- <related events that indicate a broader issue>

### Recommendations
1. <specific action per event pattern>
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "Event Stream")

    # ---- RBAC Attack Path ----
    if intent == "rbac_attack_path":
        try:
            summary = rbac_attack_path.build_llm_summary()
        except Exception as exc:
            summary = f"RBAC attack path data unavailable: {exc}"
        prompt = f"""You are a Kubernetes RBAC security expert specialising in privilege escalation detection and attack path analysis.

Analyze the following RBAC attack path data:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the RBAC data above. Do NOT invent subjects, roles, or permissions.
- Prioritise critical attack paths: escalate, bind, impersonate, secrets+pod-create.
- For each high-risk subject, explain the specific escalation chain.
- Provide exact kubectl commands to restrict over-permissioned bindings.

REQUIRED OUTPUT FORMAT:

### RBAC Risk Summary
- Total subjects: N | With dangerous perms: N | High-risk: N

### Attack Paths Detected
| Severity | Subject | Path | Risk |

### Over-Permissioned Subjects
| Subject | Namespace | Permissions | Recommendation |

### Remediation
1. <specific kubectl commands to restrict bindings>
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "RBAC Attack Path")

    # ---- Predictive Scaling ----
    if intent == "predictive_scaling":
        try:
            summary = predictive_scaling.build_llm_summary()
        except Exception as exc:
            summary = f"Predictive scaling data unavailable: {exc}"
        prompt = f"""You are a Kubernetes autoscaling and resource optimization expert.

Analyze the following predictive scaling data:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the scaling data above. Do NOT invent utilization numbers.
- Highlight over-provisioned (< 20% util) and under-provisioned (> 80% util) workloads.
- Provide specific HPA/VPA kubectl commands for each recommendation.
- Quantify potential savings from right-sizing.

REQUIRED OUTPUT FORMAT:

### Resource Efficiency Summary
- CPU efficiency: X% | Memory efficiency: X%
- Over-provisioned: N | Under-provisioned: N | Without HPA: N

### Scaling Recommendations
| Deployment | Namespace | Type | Current | Suggested | Command |

### Cost Optimization
- Estimated CPU savings: Xm | Memory savings: XMi

### Action Plan
1. <immediate: address under-provisioned workloads>
2. <short-term: create HPAs, right-size requests>
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "Predictive Scaling")

    # ---- Cluster Diff ----
    if intent == "cluster_diff":
        try:
            summary = cluster_diff.build_llm_summary()
        except Exception as exc:
            summary = f"Cluster diff data unavailable: {exc}"
        prompt = f"""You are a Kubernetes configuration management expert.

Analyze the following cluster diff data:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the diff data above. Do NOT invent resource names or changes.
- Highlight resources that exist only in one side (potential missing configs).
- For modified resources, explain the significance of each change.
- Identify drift that could cause production issues.

REQUIRED OUTPUT FORMAT:

### Diff Summary
- Mode: namespace/cluster | Only left: N | Only right: N | Modified: N | Identical: N

### Missing Resources (only in one side)
| Resource | Type | Side | Risk |

### Modified Resources
| Resource | Type | Key Changes | Impact |

### Recommendations
1. <specific sync actions>
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "Cluster Diff")

    # ---- Runbook Executor ----
    if intent == "runbook_executor":
        try:
            summary = runbook_executor.build_llm_summary()
        except Exception as exc:
            summary = f"Runbook executor data unavailable: {exc}"
        prompt = f"""You are a Kubernetes operations and runbook automation expert.

Analyze the following runbook executor data:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the runbook data above. Do NOT invent execution results.
- For runbook creation, recommend the appropriate template and parameters.
- Always recommend dry-run first before live execution.
- Explain the rollback strategy for each runbook.

REQUIRED OUTPUT FORMAT:

### Runbook Executor Status
- Total runbooks: N | By status: pending/approved/completed/failed

### Available Templates
| Template | Description | Required Params |

### Recent Executions
| ID | Template | Status | Duration | Result |

### Recommendations
1. <suggested runbooks based on current cluster state>
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "Runbook Executor")

    # ---- Service Mesh ----
    if intent == "service_mesh":
        try:
            summary = service_mesh.build_llm_summary()
        except Exception as exc:
            summary = f"Service mesh data unavailable: {exc}"
        prompt = f"""You are a Kubernetes service mesh expert specialising in Istio/Linkerd, mTLS, traffic management, and circuit breaking.

Analyze the following service mesh data:

{summary}

USER QUESTION: {question_for_prompt}

STRICT RULES:
- Analyze ONLY the mesh data above. Do NOT invent services or configurations.
- Prioritise mTLS gaps and sidecar injection coverage.
- For circuit breakers, explain the current configuration and suggest improvements.
- For traffic splits, explain the current canary/blue-green strategy.

REQUIRED OUTPUT FORMAT:

### Service Mesh Summary
- Mesh: Istio/Linkerd/none | Version: X
- Sidecar coverage: X% | mTLS mode: STRICT/PERMISSIVE/DISABLE

### mTLS Coverage
| Namespace | Mode | Gaps |

### Traffic Management
| VirtualService | Traffic Split | Circuit Breaker | Retries |

### Health Score: X/100 (level)
- Findings: <list of issues>

### Recommendations
1. <specific mesh configuration improvements>
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "Service Mesh")

    # ---- Correlation Engine / RCA ----
    if intent == "correlation":
        try:
            from datetime import datetime, timezone

            last = correlation_engine.get_last_correlation()
            _CORR_TTL_SEC = 60

            def _corr_ts(ts_str):
                try:
                    parsed = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                    if parsed.tzinfo is None:
                        parsed = parsed.replace(tzinfo=timezone.utc)
                    return parsed.timestamp()
                except Exception:
                    return 0.0

            ts_fresh = (
                last is not None
                and (datetime.now(timezone.utc).timestamp() - _corr_ts(last.get("ts", ""))) < _CORR_TTL_SEC
            )
            if ts_fresh:
                corr = last
            else:
                corr = correlation_engine.run_correlation()
            summary = correlation_engine.build_llm_summary()
        except Exception as exc:
            summary = f"Correlation engine data unavailable: {exc}"
            corr = {}
        rca = corr.get("rca", {})
        # If deterministic RCA found a root cause, return it directly (no LLM needed)
        if rca.get("status") == "RCA_COMPLETE" and rca.get("root_cause"):
            rc = rca["root_cause"]
            chain = rca.get("causal_chain", [])
            evidence = rca.get("evidence", {})
            impact = rca.get("impact", {})
            fix = rca.get("fix_commands", [])
            lines = []
            lines.append("### 🚨 SUMMARY")
            lines.append(f"{rc['reason']}\n")
            lines.append("### 🔍 ROOT CAUSE")
            lines.append(f"**Component:** {rc['component']}")
            lines.append(
                f"**Type:** {rc['type']} | **Severity:** {rc['severity']} | **Confidence:** {rc.get('confidence', 0):.0%}\n"
            )
            lines.append("### 🧠 WHY (CAUSAL CHAIN)")
            for step in chain:
                lines.append(f"- {step}")
            lines.append("\n### 📊 EVIDENCE")
            for ek, ev_list in evidence.items():
                if ev_list:
                    lines.append(f"- **{ek.title()}:** {'; '.join(ev_list[:5])}")
            lines.append("\n### 🔥 IMPACT")
            lines.append(f"- **Affected services:** {impact.get('blast_radius', 0)} entities")
            lines.append(f"- **Blast radius:** {', '.join(impact.get('affected_namespaces', [])[:10]) or 'N/A'}")
            lines.append(f"- **User impact:** {impact.get('user_impact', 'Unknown')}")
            lines.append("\n### 🛠 FIX (COMMANDS ONLY)")
            for cmd in fix:
                lines.append(f"```\n{cmd}\n```")
            if not fix:
                lines.append("_No automated fix commands — manual investigation required._")
            return "\n".join(lines)
        elif rca.get("status") == "INSUFFICIENT_DATA":
            return "INSUFFICIENT DATA FOR RCA"
        # Fallback: send correlated data to LLM with RCA system prompt
        prompt = f"""{_RCA_SYSTEM_PROMPT}

{summary}

USER QUESTION: {question_for_prompt}
""".strip()
        return _call_llm_or_summary(_enrich_prompt(question_for_prompt, prompt), summary, "Correlation RCA")

    # NewFeature Module Handlers

    if intent == "secret_scanner":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            result = secret_scanner.full_scan(ns)
            return secret_scanner.build_summary(result)
        except Exception as exc:
            return f"Secret scan failed: {exc}"

    if intent == "pod_lifecycle":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            result = pod_lifecycle_tracker.full_lifecycle_report(ns)
            return pod_lifecycle_tracker.build_summary(result)
        except Exception as exc:
            return f"Pod lifecycle report failed: {exc}"

    if intent == "namespace_quota":
        try:
            result = namespace_quota_analyzer.full_analysis()
            return namespace_quota_analyzer.build_summary(result)
        except Exception as exc:
            return f"Namespace quota analysis failed: {exc}"

    if intent == "cronjob_monitor":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            result = cronjob_monitor.full_report(ns)
            return cronjob_monitor.build_summary(result)
        except Exception as exc:
            return f"CronJob monitor failed: {exc}"

    if intent == "ingress_analyzer":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            result = ingress_analyzer.full_analysis(ns)
            return ingress_analyzer.build_summary(result)
        except Exception as exc:
            return f"Ingress analysis failed: {exc}"

    if intent == "pv_monitor":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            result = pv_monitor.full_report(ns)
            return pv_monitor.build_summary(result)
        except Exception as exc:
            return f"PV monitor failed: {exc}"

    if intent == "dns_diagnostics":
        try:
            result = dns_diagnostics.full_diagnostics()
            return dns_diagnostics.build_summary(result)
        except Exception as exc:
            return f"DNS diagnostics failed: {exc}"

    if intent == "container_profiler":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            result = container_profiler.full_report(ns)
            return container_profiler.build_summary(result)
        except Exception as exc:
            return f"Container profiling failed: {exc}"

    if intent == "deployment_history":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            result = deployment_history.full_report(ns)
            return deployment_history.build_summary(result)
        except Exception as exc:
            return f"Deployment history failed: {exc}"

    if intent == "pdb_analyzer":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            result = pdb_analyzer.full_analysis(ns)
            return pdb_analyzer.build_summary(result)
        except Exception as exc:
            return f"PDB analysis failed: {exc}"

    if intent == "cluster_upgrade":
        try:
            result = cluster_upgrade_planner.full_report()
            return cluster_upgrade_planner.build_summary(result)
        except Exception as exc:
            return f"Cluster upgrade planning failed: {exc}"

    if intent == "webhook_analyzer":
        try:
            result = webhook_analyzer.full_analysis()
            return webhook_analyzer.build_summary(result)
        except Exception as exc:
            return f"Webhook analysis failed: {exc}"

    if intent == "config_validator":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            result = config_validator.full_analysis(ns)
            return config_validator.build_summary(result)
        except Exception as exc:
            return f"Config validation failed: {exc}"

    if intent == "resource_leak":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            result = resource_leak_detector.full_scan(ns)
            return resource_leak_detector.build_summary(result)
        except Exception as exc:
            return f"Resource leak detection failed: {exc}"

    if intent == "node_affinity":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            result = node_affinity_analyzer.full_analysis(ns)
            return node_affinity_analyzer.build_summary(result)
        except Exception as exc:
            return f"Scheduling analysis failed: {exc}"

    if intent == "api_deprecation":
        try:
            result = api_deprecation_scanner.full_scan()
            return api_deprecation_scanner.build_summary(result)
        except Exception as exc:
            return f"API deprecation scan failed: {exc}"

    if intent == "backup_verifier":
        try:
            result = backup_verifier.full_report()
            return backup_verifier.build_summary(result)
        except Exception as exc:
            return f"Backup verification failed: {exc}"

    if intent == "cost_attribution":
        try:
            result = cost_attribution.full_report()
            return cost_attribution.build_summary(result)
        except Exception as exc:
            return f"Cost attribution failed: {exc}"

    if intent == "workload_health_score":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            result = workload_health_score.full_report(ns)
            return workload_health_score.build_summary(result)
        except Exception as exc:
            return f"Workload health scoring failed: {exc}"

    if intent == "incident_timeline":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            # Prefer unified timeline (signal_bus + correlation_v2 + kubectl)
            try:
                import unified_timeline as _ut

                return _ut.build_llm_summary(ns, window_minutes=60)
            except ImportError:
                pass
            # Fallback to basic timeline
            result = incident_timeline.build_timeline(ns)
            return incident_timeline.build_summary(result)
        except Exception as exc:
            return f"Incident timeline failed: {exc}"

    if intent == "change_risk":
        try:
            ns = extract_namespace(question_for_prompt) or "default"
            name = extract_pod(question_for_prompt) or ""
            result = change_risk_scorer.score_change_risk(name, ns)
            return change_risk_scorer.build_summary(result)
        except Exception as exc:
            return f"Change risk scoring failed: {exc}"

    if intent == "traffic_analyzer":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            result = traffic_analyzer.full_analysis(ns)
            return traffic_analyzer.build_summary(result)
        except Exception as exc:
            return f"Traffic analysis failed: {exc}"

    if intent == "sidecar_analyzer":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            result = sidecar_analyzer.full_report(ns)
            return sidecar_analyzer.build_summary(result)
        except Exception as exc:
            return f"Sidecar analysis failed: {exc}"

    if intent == "job_queue":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            result = job_queue_monitor.full_report(ns)
            return job_queue_monitor.build_summary(result)
        except Exception as exc:
            return f"Job queue monitoring failed: {exc}"

    if intent == "label_governance":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            result = label_governance.full_audit(ns)
            return label_governance.build_summary(result)
        except Exception as exc:
            return f"Label governance audit failed: {exc}"

    if intent == "image_tag_policy":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            result = image_tag_policy.full_audit(ns)
            return image_tag_policy.build_summary(result)
        except Exception as exc:
            return f"Image tag policy audit failed: {exc}"

    if intent == "endpoint_health":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            result = endpoint_health.full_analysis(ns)
            return endpoint_health.build_summary(result)
        except Exception as exc:
            return f"Endpoint health analysis failed: {exc}"

    if intent == "priority_class":
        try:
            ns = extract_namespace(question_for_prompt) or ""
            result = priority_class_analyzer.full_analysis(ns)
            return priority_class_analyzer.build_summary(result)
        except Exception as exc:
            return f"PriorityClass analysis failed: {exc}"

    if intent == "tenant_isolation":
        try:
            result = tenant_isolation.full_audit()
            return tenant_isolation.build_summary(result)
        except Exception as exc:
            return f"Tenant isolation audit failed: {exc}"

    if intent == "oncall_router":
        try:
            result = on_call_router.full_report()
            return on_call_router.build_summary(result)
        except Exception as exc:
            return f"On-call report failed: {exc}"

    # ---- Generic ----
    if intent == "generic":
        return answer_generic(question_for_prompt, chat_context=_chat_context)

    # ---- Pod ----
    if intent == "pod":
        pod = intent_meta.get("pod_name") or extract_pod(question_for_prompt)
        if not pod:
            return "ERROR: pod name could not be detected. Please include the full pod name."
        namespace = intent_meta.get("namespace") or _extract_namespace(question_for_prompt)
        pod_ref = pod if "/" in pod or not namespace else f"{namespace}/{pod}"
        d = scan_pod(pod_ref)
        if "not found" in (d.get("pod_lookup", "") or "").lower():
            return f"ERROR: Pod '{pod_ref}' was not found in any namespace."
        if not has_data(d):
            return f"ERROR: No diagnostic data could be retrieved for pod '{pod_ref}'."
        if not is_valid_data(d):
            return "ERROR: Cluster data unavailable — kubectl commands are failing."
        facts = extract_pod_facts(d)
        facts = enrich_facts_with_rca(facts)
        base_prompt = build_cluster_prompt(question_for_prompt, d, facts)
        response = call_llm_with_fallback(_enrich_prompt(question_for_prompt, base_prompt), facts=facts, intent="pod")
        try:
            IncidentStore.get().save(
                question=question_for_prompt,
                intent=intent,
                severity=_infer_severity(facts),
                category=_infer_category(facts),
                facts=facts,
                response=response,
            )
        except Exception:
            pass
        return response

    # ---- Node ----
    if intent == "node":
        node_data = scan_nodes()
        if log.isEnabledFor(logging.DEBUG):
            sample = {k: str(v)[:200] for k, v in list(node_data.items())[:5]}
            log.debug("node_data sample: %s", json.dumps(sample))
        if not has_data(node_data):
            return "ERROR: No node data could be retrieved."
        if not is_valid_node_data(node_data):
            return "ERROR: Node data unavailable — kubectl commands are failing."
        from cluster_scan import scan_quick_cluster

        cluster_data = scan_quick_cluster()
        filtered = filter_for_llm(cluster_data) if has_data(cluster_data) else {}
        base = extract_node_facts(
            {
                "node_data": node_data,
                "cluster_context": {"failing_pods": filtered.get("failing_pods", "")},
            }
        )
        if not base.get("failing_pods"):
            base["failing_pods"] = []
        combined_storage_input = {
            **node_data,
            "evictions": node_data.get("evictions", "") or filtered.get("evictions", ""),
            "mount_failures": node_data.get("mount_failures", "") or filtered.get("mount_failures", ""),
            "pvcs": filtered.get("pvcs", "") or node_data.get("pvcs", ""),
            "pod_distribution": node_data.get("pod_distribution", ""),
            "emptydir_usage": node_data.get("emptydir_usage", "") or filtered.get("emptydir_usage", ""),
            "pods_with_emptydir": node_data.get("pods_with_emptydir", ""),
            "pending_pod_events": node_data.get("pending_pod_events", ""),
        }
        storage = extract_storage_facts(combined_storage_input, base["nodes_list"])
        graph = build_graph({**node_data, **filtered})
        blast = compute_blast_radius(graph, base.get("failing_pods", []), storage.get("disk_pressure_nodes", []))
        alerts = group_alerts(base.get("failing_pods", []), storage, base)
        timeline = correlate_timeline(filtered.get("recent_events", "") or "")
        facts = {
            **base,
            **storage,
            "blast_radius": blast,
            "alert_groups": alerts,
            "timeline_clusters": timeline[:10],
            "dependency_summary": summarize_graph(graph),
        }
        if prom.is_available():
            try:
                node_metrics = prom.fetch_node_metrics()
                storage_metrics = prom.fetch_storage_metrics()
                facts["prometheus_node_metrics"] = prom.summarize_metrics(node_metrics)
                facts["prometheus_storage_metrics"] = prom.summarize_metrics(storage_metrics)
                facts["prometheus_timeline"] = prom.summarize_timeline(
                    prom.fetch_timeline_correlation(lookback_minutes=30)
                )
            except Exception:
                pass
        facts = enrich_facts_with_rca(facts)
        # Delta tracking — snapshot failing pods and compare with previous run
        failing_for_delta = base.get("failing_pods") or []
        delta = delta_tracker.snapshot_and_compare("node_health", failing_for_delta)
        facts["delta"] = delta
        node_filtered = {**node_data, **filtered}
        base_prompt = build_cluster_prompt(f"[NODE ANALYSIS] {question_for_prompt}", node_filtered, facts, delta=delta)
        response = call_llm_with_fallback(_enrich_prompt(question_for_prompt, base_prompt), facts=facts, intent="node")
        try:
            IncidentStore.get().save(
                question=question_for_prompt,
                intent=intent,
                severity=_infer_severity(facts),
                category=_infer_category(facts),
                facts=facts,
                response=response,
                blast_radius=blast,
                alert_groups=alerts,
            )
        except Exception:
            pass
        return response

    # ---- Cluster / Cluster Deep ----
    if intent in {"cluster", "cluster_deep"}:
        confidence = intent_meta.get("confidence", 0.0)
        if confidence < 0.4:
            return (
                "I'm not confident this is a cluster question.\n"
                "Try: **cluster health** · **show failing pods** · **analyze \\<pod-name\\>**"
            )
        from cluster_scan import scan_quick_cluster

        if intent_meta.get("depth") == "deep" or confidence >= 0.9:
            d = scan_cluster()
        else:
            d = scan_quick_cluster()
            if not _has_sufficient_cluster_data(filter_for_llm(d)) and confidence >= 0.8:
                d = scan_cluster()
        if not has_data(d):
            return "ERROR: Cluster scan failed — no data returned."
        filtered = filter_for_llm(d)
        if not _has_sufficient_cluster_data(filtered):
            return "ERROR: Cluster scan data too sparse for reliable analysis."
        base = extract_cluster_facts(filtered)
        storage = extract_storage_facts(filtered, base["nodes_list"])
        graph = build_graph(filtered)
        blast = compute_blast_radius(graph, base.get("failing_resources", []), storage.get("disk_pressure_nodes", []))
        alerts = group_alerts(base.get("failing_resources", []), storage, base)
        timeline = correlate_timeline(filtered.get("recent_events", "") or "")
        facts = {**base, **storage, "graph": graph, "blast_radius": blast, "timeline": timeline}
        structured_facts = extract_structured_facts(d)
        enriched = enrich_facts_with_rca(structured_facts)
        facts.update({k: v for k, v in enriched.items() if k not in facts})

        # Injectper-pod evidence into facts for deterministic fallback RCA
        # The scan_cluster() collects __desc__, __logs__, __prev__, __evts__ per pod
        # but aggregates them into failing_analysis strings. Extract them back out so
        # _build_diagnostic_fallback can run pattern-matching on real evidence.
        _inject_pod_evidence(d, facts)

        # Delta tracking — snapshot failing resources and compare with previous run
        failing_for_delta = base.get("failing_resources") or []
        delta = delta_tracker.snapshot_and_compare("cluster_health", failing_for_delta)
        facts["delta"] = delta

        # GitOpsintegration: inject ArgoCD/Flux/Helm state into RCA
        gitops_context = _collect_gitops_context(d)
        if gitops_context:
            facts["gitops"] = gitops_context

        base_prompt = build_cluster_prompt(question_for_prompt, filtered, facts, delta=delta)
        response = call_llm_with_fallback(
            _enrich_prompt(question_for_prompt, base_prompt), facts=facts, intent="cluster"
        )
        try:
            IncidentStore.get().save(
                question=question_for_prompt,
                intent=intent,
                severity=_infer_severity(facts),
                category=_infer_category(facts),
                facts=facts,
                response=response,
                blast_radius=blast,
                alert_groups=alerts,
            )
        except Exception:
            pass
        return response

    # ---- Final fallback ----
    return answer_generic(question_for_prompt, chat_context=_chat_context)
