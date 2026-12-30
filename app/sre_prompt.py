import json
import re


# Critical patterns that should NEVER be trimmed
_IMPORTANT_PATTERNS = [
    "OOMKilled",
    "ImagePullBackOff",
    "ErrImagePull",
    "CrashLoopBackOff",
    "FailedMount",
    "Unable to attach",
    "pod sandbox changed",
    "network plugin",
    "connection refused",
    "timeout",
    "certificate",
    "TLS",
    "SSL",
]


def _infer_deployment(pod_name: str) -> str:
    """Derive deployment name from pod name by stripping the last two random
    hash suffixes: <deploy>-<rs-hash>-<pod-hash>.
    e.g. broken-app-7cc75ddcd-82rcc -> broken-app
    Returns empty string if the pattern doesn't match.
    """
    parts = pod_name.split("-")
    if len(parts) >= 3 and re.match(r"^[a-z0-9]{4,6}$", parts[-1]) and re.match(r"^[a-z0-9]{6,12}$", parts[-2]):
        return "-".join(parts[:-2])
    return ""


def _trim_diagnostics(d, max_field_chars: int = 2000):
    """Strip null/empty fields and cap long strings to reduce token count.

    For long strings, keeps both head and tail to preserve error messages
    that typically appear at the end of logs and describe outputs.
    Preserves critical patterns that indicate root causes.
    """
    if isinstance(d, dict):
        out = {}
        for k, v in d.items():
            if v is None or v == "" or v == [] or v == {}:
                continue
            out[k] = _trim_diagnostics(v, max_field_chars)
        return out
    if isinstance(d, str):
        # Check for critical patterns - preserve entire content if found
        if any(pattern in d for pattern in _IMPORTANT_PATTERNS):
            return d  # Don't trim critical error messages
        if len(d) > max_field_chars:
            # Keep both head and tail - critical for preserving error messages
            head_len = min(2000, max_field_chars // 2)
            tail_len = min(2000, max_field_chars // 2)
            head = d[:head_len]
            tail = d[-tail_len:] if len(d) > head_len + tail_len else ""
            truncated_len = len(d) - head_len - len(tail)
            if tail:
                return head + f"\n\n... [+{truncated_len} chars truncated] ...\n\n" + tail
            else:
                return head + f"\n... [+{truncated_len} chars truncated]"
    return d


def is_valid_data(diagnostics) -> bool:
    """Check if cluster data is valid or if kubectl failed.

    Requires core fields for reliable RCA, not optional data.
    Only checks CORE fields for kubectl failures -- optional fields like
    logs/previous_logs are expected to fail for pods that never started
    (e.g. ImagePullBackOff).
    """
    if not diagnostics or not isinstance(diagnostics, dict):
        return False

    # Only check CORE fields for fundamental kubectl failures.
    # Optional fields (logs, previous_logs) often fail legitimately
    # for pods in ImagePullBackOff / Pending states.
    _CORE_KEYS = ("pod_summary", "describe", "pod_yaml", "nodes", "recent_events", "cluster_info")
    critical_errors = [
        "connection refused",
        "unable to connect",
        "timed out",
        "no route to host",
        "error: the server doesn't have a resource type",
    ]

    for key in _CORE_KEYS:
        val = diagnostics.get(key)
        if not val:
            continue
        val_text = str(val)
        val_lower = val_text.lower()
        if any(line.startswith("COMMAND:") for line in val_text.splitlines()):
            return False
        for error in critical_errors:
            if error in val_lower:
                return False

    # Require at least one of: cluster-level signal OR pod-level signal
    has_cluster = bool(diagnostics.get("nodes") or diagnostics.get("recent_events"))
    has_pod = bool(diagnostics.get("pod_summary") or diagnostics.get("describe"))
    if not (has_cluster or has_pod):
        return False

    return True


def _build_delta_block(delta) -> str:
    """Build a human-readable delta context block for the LLM prompt."""
    if not delta:
        return "DELTA TRACKING: Not available"

    new_count = delta.get("new_count", 0)
    resolved_count = delta.get("resolved_count", 0)
    persisted_count = delta.get("persisted_count", 0)
    total = delta.get("total", 0)
    unchanged = delta.get("unchanged", False)

    # Determine if this is the first run
    is_first = resolved_count == 0 and persisted_count == 0 and new_count == total

    if is_first and total > 0:
        lines = ["DELTA TRACKING: FIRST RUN (no previous analysis to compare against)"]
        lines.append(f"  All {total} findings are new — this is the initial baseline.")
    elif is_first and total == 0:
        lines = ["DELTA TRACKING: FIRST RUN — no issues detected."]
    elif unchanged:
        lines = ["DELTA TRACKING: UNCHANGED — findings identical to previous run."]
        lines.append(f"  Total findings: {total} (all persisted)")
        for p in delta.get("persisted", [])[:10]:
            ns = p.get("namespace", "?")
            pod = p.get("pod", p.get("name", "?"))
            status = p.get("status", "?")
            age_h = p.get("_age_hours", 0)
            age_str = f"{age_h:.0f}h" if age_h < 48 else f"{age_h / 24:.1f}d"
            lines.append(f"  ⏳ PERSISTED {age_str}: {ns}/{pod} ({status})")
    else:
        lines = [f"DELTA TRACKING: CHANGED — {new_count} new, {resolved_count} resolved, {persisted_count} persisted"]
        if delta.get("new"):
            lines.append("  NEW issues (not in previous run):")
            for n in delta["new"][:10]:
                ns = n.get("namespace", "?")
                pod = n.get("pod", n.get("name", "?"))
                status = n.get("status", "?")
                lines.append(f"    🆕 {ns}/{pod} ({status})")
        if delta.get("resolved"):
            lines.append("  RESOLVED issues (were failing, now healthy):")
            for r in delta["resolved"][:10]:
                ns = r.get("namespace", "?")
                pod = r.get("pod", r.get("name", "?"))
                status = r.get("status", "?")
                lines.append(f"    ✅ {ns}/{pod} (was {status})")
        if delta.get("persisted"):
            lines.append("  PERSISTED issues (still failing, with age):")
            for p in delta["persisted"][:10]:
                ns = p.get("namespace", "?")
                pod = p.get("pod", p.get("name", "?"))
                status = p.get("status", "?")
                age_h = p.get("_age_hours", 0)
                age_str = f"{age_h:.0f}h" if age_h < 48 else f"{age_h / 24:.1f}d"
                lines.append(f"    ⏳ PERSISTED {age_str}: {ns}/{pod} ({status})")

    return "\n".join(lines)


def _build_gitops_block(gitops: dict) -> str:
    """Build a concise GitOps context block for the LLM prompt."""
    if not gitops or not isinstance(gitops, dict):
        return "GITOPS: No GitOps tools detected (ArgoCD/Flux/Helm not installed)"

    lines = ["GITOPS INTEGRATION:"]

    # Tool detection status
    tools = []
    if gitops.get("argocd_detected"):
        tools.append("ArgoCD")
    if gitops.get("flux_detected"):
        tools.append("Flux CD")
    if gitops.get("helm_detected"):
        tools.append("Helm")

    if not tools:
        return "GITOPS: No GitOps tools detected (ArgoCD/Flux/Helm not installed)"

    lines.append(f"  Tools detected: {', '.join(tools)}")

    # ArgoCD apps
    argocd_apps = gitops.get("argocd_apps", "")
    if argocd_apps:
        lines.append("\n  ARGOCD APPLICATIONS:")
        for line in argocd_apps.strip().splitlines()[:15]:
            lines.append(f"    {line.strip()}")

    # Out-of-sync / degraded apps — CRITICAL for RCA correlation
    oos_apps = gitops.get("out_of_sync_apps", [])
    if oos_apps:
        lines.append(f"\n  ⚠️  OUT-OF-SYNC / DEGRADED APPS ({len(oos_apps)}):")
        for app in oos_apps[:10]:
            lines.append(
                f"    {app.get('name', '')} ns={app.get('namespace', '')} "
                f"sync={app.get('sync', '')} health={app.get('health', '')}"
            )
        lines.append("    → These may be causing pod failures. Correlate with failing pods below.")

    # Flux resources
    flux_res = gitops.get("flux_resources", "")
    if flux_res:
        lines.append("\n  FLUX RESOURCES:")
        for line in flux_res.strip().splitlines()[:10]:
            lines.append(f"    {line.strip()}")

    # Helm releases
    helm_res = gitops.get("helm_releases", "")
    if helm_res:
        lines.append("\n  HELM RELEASES:")
        for line in helm_res.strip().splitlines()[:15]:
            lines.append(f"    {line.strip()}")

    # Failed applies
    failed = gitops.get("failed_applies", [])
    if failed:
        lines.append(f"\n  ❌ FAILED APPLIES ({len(failed)}):")
        for f in failed[:5]:
            src = f.get("source", "")
            name = f.get("app", f.get("name", ""))
            sev = f.get("severity", "")
            lines.append(f"    [{src}] {name} — severity={sev}")
            for e in f.get("errors", [])[:2]:
                lines.append(f"      {e.get('type', '')}: {e.get('message', '')[:120]}")

    # Shadow deployments
    shadows = gitops.get("shadow_deployments", 0)
    if shadows > 0:
        lines.append(f"\n  SHADOW DEPLOYMENTS: {shadows} (in-cluster but not managed by GitOps)")

    # Full reconcile summary (from background analysis)
    reconcile = gitops.get("reconcile_summary", "")
    if reconcile and len(reconcile) > 50:
        lines.append("\n  RECONCILIATION SUMMARY:")
        for line in reconcile.strip().splitlines()[:20]:
            lines.append(f"    {line.strip()}")

    return "\n".join(lines)


def _build_rollout_block(rollout_history: str) -> str:
    """Parse rollout history output and build a concise block for the LLM."""
    if not rollout_history or not rollout_history.strip():
        return "ROLLOUT HISTORY: Not available (no rollout data collected)"

    lines = ["ROLLOUT HISTORY:"]
    # Parse each deployment's rollout history
    sections = rollout_history.split("===== ROLLOUT HISTORY:")
    for section in sections:
        section = section.strip()
        if not section:
            continue
        # Extract deployment name
        first_line = section.split("\n")[0].strip().rstrip("=").strip()
        deploy_name = first_line if first_line else "unknown"

        # Count revisions
        revision_lines = [line for line in section.split("\n") if line.strip() and re.match(r"^\d+", line.strip())]
        num_revisions = len(revision_lines)

        # Check for previous image
        prev_image = ""
        for line in section.split("\n"):
            if "Image:" in line:
                prev_image = line.strip()
                break

        # Check for rollback command
        rollback_cmd = ""
        for line in section.split("\n"):
            if "ROLLBACK_CMD:" in line:
                rollback_cmd = line.replace("ROLLBACK_CMD:", "").strip()
                break

        if num_revisions > 1:
            lines.append(f"  {deploy_name}: {num_revisions} revisions — PREVIOUS VERSION AVAILABLE")
            if prev_image:
                lines.append(f"    Previous version: {prev_image}")
            if rollback_cmd:
                lines.append(f"    Rollback command: {rollback_cmd}")
        elif num_revisions == 1:
            lines.append(f"  {deploy_name}: revision 1 only — FIRST DEPLOYMENT, NO ROLLBACK TARGET")
            lines.append("    This is a fresh deployment. Fix the manifest/image directly.")
        else:
            lines.append(f"  {deploy_name}: no revision data parsed")

    if len(lines) == 1:
        lines.append("  No deployment rollout history found.")

    return "\n".join(lines)


def build_cluster_prompt(user_input, diagnostics, extracted_facts=None, delta=None):
    facts_block = json.dumps(extracted_facts or {}, indent=2)

    # Handle multi-line inputs - add context block if available
    context_section = ""
    if "\n" in user_input and len(user_input.strip().splitlines()) > 1:
        context_section = f"\n\nUSER CONTEXT (multi-line input):\n{user_input.strip()}\n"

    # Add anomaly context for predictive RCA
    anomaly_block = ""
    try:
        from anomaly_detector import build_llm_summary

        anomaly_block = build_llm_summary()
    except Exception:
        anomaly_block = "ANOMALY DATA: Unavailable"

    # Build a compact plain-text anchor of the most critical values so small
    # models (e.g. qwen2.5:7b) can pick them up without parsing the full JSON.
    anchor_lines = []
    if extracted_facts:
        failing = extracted_facts.get("failing_resources") or extracted_facts.get("failing_pods") or []
        if failing:
            anchor_lines.append("FAILING PODS -- use these EXACT names in your report:")
            for p in failing:
                ns = p.get("namespace", "unknown")
                pod = p.get("pod", "unknown")
                status = p.get("status", "unknown")
                restarts = p.get("restarts", "")
                restart_str = f"  restarts={restarts}" if restarts else ""
                anchor_lines.append(f"  * {ns}/{pod}  status={status}{restart_str}")

            # Per-pod FIX commands — LLM MUST reproduce these verbatim under ## Fix
            anchor_lines.append("\nFIX COMMANDS PER POD -- reproduce VERBATIM under ## Fix, one sub-section per pod:")
            for p in failing:
                ns = p.get("namespace", "unknown")
                pod = p.get("pod", "unknown")
                status = p.get("status", "unknown")
                reason = p.get("reason", "") or status
                deploy = _infer_deployment(pod)

                anchor_lines.append(f"\n### {ns}/{pod}  ({reason})")

                if any(x in reason or x in status for x in ("ImagePull", "ErrImagePull", "InvalidImage")):
                    if deploy:
                        anchor_lines.append("  # Rollback to last working image:")
                        anchor_lines.append(f"  kubectl rollout undo deployment/{deploy} -n {ns}")
                        anchor_lines.append(f"  kubectl rollout status deployment/{deploy} -n {ns}")
                        anchor_lines.append("  # OR — if you know the correct tag, set it directly:")
                        anchor_lines.append(
                            f"  kubectl set image deployment/{deploy} <container>=<correct-image:tag> -n {ns}"
                        )
                        anchor_lines.append("  # Check rollout history to find last working revision:")
                        anchor_lines.append(f"  kubectl rollout history deployment/{deploy} -n {ns}")
                    else:
                        anchor_lines.append("  # Fix the image reference and re-apply the manifest:")
                        anchor_lines.append(
                            f"  kubectl get pod {pod} -n {ns} -o jsonpath='{{{{.spec.containers[*].image}}}}'; echo"
                        )
                        anchor_lines.append(f"  kubectl edit pod {pod} -n {ns}  # correct the image tag")

                elif any(x in reason or x in status for x in ("CrashLoop", "CrashLoopBackOff")):
                    anchor_lines.append("  # 1. Diagnose the crash reason:")
                    anchor_lines.append(f"  kubectl logs {pod} -n {ns} --previous --tail=100")
                    if deploy:
                        anchor_lines.append("  # 2a. If bad config/env — rollback the deployment:")
                        anchor_lines.append(f"  kubectl rollout undo deployment/{deploy} -n {ns}")
                        anchor_lines.append("  # 2b. Or scale down to stop the restart loop while fixing:")
                        anchor_lines.append(f"  kubectl scale deployment/{deploy} --replicas=0 -n {ns}")
                        anchor_lines.append("  # 3. After fix, restore replicas:")
                        anchor_lines.append(f"  kubectl scale deployment/{deploy} --replicas=1 -n {ns}")
                        anchor_lines.append(f"  kubectl rollout status deployment/{deploy} -n {ns}")
                    else:
                        anchor_lines.append(f"  kubectl delete pod {pod} -n {ns}  # restart after fixing root cause")

                elif "OOMKilled" in reason or "OOM" in status:
                    if deploy:
                        anchor_lines.append("  # Increase memory limit in the deployment:")
                        anchor_lines.append(
                            f"  kubectl set resources deployment/{deploy} -n {ns} --limits=memory=512Mi"
                        )
                        anchor_lines.append(f"  kubectl rollout status deployment/{deploy} -n {ns}")
                    anchor_lines.append(f"  kubectl top pod {pod} -n {ns}")

                elif "Pending" in status:
                    anchor_lines.append(f"  kubectl describe pod {pod} -n {ns} | tail -30")
                    anchor_lines.append(f"  kubectl get events -n {ns} --field-selector involvedObject.name={pod}")

                else:
                    if deploy:
                        anchor_lines.append(f"  kubectl rollout restart deployment/{deploy} -n {ns}")
                    anchor_lines.append(f"  kubectl logs {pod} -n {ns} --tail=100")
                    anchor_lines.append(f"  kubectl describe pod {pod} -n {ns} | tail -20")
        else:
            anchor_lines.append("FAILING PODS: none detected")

        nodes = extracted_facts.get("nodes_list", [])
        if nodes:
            anchor_lines.append(f"\nNODES -- use these EXACT names: {', '.join(nodes)}")

        ns_val = extracted_facts.get("namespace")
        pod_val = extracted_facts.get("pod_name")
        if ns_val and pod_val:
            anchor_lines.append(f"TARGET POD: {ns_val}/{pod_val}")

        # Large-cluster context
        large_cluster = extracted_facts.get("large_cluster")
        if isinstance(large_cluster, dict):
            pc = large_cluster.get("pod_count", "?")
            ns_summary = large_cluster.get("failing_ns_summary", "")
            anchor_lines.append(f"\nLARGE CLUSTER: {pc} total pods")
            if ns_summary:
                anchor_lines.append("FAILING PODS BY NAMESPACE (count  namespace  status):")
                for line in ns_summary.strip().splitlines()[:30]:
                    anchor_lines.append(f"  {line.strip()}")

    anchor_block = "\n".join(anchor_lines) if anchor_lines else "(no structured facts available)"

    # Compact diagnostics — trim to most critical fields only
    _diag_keys = (
        "nodes",
        "failing_pods",
        "recent_events",
        "warning_events",
        "node_usage",
        "deployments",
        "failing_pod_events",
        "failing_pod_describes",
        "failing_pod_logs",
        "rollout_history",
    )
    compact_diag = {k: v for k, v in _trim_diagnostics(diagnostics).items() if k in _diag_keys and v}

    # Build delta context block
    delta_block = _build_delta_block(delta)

    # Build rollout context block
    rollout_block = _build_rollout_block(compact_diag.get("rollout_history", ""))

    # Build GitOps context block (ArgoCD / Flux / Helm)
    gitops_block = _build_gitops_block(extracted_facts.get("gitops") if extracted_facts else None)

    return f"""You are a Kubernetes SRE expert performing a live cluster health RCA.

TASK: Analyze the cluster data and produce a structured Root Cause Analysis.
Your response MUST start with "## Root Cause" — no preamble, no confidence score.
Use ONLY the exact pod/node/namespace names found in the KNOWN FACTS section.
If all diagnostics are empty, output only: "No cluster data available. Run: kubectl get nodes"

CRITICAL RULE FOR ## Fix:
- You MUST include one sub-section per failing pod (### namespace/pod-name).
- Each sub-section MUST contain the exact kubectl commands from FIX COMMANDS PER POD below.
- Do NOT replace them with generic "kubectl describe" or "kubectl get" commands.
- Do NOT add a "Confidence:" line anywhere in your response.

CRITICAL RULE FOR ROLLOUT HISTORY:
- If ROLLOUT HISTORY below shows a previous revision exists, you MUST mention that a rollback target is available and specify the exact command.
- If ROLLOUT HISTORY shows this is revision 1 (first deployment), you MUST state: "This is the first deployment — no previous version to rollback to. Fix the image reference or deployment manifest directly."
- Do NOT give generic advice like "Ensure that the pull policy is set correctly" or "Check for any network issues". Be SPECIFIC based on the data.

CRITICAL RULE FOR GITOPS CORRELATION:
- If GITOPS INTEGRATION below shows OUT-OF-SYNC or DEGRADED apps, you MUST correlate them with failing pods.
- If an ArgoCD app is OutOfSync and pods in the same namespace are failing, state: "ArgoCD app <name> is OutOfSync — the failed deployment may have caused these pod failures."
- If Helm releases show failures, correlate with affected namespaces.
- If shadow deployments exist, flag them as unmanaged risk.

CRITICAL RULE FOR DELTA / CHANGE TRACKING:
- If DELTA TRACKING below says "FIRST RUN", include at the top of ## Root Cause: "(First analysis — no previous baseline)"
- If DELTA TRACKING shows "UNCHANGED" from previous run, start ## Root Cause with: "(Findings from previous run still valid — no change detected)"
- If DELTA TRACKING shows NEW issues, highlight them with "🆕 NEW since last analysis" in ## Evidence.
- If DELTA TRACKING shows RESOLVED issues, add a ## Resolved section listing them.
- If DELTA TRACKING shows PERSISTED issues, include the age (hours/days) in ## Evidence for each.

OUTPUT FORMAT:

## Root Cause
<delta context prefix if applicable>
<1-2 sentences: primary failure, pod name, namespace, status, root cause.>

## Evidence
- <pod name + namespace + status + restart count — exact values from KNOWN FACTS>
- <for each: mark 🆕 NEW or ⏳ PERSISTED X hours if delta data available>
- <relevant event or log message — cite exact text from CLUSTER DIAGNOSTICS>
- <any node pressure, image error, or config issue>
- <rollout history: "Previous revision available (rev N)" or "First deployment, no rollback target">

## Fix
<One sub-section per failing pod. Use the exact commands from FIX COMMANDS PER POD.>

### namespace/pod-name  (status)
```sh
<exact fix commands — do not substitute with describe/get diagnostics>
```

## Resolved (only if DELTA TRACKING shows resolved issues)
- <pods that were failing previously but are now healthy>

## Prevention
<How to prevent this failure class: image pull policy, health checks, resource limits, registry auth.>

## Impact
<Exact names of affected namespaces, services, and deployments — no placeholders.>

---

Q: {user_input}{context_section}

{delta_block}

{rollout_block}

KNOWN FACTS (use these exact names):
{anchor_block}

{gitops_block}

ANOMALY SIGNALS: {anomaly_block[:300] if anomaly_block else "none"}

EXTRACTED FACTS:
{facts_block}

CLUSTER DIAGNOSTICS:
{json.dumps(compact_diag, indent=2)}
""".strip()
