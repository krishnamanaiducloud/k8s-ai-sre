from kubectl_tool import run, shquote
import re

# Phase 6: prefer cluster_state cache for cross-namespace discovery. Falls
# back to a raw kubectl call if cluster_state is unavailable, so behavior is
# byte-identical in environments without the cache module.
try:
    import cluster_state as _cluster_state
except Exception:  # pragma: no cover
    _cluster_state = None  # type: ignore[assignment]


def _find_pod_namespaces(pod_name):
    """Return every namespace containing a pod with this name.

    Cached path (preferred): one cluster-wide `kubectl get pods -o json` is
    served from `cluster_state` and reused across many calls. The legacy
    code path issued a fresh `kubectl get pods -A --field-selector ...`
    every invocation; the migrated version is functionally identical but
    benefits from the shared 30-second TTL cache.
    """
    if _cluster_state is not None:
        try:
            return _cluster_state.find_resource_namespaces("pods", pod_name)
        except Exception:
            # Fall through to the legacy path on any cache failure
            pass

    safe_pod = shquote(pod_name)
    output = run(
        f"kubectl get pods -A --field-selector metadata.name={safe_pod} "
        f"-o jsonpath='{{range .items[*]}}{{.metadata.namespace}}{{\"\\n\"}}{{end}}'"
    )

    if output.startswith("COMMAND:"):
        return []

    namespaces = [line.strip() for line in output.splitlines() if line.strip()]
    return namespaces


def _split_qualified_pod_ref(pod_name):
    value = (pod_name or "").strip().strip(" ,.:;!?()[]{}<>\"'")
    m = re.match(r"^([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)/([a-z0-9][a-z0-9_.-]{1,252})$", value, re.I)
    if not m:
        return None, value
    return m.group(1), m.group(2)


def scan_pod(pod_name):
    requested_pod = pod_name
    requested_ns, pod_name = _split_qualified_pod_ref(pod_name)
    if requested_ns:
        safe_ns = shquote(requested_ns)
        safe_pod = shquote(pod_name)
        exists = run(f"kubectl get pod -n {safe_ns} {safe_pod} -o name")
        namespaces = [requested_ns] if exists and not exists.startswith("COMMAND:") else []
    else:
        namespaces = _find_pod_namespaces(pod_name)

    if not namespaces:
        return {
            "pod_lookup": f"Pod '{requested_pod}' not found in any namespace.",
            "pod_summary": "",
            "pod_yaml": "",
            "describe": "",
            "logs": "",
            "previous_logs": "",
            "events": "",
        }

    sections = {
        "pod_lookup": f"Found pod '{pod_name}' in namespace(s): {', '.join(namespaces)}",
        "pod_summary": [],
        "pod_yaml": [],
        "describe": [],
        "logs": [],
        "previous_logs": [],
        "events": [],
    }

    for ns in namespaces:
        safe_ns = shquote(ns)
        safe_pod = shquote(pod_name)

        sections["pod_summary"].append(
            f"===== POD SUMMARY: {ns}/{pod_name} =====\n" + run(f"kubectl get pod -n {safe_ns} {safe_pod} -o wide")
        )

        sections["pod_yaml"].append(
            f"===== POD YAML: {ns}/{pod_name} =====\n" + run(f"kubectl get pod -n {safe_ns} {safe_pod} -o yaml")
        )

        sections["describe"].append(
            f"===== DESCRIBE: {ns}/{pod_name} =====\n" + run(f"kubectl describe pod -n {safe_ns} {safe_pod}")
        )

        sections["logs"].append(
            f"===== LOGS: {ns}/{pod_name} =====\n"
            + run(f"kubectl logs -n {safe_ns} {safe_pod} --all-containers=true --tail=200 2>&1 || true")
        )

        sections["previous_logs"].append(
            f"===== PREVIOUS LOGS: {ns}/{pod_name} =====\n"
            + run(f"kubectl logs -n {safe_ns} {safe_pod} --all-containers=true --previous --tail=200 2>&1 || true")
        )

        sections["events"].append(
            f"===== EVENTS: {ns}/{pod_name} =====\n"
            + run(f"kubectl get events -n {safe_ns} --sort-by=.metadata.creationTimestamp | grep -F {safe_pod} || true")
        )

    return {k: "\n\n".join(v) if isinstance(v, list) else v for k, v in sections.items()}
