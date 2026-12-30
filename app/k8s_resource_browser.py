"""
Universal Kubernetes resource browser.

This is an independent implementation of a generic resource explorer for the
K8s AI SRE console. It intentionally uses kubectl discovery and JSON output
instead of depending on another project's code or UI assumptions.
"""

from __future__ import annotations

import copy
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

import kubectl_tool

try:
    import yaml
except Exception:  # pragma: no cover - pyyaml is optional at runtime
    yaml = None  # type: ignore[assignment]


_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:/-]+$")
_CLUSTER_SCOPED_HINTS = {
    "nodes",
    "node",
    "namespaces",
    "namespace",
    "persistentvolumes",
    "pv",
    "storageclasses",
    "storageclass",
    "clusterroles",
    "clusterrole",
    "clusterrolebindings",
    "clusterrolebinding",
    "customresourcedefinitions",
    "customresourcedefinition",
    "crd",
    "priorityclasses",
    "priorityclass",
    "apiservices",
    "apiservice",
}


def _safe_token(value: str, label: str) -> str:
    value = (value or "").strip()
    if not value or not _TOKEN_RE.fullmatch(value):
        raise ValueError(f"invalid {label}")
    return value


def _items(data: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    if not isinstance(data, dict):
        return []
    if isinstance(data.get("items"), list):
        return data["items"]
    return [data]


def _parse_ts(value: str) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _age(value: str) -> str:
    created = _parse_ts(value)
    if not created:
        return ""
    delta = datetime.now(timezone.utc) - created
    days = delta.days
    if days >= 365:
        return f"{days // 365}y"
    if days >= 30:
        return f"{days // 30}mo"
    if days >= 1:
        return f"{days}d"
    hours = delta.seconds // 3600
    if hours:
        return f"{hours}h"
    minutes = delta.seconds // 60
    return f"{minutes}m"


def _condition_status(status: Dict[str, Any]) -> str:
    for cond in status.get("conditions", []) or []:
        if cond.get("type") in {"Ready", "Available", "Established"}:
            return "Ready" if cond.get("status") == "True" else cond.get("reason") or "NotReady"
    return ""


def _pod_ready(pod: Dict[str, Any]) -> Tuple[str, int, List[str]]:
    st = pod.get("status", {}) or {}
    statuses = (st.get("containerStatuses") or []) + (st.get("initContainerStatuses") or [])
    ready = sum(1 for c in statuses if c.get("ready"))
    total = len(statuses)
    restarts = sum(int(c.get("restartCount", 0) or 0) for c in statuses)
    reasons: List[str] = []
    for c in statuses:
        waiting = (c.get("state") or {}).get("waiting") or {}
        terminated = (c.get("state") or {}).get("terminated") or {}
        reason = waiting.get("reason") or terminated.get("reason")
        if reason and reason not in reasons:
            reasons.append(reason)
    return f"{ready}/{total}" if total else "", restarts, reasons


def _status_for(item: Dict[str, Any], resource: str) -> str:
    resource_l = resource.lower()
    status = item.get("status", {}) or {}
    spec = item.get("spec", {}) or {}

    if resource_l in {"pods", "po", "pod"}:
        phase = status.get("phase", "Unknown")
        _, _, reasons = _pod_ready(item)
        return reasons[0] if reasons else phase
    if resource_l in {"deployments", "deployment", "deploy", "statefulsets", "statefulset", "daemonsets", "daemonset"}:
        desired = spec.get("replicas")
        if desired is None and status.get("desiredNumberScheduled") is not None:
            desired = status.get("desiredNumberScheduled")
        desired = int(desired or 0)
        ready = int(status.get("readyReplicas", status.get("numberReady", 0)) or 0)
        if desired and ready < desired:
            return f"{ready}/{desired} ready"
        return "Ready" if desired else _condition_status(status) or "ScaledToZero"
    if resource_l in {"services", "service", "svc"}:
        return spec.get("type", "Service")
    if resource_l in {"secrets", "secret"}:
        return item.get("type", "Secret")
    if resource_l in {"configmaps", "configmap", "cm"}:
        return f"{len(item.get('data') or {})} keys"
    if resource_l in {"persistentvolumeclaims", "persistentvolumeclaim", "pvc"}:
        return status.get("phase", "Unknown")
    if resource_l in {"nodes", "node"}:
        return _condition_status(status) or "Unknown"
    return _condition_status(status) or status.get("phase") or status.get("status") or ""


def _common_row(item: Dict[str, Any], resource: str) -> Dict[str, Any]:
    meta = item.get("metadata", {}) or {}
    spec = item.get("spec", {}) or {}
    status = item.get("status", {}) or {}
    row: Dict[str, Any] = {
        "apiVersion": item.get("apiVersion", ""),
        "kind": item.get("kind", resource),
        "resource": resource,
        "name": meta.get("name", ""),
        "namespace": meta.get("namespace", ""),
        "status": _status_for(item, resource),
        "age": _age(meta.get("creationTimestamp", "")),
        "created": meta.get("creationTimestamp", ""),
        "labels": meta.get("labels", {}) or {},
        "ownerReferences": meta.get("ownerReferences", []) or [],
    }

    resource_l = resource.lower()
    if resource_l in {"pods", "po", "pod"}:
        ready, restarts, reasons = _pod_ready(item)
        row.update(
            {
                "ready": ready,
                "restarts": restarts,
                "node": spec.get("nodeName", ""),
                "podIP": status.get("podIP", ""),
                "images": [c.get("image", "") for c in spec.get("containers", []) or []],
                "reasons": reasons,
            }
        )
    elif resource_l in {"deployments", "deployment", "deploy", "statefulsets", "statefulset"}:
        row.update(
            {
                "replicas": spec.get("replicas", 0),
                "ready": status.get("readyReplicas", 0),
                "available": status.get("availableReplicas", 0),
            }
        )
    elif resource_l in {"daemonsets", "daemonset"}:
        row.update(
            {
                "desired": status.get("desiredNumberScheduled", 0),
                "ready": status.get("numberReady", 0),
                "available": status.get("numberAvailable", 0),
            }
        )
    elif resource_l in {"services", "service", "svc"}:
        row.update(
            {
                "type": spec.get("type", ""),
                "clusterIP": spec.get("clusterIP", ""),
                "ports": spec.get("ports", []) or [],
            }
        )
    return row


def _matches(row: Dict[str, Any], search: str, status: str) -> bool:
    if status and status.lower() not in str(row.get("status", "")).lower():
        return False
    if not search:
        return True
    haystack = " ".join(
        [
            str(row.get("name", "")),
            str(row.get("namespace", "")),
            str(row.get("kind", "")),
            str(row.get("status", "")),
            " ".join(f"{k}={v}" for k, v in (row.get("labels") or {}).items()),
        ]
    ).lower()
    return search.lower() in haystack


# SHORTNAMES can be blank. Anchor on NAMESPACED so optional wide columns
# (VERBS and CATEGORIES) never become part of the resource metadata.
_RESOURCE_ROW = re.compile(
    r"^(?P<name>[\w.-]+)\s+(?:(?P<shortnames>[\w.-]+(?:,\s*[\w.-]+)*)\s+)?"
    r"(?P<version>[\w.-]+(?:/[\w.-]+)?)\s+(?P<scope>true|false)\s+(?P<kind>[\w.-]+)(?:\s|$)",
    re.IGNORECASE,
)


def list_resource_kinds() -> Dict[str, Any]:
    """Return API resources discoverable from the current kube context."""
    raw = kubectl_tool.run_text(["api-resources", "--verbs=list", "-o", "wide"], timeout=20, max_output=0)
    kinds: List[Dict[str, Any]] = []
    if raw:
        for line in raw.splitlines():
            row = _RESOURCE_ROW.match(line.strip())
            if not row:
                continue
            kinds.append(
                {
                    "name": row["name"],
                    "kind": row["kind"],
                    "apiVersion": row["version"],
                    "namespaced": row["scope"].lower() == "true",
                    "shortnames": [alias.strip() for alias in row["shortnames"].split(",")]
                    if row["shortnames"]
                    else [],
                }
            )

    if not kinds:
        fallback = [
            ("pods", "Pod", "v1", True),
            ("deployments", "Deployment", "apps/v1", True),
            ("services", "Service", "v1", True),
            ("configmaps", "ConfigMap", "v1", True),
            ("secrets", "Secret", "v1", True),
            ("nodes", "Node", "v1", False),
            ("namespaces", "Namespace", "v1", False),
        ]
        kinds = [
            {"name": n, "kind": k, "apiVersion": a, "namespaced": ns, "shortnames": []} for n, k, a, ns in fallback
        ]

    kinds.sort(key=lambda r: (not r["namespaced"], r["name"]))
    return {"kinds": kinds, "count": len(kinds)}


def list_resources(
    resource: str = "pods",
    namespace: str = "",
    all_namespaces: bool = True,
    search: str = "",
    status: str = "",
    limit: int = 250,
) -> Dict[str, Any]:
    resource = _safe_token(resource or "pods", "resource")
    namespace = namespace.strip()
    if namespace:
        _safe_token(namespace, "namespace")
    args = ["get", resource]
    if namespace:
        args.extend(["-n", namespace])
    elif all_namespaces and resource.lower() not in _CLUSTER_SCOPED_HINTS:
        args.append("-A")

    data = kubectl_tool.run_json(args, timeout=30)
    used_scope_retry = False
    if data is None and not namespace and "-A" in args:
        used_scope_retry = True
        data = kubectl_tool.run_json(["get", resource], timeout=30)

    if data is None:
        raise RuntimeError("Unable to list resources. Check cluster connectivity and read permissions.")
    rows = [_common_row(item, resource) for item in _items(data)]
    rows = [r for r in rows if _matches(r, search.strip(), status.strip())]
    rows.sort(key=lambda r: (r.get("namespace", ""), r.get("name", "")))
    total = len(rows)
    limit = max(1, min(int(limit or 250), 2000))
    return {
        "resource": resource,
        "namespace": namespace,
        "items": rows[:limit],
        "total": total,
        "truncated": total > limit,
        "scope_retry": used_scope_retry,
    }


def _redact_secret(obj: Dict[str, Any]) -> Dict[str, Any]:
    redacted = copy.deepcopy(obj)
    if str(redacted.get("kind", "")).lower() == "secret":
        if isinstance(redacted.get("data"), dict):
            redacted["data"] = {key: "<hidden>" for key in redacted["data"]}
        if isinstance(redacted.get("stringData"), dict):
            redacted["stringData"] = {key: "<hidden>" for key in redacted["stringData"]}
    return redacted


def _yaml_scalar(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    if text == "":
        return '""'
    if re.fullmatch(r"[A-Za-z0-9_.:/@<>{}-]+", text):
        return text
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _yaml_lines(value: Any, indent: int = 0) -> List[str]:
    pad = " " * indent
    if isinstance(value, dict):
        if not value:
            return [pad + "{}"]
        lines: List[str] = []
        for key, item in value.items():
            key_text = _yaml_scalar(key)
            if isinstance(item, (dict, list)):
                lines.append(f"{pad}{key_text}:")
                lines.extend(_yaml_lines(item, indent + 2))
            else:
                lines.append(f"{pad}{key_text}: {_yaml_scalar(item)}")
        return lines
    if isinstance(value, list):
        if not value:
            return [pad + "[]"]
        lines = []
        for item in value:
            if isinstance(item, (dict, list)):
                lines.append(pad + "-")
                lines.extend(_yaml_lines(item, indent + 2))
            else:
                lines.append(f"{pad}- {_yaml_scalar(item)}")
        return lines
    return [pad + _yaml_scalar(value)]


def _to_yaml(obj: Dict[str, Any]) -> str:
    if yaml is None:
        return "\n".join(_yaml_lines(obj)) + "\n"
    return yaml.safe_dump(obj, sort_keys=False)


def _events_for(namespace: str, name: str) -> List[Dict[str, Any]]:
    if not namespace or not name:
        return []
    data = kubectl_tool.run_json(
        ["get", "events", "-n", namespace, "--field-selector", f"involvedObject.name={name}"],
        timeout=12,
    )
    events = []
    for ev in _items(data):
        events.append(
            {
                "type": ev.get("type", ""),
                "reason": ev.get("reason", ""),
                "message": ev.get("message", ""),
                "ts": ev.get("lastTimestamp")
                or ev.get("eventTime")
                or ev.get("metadata", {}).get("creationTimestamp", ""),
                "count": ev.get("count", 1),
            }
        )
    events.sort(key=lambda e: e.get("ts", ""), reverse=True)
    return events[:25]


def _logs_for_pod(namespace: str, name: str, tail: int) -> List[str]:
    if not namespace or not name:
        return []
    raw = kubectl_tool.run_text(["logs", name, "-n", namespace, f"--tail={max(1, min(tail, 500))}"], timeout=15)
    return raw.splitlines()[-tail:] if raw else []


def get_resource_detail(resource: str, name: str, namespace: str = "", log_tail: int = 80) -> Dict[str, Any]:
    resource = _safe_token(resource or "pods", "resource")
    name = _safe_token(name, "name")
    namespace = namespace.strip()
    if namespace:
        _safe_token(namespace, "namespace")

    args = ["get", resource, name]
    if namespace:
        args.extend(["-n", namespace])
    data = kubectl_tool.run_json(args, timeout=20)
    if not data:
        return {"found": False, "resource": resource, "name": name, "namespace": namespace}

    safe = _redact_secret(data)
    meta = data.get("metadata", {}) or {}
    ns = meta.get("namespace", namespace)
    detail = {
        "found": True,
        "resource": resource,
        "summary": _common_row(data, resource),
        "manifest": safe,
        "yaml": _to_yaml(safe),
        "events": _events_for(ns, name),
        "owners": meta.get("ownerReferences", []) or [],
        "managed_by": (meta.get("labels", {}) or {}).get("app.kubernetes.io/managed-by", ""),
    }
    if resource.lower() in {"pods", "po", "pod"}:
        detail["logs"] = _logs_for_pod(ns, name, log_tail)
    return detail
