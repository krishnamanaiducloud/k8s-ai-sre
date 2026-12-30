"""
GitOps Reconciliation Agent for K8s AI SRE platform.

Compare live cluster state with Helm/ArgoCD/Flux desired state.
Flag shadow deployments (in-cluster but not in Git).
Flag resources in Git that failed to apply, with error context.
"""

import json
import logging
import os
import subprocess
import threading

import kubectl_tool as _kubectl_tool
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple

log = logging.getLogger(__name__)

_ENABLED = os.environ.get("GITOPS_RECONCILE_ENABLED", "true").lower() != "false"
_IGNORED_NS = set(
    s.strip()
    for s in os.environ.get("GITOPS_IGNORED_NS", "kube-system,kube-public,kube-node-lease").split(",")
    if s.strip()
)

_lock = threading.Lock()
_last_analysis: Optional[Dict] = None

# Resources to track for reconciliation
_TRACKED_KINDS = [
    "deployments",
    "statefulsets",
    "daemonsets",
    "services",
    "configmaps",
    "secrets",
    "ingresses",
    "cronjobs",
    "jobs",
    "horizontalpodautoscalers",
    "poddisruptionbudgets",
    "networkpolicies",
    "serviceaccounts",
]

# Known GitOps labels/annotations
_GITOPS_LABELS = {
    "argocd": [
        "app.kubernetes.io/managed-by=Helm",
        "argocd.argoproj.io/instance",
        "app.kubernetes.io/instance",
    ],
    "flux": [
        "fluxcd.io/sync-gc-mark",
        "kustomize.toolkit.fluxcd.io/name",
        "helm.toolkit.fluxcd.io/name",
    ],
    "helm": [
        "app.kubernetes.io/managed-by=Helm",
        "helm.sh/chart",
    ],
}


def _kubectl_json(args: List[str], timeout: int = 30) -> Optional[Dict]:
    """Run kubectl with JSON output."""
    return _kubectl_tool.run_json(args, timeout=timeout)


def _kubectl_text(args: List[str], timeout: int = 30) -> str:
    """Run kubectl returning raw stdout."""
    return _kubectl_tool.run_text(args, timeout=timeout) or ""


# ArgoCDIntegration


def _get_argocd_apps() -> List[Dict]:
    """Get ArgoCD application status via CLI or API."""
    try:
        import argocd_client

        apps = argocd_client.list_applications()
        if apps:
            return apps
    except (ImportError, Exception):
        pass

    # Fallback: ArgoCD CRDs
    data = _kubectl_json(["get", "applications.argoproj.io", "-A", "-o", "json"])
    if not data:
        return []

    apps = []
    for item in data.get("items", []):
        meta = item.get("metadata", {})
        spec = item.get("spec", {})
        status = item.get("status", {})
        sync = status.get("sync", {})
        health = status.get("health", {})
        conditions = status.get("conditions", [])

        errors = []
        for cond in conditions:
            if cond.get("type") in ("ComparisonError", "SyncError", "InvalidSpecError"):
                errors.append(
                    {
                        "type": cond["type"],
                        "message": cond.get("message", ""),
                    }
                )

        # Resources managed by this app
        managed = []
        for res in status.get("resources", []):
            managed.append(
                {
                    "kind": res.get("kind", ""),
                    "namespace": res.get("namespace", ""),
                    "name": res.get("name", ""),
                    "status": res.get("status", ""),
                    "health": res.get("health", {}).get("status", ""),
                    "sync_status": res.get("status", ""),
                }
            )

        apps.append(
            {
                "name": meta.get("name", ""),
                "namespace": meta.get("namespace", ""),
                "project": spec.get("project", "default"),
                "source_repo": spec.get("source", {}).get("repoURL", ""),
                "source_path": spec.get("source", {}).get("path", ""),
                "source_chart": spec.get("source", {}).get("chart", ""),
                "target_revision": spec.get("source", {}).get("targetRevision", ""),
                "dest_namespace": spec.get("destination", {}).get("namespace", ""),
                "sync_status": sync.get("status", "Unknown"),
                "health_status": health.get("status", "Unknown"),
                "revision": sync.get("revision", ""),
                "errors": errors,
                "managed_resources": managed,
                "managed_count": len(managed),
            }
        )

    return apps


# FluxIntegration


def _get_flux_resources() -> List[Dict]:
    """Get Flux Kustomization and HelmRelease status."""
    results = []

    # Flux Kustomizations
    data = _kubectl_json(["get", "kustomizations.kustomize.toolkit.fluxcd.io", "-A", "-o", "json"])
    if data:
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            status = item.get("status", {})
            conditions = status.get("conditions", [])

            ready = False
            message = ""
            for cond in conditions:
                if cond.get("type") == "Ready":
                    ready = cond.get("status") == "True"
                    message = cond.get("message", "")
                    break

            results.append(
                {
                    "type": "Kustomization",
                    "name": meta.get("name", ""),
                    "namespace": meta.get("namespace", ""),
                    "ready": ready,
                    "message": message,
                    "revision": status.get("lastAppliedRevision", ""),
                    "last_attempt": status.get("lastAttemptedRevision", ""),
                }
            )

    # Flux HelmReleases
    data = _kubectl_json(["get", "helmreleases.helm.toolkit.fluxcd.io", "-A", "-o", "json"])
    if data:
        for item in data.get("items", []):
            meta = item.get("metadata", {})
            status = item.get("status", {})
            conditions = status.get("conditions", [])

            ready = False
            message = ""
            for cond in conditions:
                if cond.get("type") == "Ready":
                    ready = cond.get("status") == "True"
                    message = cond.get("message", "")
                    break

            results.append(
                {
                    "type": "HelmRelease",
                    "name": meta.get("name", ""),
                    "namespace": meta.get("namespace", ""),
                    "ready": ready,
                    "message": message,
                    "revision": status.get("lastAppliedRevision", ""),
                    "last_attempt": status.get("lastAttemptedRevision", ""),
                }
            )

    return results


# HelmIntegration


def _get_helm_releases() -> List[Dict]:
    """Get Helm release status via helm CLI."""
    try:
        r = subprocess.run(["helm", "list", "-A", "-o", "json"], capture_output=True, text=True, timeout=30)
        if r.returncode == 0 and r.stdout.strip():
            releases = json.loads(r.stdout)
            return [
                {
                    "name": rel.get("name", ""),
                    "namespace": rel.get("namespace", ""),
                    "revision": rel.get("revision", ""),
                    "status": rel.get("status", ""),
                    "chart": rel.get("chart", ""),
                    "app_version": rel.get("app_version", ""),
                    "updated": rel.get("updated", ""),
                }
                for rel in releases
            ]
    except Exception:
        pass
    return []


# ShadowDeployment Detection


def _detect_shadow_deployments(
    argocd_apps: List[Dict], flux_resources: List[Dict], helm_releases: List[Dict]
) -> List[Dict]:
    """Find resources in-cluster that are NOT managed by any GitOps tool."""
    # Build set of managed resource keys
    managed_keys: Set[str] = set()

    # ArgoCD managed resources
    for app in argocd_apps:
        for res in app.get("managed_resources", []):
            key = f"{res['kind'].lower()}/{res['namespace']}/{res['name']}"
            managed_keys.add(key)

    # Helm releases
    helm_ns_releases: Set[str] = set()
    for rel in helm_releases:
        helm_ns_releases.add(f"{rel['namespace']}/{rel['name']}")

    shadows = []

    # Check live deployments, statefulsets, daemonsets
    for kind in ["deployments", "statefulsets", "daemonsets"]:
        data = _kubectl_json(["get", kind, "-A", "-o", "json"])
        if not data:
            continue

        for item in data.get("items", []):
            meta = item.get("metadata", {})
            ns = meta.get("namespace", "")
            if ns in _IGNORED_NS:
                continue
            name = meta.get("name", "")
            labels = meta.get("labels", {})
            annotations = meta.get("annotations", {})

            # Check if managed by any GitOps tool
            key = f"{kind[:-1]}/{ns}/{name}"  # remove trailing 's'
            is_managed = key in managed_keys

            # Check Helm labels
            if not is_managed:
                if labels.get("app.kubernetes.io/managed-by") == "Helm":
                    is_managed = True
                if annotations.get("meta.helm.sh/release-name"):
                    is_managed = True

            # Check Flux labels
            if not is_managed:
                for flux_label in ["kustomize.toolkit.fluxcd.io/name", "helm.toolkit.fluxcd.io/name"]:
                    if flux_label in labels or flux_label in annotations:
                        is_managed = True
                        break

            # Check ArgoCD labels
            if not is_managed:
                if "argocd.argoproj.io/instance" in labels:
                    is_managed = True

            if not is_managed:
                replicas = item.get("spec", {}).get("replicas", 0)
                ready = item.get("status", {}).get("readyReplicas", 0)
                created = meta.get("creationTimestamp", "")

                shadows.append(
                    {
                        "kind": kind.rstrip("s").capitalize(),
                        "namespace": ns,
                        "name": name,
                        "replicas": replicas,
                        "ready": ready,
                        "created": created,
                        "labels": dict(list(labels.items())[:5]),
                        "severity": "high" if replicas > 0 else "medium",
                        "reason": "Not managed by any GitOps tool (ArgoCD/Flux/Helm)",
                    }
                )

    shadows.sort(key=lambda x: (0 if x["severity"] == "high" else 1, x["namespace"]))
    return shadows


# FailedApply Detection


def _detect_failed_applies(argocd_apps: List[Dict], flux_resources: List[Dict]) -> List[Dict]:
    """Find resources in Git that failed to apply."""
    failures = []

    # ArgoCD sync failures
    for app in argocd_apps:
        if app["sync_status"] == "OutOfSync":
            failures.append(
                {
                    "source": "ArgoCD",
                    "app": app["name"],
                    "namespace": app.get("dest_namespace", ""),
                    "sync_status": app["sync_status"],
                    "health_status": app["health_status"],
                    "repo": app.get("source_repo", ""),
                    "path": app.get("source_path", ""),
                    "revision": app.get("revision", ""),
                    "errors": app.get("errors", []),
                    "severity": "critical" if app["health_status"] == "Degraded" else "high",
                }
            )

        # Individual resource failures within synced apps
        for res in app.get("managed_resources", []):
            if res.get("status") == "OutOfSync" or res.get("health") in ("Degraded", "Missing"):
                failures.append(
                    {
                        "source": "ArgoCD",
                        "app": app["name"],
                        "namespace": res.get("namespace", ""),
                        "kind": res.get("kind", ""),
                        "name": res.get("name", ""),
                        "sync_status": res.get("sync_status", ""),
                        "health": res.get("health", ""),
                        "errors": [],
                        "severity": "high" if res.get("health") == "Degraded" else "medium",
                    }
                )

    # Flux failures
    for res in flux_resources:
        if not res["ready"]:
            failures.append(
                {
                    "source": "Flux",
                    "type": res["type"],
                    "name": res["name"],
                    "namespace": res["namespace"],
                    "ready": False,
                    "message": res["message"],
                    "revision": res.get("revision", ""),
                    "last_attempt": res.get("last_attempt", ""),
                    "errors": [{"type": "ReconcileError", "message": res["message"]}] if res["message"] else [],
                    "severity": "high",
                }
            )

    failures.sort(key=lambda x: 0 if x["severity"] == "critical" else 1 if x["severity"] == "high" else 2)
    return failures


# DriftDetection


def _detect_config_drift(argocd_apps: List[Dict]) -> List[Dict]:
    """Detect configuration drift between live and desired state."""
    drifts = []
    for app in argocd_apps:
        if app["sync_status"] != "Synced":
            for res in app.get("managed_resources", []):
                if res.get("status") == "OutOfSync":
                    drifts.append(
                        {
                            "app": app["name"],
                            "kind": res.get("kind", ""),
                            "namespace": res.get("namespace", ""),
                            "name": res.get("name", ""),
                            "source_repo": app.get("source_repo", ""),
                            "target_revision": app.get("target_revision", ""),
                        }
                    )
    return drifts


# MainAnalysis


def run_analysis() -> Dict:
    global _last_analysis
    now = datetime.now(timezone.utc).isoformat()

    argocd_apps = _get_argocd_apps()
    flux_resources = _get_flux_resources()
    helm_releases = _get_helm_releases()

    shadows = _detect_shadow_deployments(argocd_apps, flux_resources, helm_releases)
    failed = _detect_failed_applies(argocd_apps, flux_resources)
    drifts = _detect_config_drift(argocd_apps)

    # Stats
    argo_synced = len([a for a in argocd_apps if a["sync_status"] == "Synced"])
    argo_outofsync = len([a for a in argocd_apps if a["sync_status"] == "OutOfSync"])
    argo_healthy = len([a for a in argocd_apps if a["health_status"] == "Healthy"])
    argo_degraded = len([a for a in argocd_apps if a["health_status"] == "Degraded"])
    flux_ready = len([f for f in flux_resources if f["ready"]])
    flux_failed = len([f for f in flux_resources if not f["ready"]])
    helm_deployed = len([h for h in helm_releases if h["status"] == "deployed"])
    helm_failed = len([h for h in helm_releases if h["status"] != "deployed"])

    analysis = {
        "ts": now,
        "argocd": {
            "apps": argocd_apps,
            "total": len(argocd_apps),
            "synced": argo_synced,
            "out_of_sync": argo_outofsync,
            "healthy": argo_healthy,
            "degraded": argo_degraded,
        },
        "flux": {"resources": flux_resources, "total": len(flux_resources), "ready": flux_ready, "failed": flux_failed},
        "helm": {
            "releases": helm_releases,
            "total": len(helm_releases),
            "deployed": helm_deployed,
            "failed": helm_failed,
        },
        "shadows": shadows,
        "shadow_count": len(shadows),
        "failed_applies": failed,
        "failed_count": len(failed),
        "drifts": drifts,
        "drift_count": len(drifts),
    }

    with _lock:
        _last_analysis = analysis
    log.info(
        "gitops_reconcile: %d ArgoCD apps, %d Flux, %d Helm, %d shadows, %d failed, %d drifts",
        len(argocd_apps),
        len(flux_resources),
        len(helm_releases),
        len(shadows),
        len(failed),
        len(drifts),
    )
    return analysis


def get_last_analysis() -> Optional[Dict]:
    return _last_analysis


def get_summary() -> Dict:
    if not _last_analysis:
        return {"scanned": False}
    a = _last_analysis
    return {
        "scanned": True,
        "ts": a["ts"],
        "argocd_total": a["argocd"]["total"],
        "argocd_synced": a["argocd"]["synced"],
        "argocd_outofsync": a["argocd"]["out_of_sync"],
        "argocd_degraded": a["argocd"]["degraded"],
        "flux_total": a["flux"]["total"],
        "flux_ready": a["flux"]["ready"],
        "flux_failed": a["flux"]["failed"],
        "helm_total": a["helm"]["total"],
        "helm_deployed": a["helm"]["deployed"],
        "shadow_count": a["shadow_count"],
        "failed_count": a["failed_count"],
        "drift_count": a["drift_count"],
    }


def get_shadows() -> List[Dict]:
    return _last_analysis.get("shadows", []) if _last_analysis else []


def get_failed_applies() -> List[Dict]:
    return _last_analysis.get("failed_applies", []) if _last_analysis else []


def build_llm_summary() -> str:
    a = _last_analysis
    if not a:
        return "GITOPS RECONCILE: No data. Run analysis first."
    lines = [
        f"GITOPS RECONCILIATION — {a['ts'][:16]}",
        f"\nARGOCD: {a['argocd']['total']} apps ({a['argocd']['synced']} synced, "
        f"{a['argocd']['out_of_sync']} OutOfSync, {a['argocd']['degraded']} degraded)",
        f"FLUX: {a['flux']['total']} ({a['flux']['ready']} ready, {a['flux']['failed']} failed)",
        f"HELM: {a['helm']['total']} ({a['helm']['deployed']} deployed)",
        f"\nSHADOW DEPLOYMENTS: {a['shadow_count']}",
    ]
    for s in a.get("shadows", [])[:10]:
        lines.append(f"  {s['kind']} {s['namespace']}/{s['name']} replicas={s['replicas']}")
    lines.append(f"\nFAILED APPLIES: {a['failed_count']}")
    for f in a.get("failed_applies", [])[:10]:
        lines.append(f"  [{f['source']}] {f.get('app', f.get('name', ''))} — {f['severity']}")
        for e in f.get("errors", [])[:2]:
            lines.append(f"    {e.get('type', '')}: {e.get('message', '')[:150]}")
    if a.get("drifts"):
        lines.append(f"\nCONFIG DRIFTS: {a['drift_count']}")
        for d in a["drifts"][:10]:
            lines.append(f"  {d['kind']} {d['namespace']}/{d['name']} (app={d['app']})")
    return "\n".join(lines)


def is_enabled() -> bool:
    return _ENABLED
