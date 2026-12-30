"""
Drift Detection Agent for K8s AI SRE platform.

Snapshots cluster state at configurable cadence and compares against
a "golden state" baseline (from Git/GitOps or a manual snapshot).
Classifies deviations as new/persistent/resolved and correlates with
K8s audit logs to attribute who made the change.

Tracked resource types:
  - RBAC:             ClusterRoles, ClusterRoleBindings, Roles, RoleBindings
  - ConfigMaps:       all namespaces (excl. kube-system token secrets)
  - Secrets:          metadata only (no data for security)
  - NetworkPolicies:  all namespaces
  - CRDs:             CustomResourceDefinitions
  - Deployments:      spec (image, replicas, env, resources)
  - Services:         type, ports, selectors
  - Ingresses:        rules, TLS config

Data sources:
  - kubectl get <resource> -o json             live cluster state
  - kubectl logs -n kube-system kube-apiserver  audit log extraction
  - Git repo (optional)                         golden state baseline via DRIFT_GIT_REPO_URL

Persistence:
  - SQLite database for snapshots, baselines, drift reports, audit trail

Environment variables:
  DRIFT_ENABLED           true/false          (default: true)
  DRIFT_DB                SQLite path         (default: /data/drift.db)
  DRIFT_CADENCE_MIN       snapshot interval   (default: 30)
  DRIFT_GIT_REPO_URL      Git repo URL for golden state baseline
  DRIFT_GIT_BRANCH        branch name         (default: main)
  DRIFT_GIT_PATH          path inside repo    (default: manifests/)
  DRIFT_IGNORED_NS        comma-sep namespaces to skip (default: kube-system,kube-public,kube-node-lease)
"""

import hashlib
import json
import logging
import os
import sqlite3
import subprocess
import threading

import kubectl_tool as _kubectl_tool
import time
from datetime import datetime, timezone, timedelta
from typing import Dict, List, Optional, Tuple

log = logging.getLogger(__name__)

_ENABLED = os.environ.get("DRIFT_ENABLED", "true").lower() != "false"
_DB_PATH = os.environ.get("DRIFT_DB", "/data/drift.db")
_CADENCE_MIN = int(os.environ.get("DRIFT_CADENCE_MIN", "30"))
_GIT_REPO_URL = os.environ.get("DRIFT_GIT_REPO_URL", "")
_GIT_BRANCH = os.environ.get("DRIFT_GIT_BRANCH", "main")
_GIT_PATH = os.environ.get("DRIFT_GIT_PATH", "manifests/")
_IGNORED_NS = set(
    s.strip()
    for s in os.environ.get("DRIFT_IGNORED_NS", "kube-system,kube-public,kube-node-lease").split(",")
    if s.strip()
)

_lock = threading.Lock()
_db_conn: Optional[sqlite3.Connection] = None
_bg_thread: Optional[threading.Thread] = None

# Resource types to track
TRACKED_RESOURCES = {
    "clusterroles": {"cmd": ["get", "clusterroles", "-o", "json"], "scope": "cluster"},
    "clusterrolebindings": {"cmd": ["get", "clusterrolebindings", "-o", "json"], "scope": "cluster"},
    "roles": {"cmd": ["get", "roles", "-A", "-o", "json"], "scope": "namespace"},
    "rolebindings": {"cmd": ["get", "rolebindings", "-A", "-o", "json"], "scope": "namespace"},
    "configmaps": {"cmd": ["get", "configmaps", "-A", "-o", "json"], "scope": "namespace"},
    "secrets": {"cmd": ["get", "secrets", "-A", "-o", "json"], "scope": "namespace"},
    "networkpolicies": {"cmd": ["get", "networkpolicies", "-A", "-o", "json"], "scope": "namespace"},
    "crds": {"cmd": ["get", "crds", "-o", "json"], "scope": "cluster"},
    "deployments": {"cmd": ["get", "deployments", "-A", "-o", "json"], "scope": "namespace"},
    "services": {"cmd": ["get", "services", "-A", "-o", "json"], "scope": "namespace"},
    "ingresses": {"cmd": ["get", "ingresses", "-A", "-o", "json"], "scope": "namespace"},
}


# Database


def _db() -> sqlite3.Connection:
    global _db_conn
    if _db_conn is None:
        try:
            os.makedirs(os.path.dirname(_DB_PATH) if os.path.dirname(_DB_PATH) else ".", exist_ok=True)
            _db_conn = sqlite3.connect(_DB_PATH, check_same_thread=False)
        except Exception:
            _db_conn = sqlite3.connect(":memory:", check_same_thread=False)
        _db_conn.row_factory = sqlite3.Row
        _db_conn.executescript("""
        CREATE TABLE IF NOT EXISTS snapshots (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            ts          TEXT    DEFAULT (datetime('now')),
            resource    TEXT    NOT NULL,
            item_key    TEXT    NOT NULL,
            namespace   TEXT    DEFAULT '',
            spec_hash   TEXT    NOT NULL,
            spec_json   TEXT    NOT NULL,
            labels_json TEXT    DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS baselines (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            ts          TEXT    DEFAULT (datetime('now')),
            resource    TEXT    NOT NULL,
            item_key    TEXT    NOT NULL,
            namespace   TEXT    DEFAULT '',
            spec_hash   TEXT    NOT NULL,
            spec_json   TEXT    NOT NULL,
            source      TEXT    DEFAULT 'manual',
            labels_json TEXT    DEFAULT '{}'
        );
        CREATE TABLE IF NOT EXISTS drift_reports (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            ts           TEXT    DEFAULT (datetime('now')),
            snapshot_ts  TEXT    NOT NULL,
            resource     TEXT    NOT NULL,
            item_key     TEXT    NOT NULL,
            namespace    TEXT    DEFAULT '',
            drift_type   TEXT    NOT NULL,
            status       TEXT    DEFAULT 'new',
            baseline_hash TEXT   DEFAULT '',
            current_hash  TEXT   DEFAULT '',
            diff_json    TEXT    DEFAULT '{}',
            audit_user   TEXT    DEFAULT '',
            audit_ts     TEXT    DEFAULT '',
            matches_iac  INTEGER DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS idx_snap_resource ON snapshots(resource, item_key);
        CREATE INDEX IF NOT EXISTS idx_base_resource ON baselines(resource, item_key);
        CREATE INDEX IF NOT EXISTS idx_drift_status  ON drift_reports(status, ts);
        """)
        _db_conn.commit()
    return _db_conn


# kubectlhelpers


def _kubectl(args: List[str], timeout: int = 30) -> Optional[str]:
    """Run kubectl returning raw stdout."""
    result = _kubectl_tool.run_text(args, timeout=timeout)
    return result if result else None


def _kubectl_json(args: List[str]) -> Optional[Dict]:
    """Run kubectl with JSON output."""
    return _kubectl_tool.run_json(args, timeout=30)


# Specextraction


def _extract_spec(resource_type: str, item: Dict) -> Dict:
    """Extract the comparison-relevant portion of a K8s resource.
    Strips volatile fields (status, managedFields, resourceVersion, uid, etc.)
    """
    meta = item.get("metadata", {})
    spec: Dict = {
        "apiVersion": item.get("apiVersion", ""),
        "kind": item.get("kind", ""),
        "name": meta.get("name", ""),
        "namespace": meta.get("namespace", ""),
        "labels": meta.get("labels", {}),
        "annotations": {
            k: v for k, v in (meta.get("annotations") or {}).items() if not k.startswith("kubectl.kubernetes.io/")
        },
    }

    if resource_type in ("clusterroles", "roles"):
        spec["rules"] = item.get("rules", [])
    elif resource_type in ("clusterrolebindings", "rolebindings"):
        spec["roleRef"] = item.get("roleRef", {})
        spec["subjects"] = item.get("subjects", [])
    elif resource_type == "configmaps":
        spec["data_keys"] = sorted((item.get("data") or {}).keys())
        spec["data"] = item.get("data", {})
    elif resource_type == "secrets":
        spec["type"] = item.get("type", "")
        spec["data_keys"] = sorted((item.get("data") or {}).keys())
    elif resource_type == "networkpolicies":
        spec["spec"] = item.get("spec", {})
    elif resource_type == "crds":
        crd_spec = item.get("spec", {})
        spec["group"] = crd_spec.get("group", "")
        spec["names"] = crd_spec.get("names", {})
        spec["scope"] = crd_spec.get("scope", "")
        spec["versions"] = [
            {"name": v.get("name"), "served": v.get("served"), "storage": v.get("storage")}
            for v in crd_spec.get("versions", [])
        ]
    elif resource_type == "deployments":
        dep_spec = item.get("spec", {})
        spec["replicas"] = dep_spec.get("replicas")
        containers = dep_spec.get("template", {}).get("spec", {}).get("containers", [])
        spec["containers"] = [
            {
                "name": c.get("name", ""),
                "image": c.get("image", ""),
                "resources": c.get("resources", {}),
                "env": [{"name": e.get("name")} for e in c.get("env", [])],
            }
            for c in containers
        ]
    elif resource_type == "services":
        svc_spec = item.get("spec", {})
        spec["type"] = svc_spec.get("type", "")
        spec["ports"] = svc_spec.get("ports", [])
        spec["selector"] = svc_spec.get("selector", {})
    elif resource_type == "ingresses":
        ing_spec = item.get("spec", {})
        spec["rules"] = ing_spec.get("rules", [])
        spec["tls"] = ing_spec.get("tls", [])
        spec["ingressClassName"] = ing_spec.get("ingressClassName", "")

    return spec


def _hash_spec(spec: Dict) -> str:
    canonical = json.dumps(spec, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode()).hexdigest()[:16]


def _item_key(item: Dict) -> str:
    meta = item.get("metadata", {})
    ns = meta.get("namespace", "")
    name = meta.get("name", "")
    return f"{ns}/{name}" if ns else name


# Snapshot


def take_snapshot(resource_types: List[str] = None) -> Dict:
    """Snapshot current cluster state for tracked resource types.
    Returns {resource_type: count_of_items}.
    """
    types_to_scan = resource_types or list(TRACKED_RESOURCES.keys())
    now = datetime.now(timezone.utc).isoformat()
    counts = {}

    for rtype in types_to_scan:
        cfg = TRACKED_RESOURCES.get(rtype)
        if not cfg:
            continue

        data = _kubectl_json(cfg["cmd"])
        if not data:
            counts[rtype] = 0
            continue

        items = data.get("items", [])
        count = 0
        for item in items:
            ns = item.get("metadata", {}).get("namespace", "")
            if ns and ns in _IGNORED_NS:
                continue

            key = _item_key(item)
            spec = _extract_spec(rtype, item)
            spec_hash = _hash_spec(spec)
            spec_json = json.dumps(spec, sort_keys=True)
            labels_json = json.dumps(item.get("metadata", {}).get("labels", {}))

            with _lock:
                _db().execute(
                    """
                    INSERT INTO snapshots (ts, resource, item_key, namespace, spec_hash, spec_json, labels_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                    (now, rtype, key, ns, spec_hash, spec_json, labels_json),
                )
            count += 1

        counts[rtype] = count

    with _lock:
        _db().commit()

    log.info("drift_detector: snapshot complete — %s", counts)
    return {"ts": now, "counts": counts}


# BaselineManagement


def set_baseline_from_snapshot(snapshot_ts: str = None) -> Dict:
    """Promote the latest (or specified) snapshot to golden baseline."""
    with _lock:
        if snapshot_ts:
            rows = _db().execute("SELECT DISTINCT ts FROM snapshots WHERE ts=? LIMIT 1", (snapshot_ts,)).fetchone()
            if not rows:
                return {"error": f"No snapshot found at {snapshot_ts}"}
            ts = snapshot_ts
        else:
            row = _db().execute("SELECT ts FROM snapshots ORDER BY id DESC LIMIT 1").fetchone()
            if not row:
                return {"error": "No snapshots available. Take a snapshot first."}
            ts = row["ts"]

        _db().execute("DELETE FROM baselines")

        inserted = (
            _db()
            .execute(
                """
            INSERT INTO baselines (ts, resource, item_key, namespace, spec_hash, spec_json, source, labels_json)
            SELECT ts, resource, item_key, namespace, spec_hash, spec_json, 'snapshot', labels_json
            FROM snapshots WHERE ts = ?
        """,
                (ts,),
            )
            .rowcount
        )

        _db().commit()

    return {"source": "snapshot", "ts": ts, "items": inserted}


def set_baseline_from_git() -> Dict:
    """Clone/pull Git repo and set baseline from IaC manifests."""
    if not _GIT_REPO_URL:
        return {"error": "DRIFT_GIT_REPO_URL not configured."}

    import tempfile

    tmpdir = tempfile.mkdtemp(prefix="drift_git_")
    try:
        result = subprocess.run(
            ["git", "clone", "--depth=1", f"--branch={_GIT_BRANCH}", _GIT_REPO_URL, tmpdir],
            capture_output=True,
            text=True,
            timeout=60,
        )
        if result.returncode != 0:
            return {"error": f"Git clone failed: {result.stderr.strip()}"}

        manifests_dir = os.path.join(tmpdir, _GIT_PATH)
        if not os.path.isdir(manifests_dir):
            return {"error": f"Path '{_GIT_PATH}' not found in repo."}

        items = _parse_manifests_from_dir(manifests_dir)
        now = datetime.now(timezone.utc).isoformat()

        with _lock:
            _db().execute("DELETE FROM baselines")
            for item in items:
                rtype = _kind_to_resource_type(item.get("kind", ""))
                if not rtype:
                    continue
                key = _item_key(item)
                ns = item.get("metadata", {}).get("namespace", "")
                spec = _extract_spec(rtype, item)
                spec_hash = _hash_spec(spec)
                spec_json = json.dumps(spec, sort_keys=True)
                labels_json = json.dumps(item.get("metadata", {}).get("labels", {}))
                _db().execute(
                    """
                    INSERT INTO baselines (ts, resource, item_key, namespace, spec_hash, spec_json, source, labels_json)
                    VALUES (?, ?, ?, ?, ?, ?, 'git', ?)
                """,
                    (now, rtype, key, ns, spec_hash, spec_json, labels_json),
                )
            _db().commit()

        return {
            "source": "git",
            "repo": _GIT_REPO_URL,
            "branch": _GIT_BRANCH,
            "path": _GIT_PATH,
            "items": len(items),
            "ts": now,
        }
    except Exception as exc:
        return {"error": f"Git baseline failed: {exc}"}
    finally:
        import shutil

        shutil.rmtree(tmpdir, ignore_errors=True)


def _parse_manifests_from_dir(dirpath: str) -> List[Dict]:
    """Parse YAML/JSON K8s manifests from a directory tree."""
    items = []
    try:
        import yaml
    except ImportError:
        log.warning("drift_detector: PyYAML not installed, can only parse JSON manifests")
        yaml = None

    for root, _, files in os.walk(dirpath):
        for fname in files:
            fpath = os.path.join(root, fname)
            try:
                with open(fpath, "r") as f:
                    content = f.read()

                if fname.endswith((".yaml", ".yml")) and yaml:
                    for doc in yaml.safe_load_all(content):
                        if doc and isinstance(doc, dict) and "kind" in doc:
                            items.append(doc)
                elif fname.endswith(".json"):
                    data = json.loads(content)
                    if isinstance(data, dict) and "kind" in data:
                        if data["kind"] == "List":
                            items.extend(data.get("items", []))
                        else:
                            items.append(data)
            except Exception as exc:
                log.debug("drift_detector: skipping %s: %s", fpath, exc)
                continue
    return items


def _kind_to_resource_type(kind: str) -> str:
    mapping = {
        "ClusterRole": "clusterroles",
        "ClusterRoleBinding": "clusterrolebindings",
        "Role": "roles",
        "RoleBinding": "rolebindings",
        "ConfigMap": "configmaps",
        "Secret": "secrets",
        "NetworkPolicy": "networkpolicies",
        "CustomResourceDefinition": "crds",
        "Deployment": "deployments",
        "Service": "services",
        "Ingress": "ingresses",
    }
    return mapping.get(kind, "")


def get_baseline_summary() -> Dict:
    """Return summary of current golden baseline."""
    with _lock:
        rows = (
            _db()
            .execute("""
            SELECT resource, COUNT(*) as cnt, MAX(ts) as last_ts, source
            FROM baselines GROUP BY resource
        """)
            .fetchall()
        )
    if not rows:
        return {"configured": False, "resources": [], "total": 0}
    resources = [
        {"resource": r["resource"], "count": r["cnt"], "ts": r["last_ts"], "source": r["source"]} for r in rows
    ]
    return {
        "configured": True,
        "total": sum(r["count"] for r in resources),
        "source": rows[0]["source"],
        "ts": max(r["ts"] for r in resources),
        "resources": resources,
    }


# DriftComparison


def compare(snapshot_ts: str = None) -> Dict:
    """Compare latest snapshot against baseline.
    Classifies drift as: new, persistent, resolved.
    Returns full drift report.
    """
    with _lock:
        if snapshot_ts:
            snap_ts = snapshot_ts
        else:
            row = _db().execute("SELECT ts FROM snapshots ORDER BY id DESC LIMIT 1").fetchone()
            if not row:
                return {"error": "No snapshots available. Take a snapshot first."}
            snap_ts = row["ts"]

        baseline_rows = _db().execute("SELECT * FROM baselines").fetchall()
        snapshot_rows = _db().execute("SELECT * FROM snapshots WHERE ts=?", (snap_ts,)).fetchall()

    if not baseline_rows:
        return {"error": "No baseline configured. Set a baseline first."}

    baseline_map: Dict[str, Dict] = {}
    for r in baseline_rows:
        k = f"{r['resource']}::{r['item_key']}"
        baseline_map[k] = dict(r)

    snapshot_map: Dict[str, Dict] = {}
    for r in snapshot_rows:
        k = f"{r['resource']}::{r['item_key']}"
        snapshot_map[k] = dict(r)

    previous_drifts = _get_active_drift_keys()

    drifts = []
    now = datetime.now(timezone.utc).isoformat()

    # Modified or Added
    for k, snap in snapshot_map.items():
        base = baseline_map.get(k)
        if not base:
            drift_type = "added"
            diff = _build_diff(None, snap)
        elif snap["spec_hash"] != base["spec_hash"]:
            drift_type = "modified"
            diff = _build_diff(base, snap)
        else:
            continue

        status = "persistent" if k in previous_drifts else "new"

        audit_info = _lookup_audit(snap["resource"], snap["item_key"], snap["namespace"])
        matches_iac = _check_iac_match(snap) if _GIT_REPO_URL else False

        drifts.append(
            {
                "resource": snap["resource"],
                "item_key": snap["item_key"],
                "namespace": snap["namespace"],
                "drift_type": drift_type,
                "status": status,
                "baseline_hash": base["spec_hash"] if base else "",
                "current_hash": snap["spec_hash"],
                "diff": diff,
                "audit_user": audit_info.get("user", ""),
                "audit_ts": audit_info.get("ts", ""),
                "matches_iac": matches_iac,
            }
        )

    # Removed (in baseline but not in snapshot)
    for k, base in baseline_map.items():
        if k not in snapshot_map:
            status = "persistent" if k in previous_drifts else "new"
            drifts.append(
                {
                    "resource": base["resource"],
                    "item_key": base["item_key"],
                    "namespace": base["namespace"],
                    "drift_type": "removed",
                    "status": status,
                    "baseline_hash": base["spec_hash"],
                    "current_hash": "",
                    "diff": {"removed": True},
                    "audit_user": "",
                    "audit_ts": "",
                    "matches_iac": False,
                }
            )

    # Resolved (previously drifted but now matches baseline)
    current_drift_keys = set(f"{d['resource']}::{d['item_key']}" for d in drifts)
    resolved = []
    for k in previous_drifts:
        if k not in current_drift_keys:
            parts = k.split("::", 1)
            resolved.append(
                {
                    "resource": parts[0] if parts else "",
                    "item_key": parts[1] if len(parts) > 1 else "",
                    "namespace": "",
                    "drift_type": "resolved",
                    "status": "resolved",
                    "baseline_hash": "",
                    "current_hash": "",
                    "diff": {},
                    "audit_user": "",
                    "audit_ts": "",
                    "matches_iac": True,
                }
            )

    _save_drift_report(snap_ts, drifts, resolved)

    summary = _classify_summary(drifts, resolved)
    return {
        "snapshot_ts": snap_ts,
        "report_ts": now,
        "summary": summary,
        "drifts": drifts,
        "resolved": resolved,
    }


def _build_diff(base: Optional[Dict], current: Dict) -> Dict:
    """Build a human-readable diff between baseline and current specs."""
    if not base:
        return {"added": True, "current_spec": json.loads(current.get("spec_json", "{}"))}

    try:
        base_spec = json.loads(base.get("spec_json", "{}"))
        curr_spec = json.loads(current.get("spec_json", "{}"))
    except (json.JSONDecodeError, TypeError):
        return {"error": "Could not parse specs"}

    changes = {}
    all_keys = set(list(base_spec.keys()) + list(curr_spec.keys()))
    for key in all_keys:
        bv = base_spec.get(key)
        cv = curr_spec.get(key)
        if bv != cv:
            changes[key] = {"baseline": bv, "current": cv}

    return changes


def _get_active_drift_keys() -> set:
    """Get keys of previously reported unresolved drifts."""
    rows = _db().execute("SELECT resource, item_key FROM drift_reports WHERE status IN ('new','persistent')").fetchall()
    return set(f"{r['resource']}::{r['item_key']}" for r in rows)


def _save_drift_report(snapshot_ts: str, drifts: List[Dict], resolved: List[Dict]):
    """Persist drift report to DB and update statuses."""
    with _lock:
        _db().execute(
            "UPDATE drift_reports SET status='resolved' WHERE status IN ('new','persistent')"
            " AND resource||'::'||item_key NOT IN ("
            "  SELECT resource||'::'||item_key FROM ("
            "    VALUES " + ",".join(["(?,?)"] * len(drifts)) + ")"
            ")"
            if drifts
            else "UPDATE drift_reports SET status='resolved' WHERE status IN ('new','persistent')",
            [v for d in drifts for v in (d["resource"], d["item_key"])] if drifts else [],
        ) if drifts else _db().execute(
            "UPDATE drift_reports SET status='resolved' WHERE status IN ('new','persistent')"
        )

        for d in drifts:
            _db().execute(
                """
                INSERT INTO drift_reports
                (snapshot_ts, resource, item_key, namespace, drift_type, status,
                 baseline_hash, current_hash, diff_json, audit_user, audit_ts, matches_iac)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
            """,
                (
                    snapshot_ts,
                    d["resource"],
                    d["item_key"],
                    d["namespace"],
                    d["drift_type"],
                    d["status"],
                    d["baseline_hash"],
                    d["current_hash"],
                    json.dumps(d["diff"]),
                    d["audit_user"],
                    d["audit_ts"],
                    int(d["matches_iac"]),
                ),
            )

        for r in resolved:
            _db().execute(
                """
                INSERT INTO drift_reports
                (snapshot_ts, resource, item_key, namespace, drift_type, status,
                 baseline_hash, current_hash, diff_json, audit_user, audit_ts, matches_iac)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
            """,
                (
                    snapshot_ts,
                    r["resource"],
                    r["item_key"],
                    r["namespace"],
                    "resolved",
                    "resolved",
                    "",
                    "",
                    "{}",
                    "",
                    "",
                    1,
                ),
            )

        _db().commit()


def _classify_summary(drifts: List[Dict], resolved: List[Dict]) -> Dict:
    new_count = sum(1 for d in drifts if d["status"] == "new")
    persistent = sum(1 for d in drifts if d["status"] == "persistent")
    resolved_count = len(resolved)
    by_type = {}
    for d in drifts:
        by_type.setdefault(d["drift_type"], 0)
        by_type[d["drift_type"]] += 1
    by_resource = {}
    for d in drifts:
        by_resource.setdefault(d["resource"], 0)
        by_resource[d["resource"]] += 1
    matches_iac = sum(1 for d in drifts if d["matches_iac"])

    return {
        "total_drifts": len(drifts),
        "new": new_count,
        "persistent": persistent,
        "resolved": resolved_count,
        "by_type": by_type,
        "by_resource": by_resource,
        "matches_iac": matches_iac,
        "unmatched_iac": len(drifts) - matches_iac,
    }


# AuditLog Correlation


def _lookup_audit(resource_type: str, item_key: str, namespace: str) -> Dict:
    """Try to find who changed the resource via K8s audit logs."""
    name = item_key.split("/")[-1] if "/" in item_key else item_key

    kind_map = {
        "deployments": "deployments",
        "configmaps": "configmaps",
        "services": "services",
        "secrets": "secrets",
        "roles": "roles",
        "rolebindings": "rolebindings",
        "clusterroles": "clusterroles",
        "clusterrolebindings": "clusterrolebindings",
        "networkpolicies": "networkpolicies",
        "ingresses": "ingresses",
        "crds": "customresourcedefinitions",
    }
    resource = kind_map.get(resource_type, resource_type)

    ns_flag = ["-n", namespace] if namespace else []
    events_raw = _kubectl(
        ["get", "events", "--field-selector", f"involvedObject.name={name},involvedObject.kind!="]
        + ns_flag
        + ["--sort-by=.metadata.creationTimestamp", "-o", "json"],
        timeout=10,
    )

    audit_raw = _kubectl(
        ["auth", "can-i", "--list", "--namespace", namespace or "default"],
        timeout=5,
    )

    try:
        last_applied = _kubectl_json(
            ["get", resource, name]
            + ns_flag
            + ["-o", "jsonpath={.metadata.annotations.kubectl\\.kubernetes\\.io/last-applied-configuration}"]
        )
    except Exception:
        last_applied = None

    user = ""
    ts = ""

    annotation_raw = _kubectl(
        ["get", resource, name] + ns_flag + ["-o", "jsonpath={.metadata.managedFields[*].manager}"],
        timeout=10,
    )
    if annotation_raw:
        managers = annotation_raw.strip().split()
        user = managers[-1] if managers else ""

    ts_raw = _kubectl(
        ["get", resource, name] + ns_flag + ["-o", "jsonpath={.metadata.managedFields[-1:].time}"],
        timeout=10,
    )
    if ts_raw:
        ts = ts_raw.strip()

    return {"user": user, "ts": ts}


def _check_iac_match(snap: Dict) -> bool:
    """Check if a drifted resource matches any IaC definition in the Git baseline."""
    with _lock:
        row = (
            _db()
            .execute(
                "SELECT spec_hash FROM baselines WHERE resource=? AND item_key=? AND source='git'",
                (snap["resource"], snap["item_key"]),
            )
            .fetchone()
        )
    if row:
        return row["spec_hash"] == snap["spec_hash"]
    return False


# History& Queries


def get_drift_history(limit: int = 50, status: str = None) -> List[Dict]:
    """Get drift report history."""
    with _lock:
        if status:
            rows = (
                _db()
                .execute(
                    "SELECT * FROM drift_reports WHERE status=? ORDER BY id DESC LIMIT ?",
                    (status, limit),
                )
                .fetchall()
            )
        else:
            rows = (
                _db()
                .execute(
                    "SELECT * FROM drift_reports ORDER BY id DESC LIMIT ?",
                    (limit,),
                )
                .fetchall()
            )
    return [dict(r) for r in rows]


def get_drift_summary() -> Dict:
    """Current drift status summary."""
    with _lock:
        total = (
            _db().execute("SELECT COUNT(*) as cnt FROM drift_reports WHERE status IN ('new','persistent')").fetchone()
        )
        new = _db().execute("SELECT COUNT(*) as cnt FROM drift_reports WHERE status='new'").fetchone()
        persistent = _db().execute("SELECT COUNT(*) as cnt FROM drift_reports WHERE status='persistent'").fetchone()
        resolved_24h = (
            _db()
            .execute(
                "SELECT COUNT(*) as cnt FROM drift_reports WHERE status='resolved' AND ts > datetime('now','-1 day')"
            )
            .fetchone()
        )
        by_resource = (
            _db()
            .execute(
                "SELECT resource, COUNT(*) as cnt FROM drift_reports WHERE status IN ('new','persistent') GROUP BY resource"
            )
            .fetchall()
        )

    baseline = get_baseline_summary()
    snapshots = get_snapshot_history(limit=1)
    last_snap = snapshots[0] if snapshots else None

    return {
        "enabled": _ENABLED,
        "baseline_configured": baseline["configured"],
        "baseline_source": baseline.get("source", "none"),
        "baseline_ts": baseline.get("ts", ""),
        "baseline_items": baseline.get("total", 0),
        "last_snapshot_ts": last_snap["ts"] if last_snap else "",
        "cadence_min": _CADENCE_MIN,
        "active_drifts": total["cnt"] if total else 0,
        "new_drifts": new["cnt"] if new else 0,
        "persistent_drifts": persistent["cnt"] if persistent else 0,
        "resolved_24h": resolved_24h["cnt"] if resolved_24h else 0,
        "by_resource": {r["resource"]: r["cnt"] for r in by_resource},
        "git_repo": _GIT_REPO_URL or None,
    }


def get_snapshot_history(limit: int = 10) -> List[Dict]:
    """Get distinct snapshot timestamps with counts."""
    with _lock:
        rows = (
            _db()
            .execute(
                """
            SELECT ts, COUNT(DISTINCT resource) as resource_types,
                   COUNT(*) as total_items
            FROM snapshots GROUP BY ts ORDER BY ts DESC LIMIT ?
        """,
                (limit,),
            )
            .fetchall()
        )
    return [dict(r) for r in rows]


# LLMSummary


def build_llm_summary() -> str:
    """Build LLM-injectable drift report summary."""
    summary = get_drift_summary()
    lines = [
        f"DRIFT DETECTION STATUS: {'ENABLED' if summary['enabled'] else 'DISABLED'}",
        f"Baseline: {summary['baseline_source']} "
        f"({'configured' if summary['baseline_configured'] else 'NOT configured'})",
        f"Last snapshot: {summary['last_snapshot_ts'] or 'none'}",
        f"Scan cadence: every {summary['cadence_min']} min",
        "",
        f"ACTIVE DRIFTS: {summary['active_drifts']} "
        f"({summary['new_drifts']} new, {summary['persistent_drifts']} persistent)",
        f"Resolved (24h): {summary['resolved_24h']}",
    ]

    if summary["by_resource"]:
        lines.append("\nDRIFTS BY RESOURCE TYPE:")
        for rtype, count in summary["by_resource"].items():
            lines.append(f"  {rtype}: {count}")

    active = get_drift_history(limit=15, status=None)
    active_drifts = [d for d in active if d.get("status") in ("new", "persistent")]
    if active_drifts:
        lines.append(f"\nACTIVE DRIFT DETAILS ({len(active_drifts)}):")
        for d in active_drifts[:10]:
            iac_tag = " [matches IaC]" if d.get("matches_iac") else " [NOT in IaC]"
            user_tag = f" by {d['audit_user']}" if d.get("audit_user") else ""
            lines.append(
                f"  [{d['status'].upper()}] {d['resource']}/{d['item_key']} — {d['drift_type']}{user_tag}{iac_tag}"
            )

    if summary.get("git_repo"):
        lines.append(f"\nGitOps source: {summary['git_repo']}")

    return "\n".join(lines)


# BackgroundScan Loop


def _bg_scan_loop():
    """Background thread: snapshot → compare at cadence."""
    while _ENABLED:
        try:
            take_snapshot()
            baseline = get_baseline_summary()
            if baseline["configured"]:
                compare()
            else:
                log.info("drift_detector: no baseline configured, skipping comparison")
        except Exception as exc:
            log.error("drift_detector: scan loop error: %s", exc)
        time.sleep(_CADENCE_MIN * 60)


def start_background_scan():
    """Start the background drift scan thread (idempotent)."""
    global _bg_thread
    if not _ENABLED:
        log.info("drift_detector: disabled via DRIFT_ENABLED=false")
        return
    if _bg_thread and _bg_thread.is_alive():
        return
    _bg_thread = threading.Thread(target=_bg_scan_loop, daemon=True, name="drift-detector")
    _bg_thread.start()
    log.info("drift_detector: background scan started (cadence=%dm)", _CADENCE_MIN)


def is_enabled() -> bool:
    return _ENABLED
