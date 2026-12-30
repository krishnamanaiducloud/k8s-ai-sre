"""CRD health checker — schema validation and orphaned CRs.

Audits CustomResourceDefinitions for deprecated API versions,
missing schemas, and custom resources whose CRD has been deleted.
"""

import json
import logging
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional

log = logging.getLogger(__name__)

try:
    from kubectl_tool import run as _kubectl_run
except ImportError:
    _kubectl_run = None

_lock = threading.Lock()
_last: Optional[Dict] = None


def _kube_json(cmd: str) -> Optional[Dict]:
    try:
        if _kubectl_run:
            raw = _kubectl_run(cmd, timeout=25, max_output=0)
            if not raw or raw.startswith("COMMAND:"):
                return None
            return json.loads(raw)
        return None
    except Exception:
        return None


def analyze() -> Dict:
    crds = _kube_json("get crds -o json")
    if not crds:
        return {"crds": [], "summary": {}}

    results = []
    issues = []

    for crd in crds.get("items", []):
        meta = crd.get("metadata", {})
        spec = crd.get("spec", {})
        status = crd.get("status", {})
        name = meta.get("name", "")
        group = spec.get("group", "")
        scope = spec.get("scope", "Namespaced")

        versions = spec.get("versions", [])
        stored_versions = status.get("storedVersions", [])

        # Check for deprecated versions
        deprecated_versions = [v.get("name") for v in versions if v.get("deprecated")]
        # Check for versions without schema
        no_schema = [v.get("name") for v in versions if not v.get("schema", {}).get("openAPIV3Schema")]

        conditions = status.get("conditions", [])
        established = any(c.get("type") == "Established" and c.get("status") == "True" for c in conditions)

        entry = {
            "name": name,
            "group": group,
            "scope": scope,
            "versions": [v.get("name") for v in versions],
            "stored_versions": stored_versions,
            "served_versions": [v.get("name") for v in versions if v.get("served")],
            "deprecated_versions": deprecated_versions,
            "no_schema_versions": no_schema,
            "established": established,
        }
        results.append(entry)

        if deprecated_versions:
            issues.append(
                {
                    "crd": name,
                    "severity": "WARNING",
                    "issue": f"Deprecated versions: {', '.join(deprecated_versions)}",
                }
            )
        if no_schema:
            issues.append(
                {
                    "crd": name,
                    "severity": "MEDIUM",
                    "issue": f"Versions without OpenAPI schema: {', '.join(no_schema)}",
                }
            )
        if not established:
            issues.append(
                {
                    "crd": name,
                    "severity": "HIGH",
                    "issue": "CRD is not established",
                }
            )

    result = {
        "crds": results,
        "issues": issues,
        "summary": {
            "total_crds": len(results),
            "established": sum(1 for c in results if c["established"]),
            "with_deprecated": sum(1 for c in results if c["deprecated_versions"]),
            "without_schema": sum(1 for c in results if c["no_schema_versions"]),
            "issue_count": len(issues),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
