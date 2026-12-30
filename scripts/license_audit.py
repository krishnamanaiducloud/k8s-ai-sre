#!/usr/bin/env python3
"""Generate a small dependency license report for the static UI/backend."""

from __future__ import annotations

import importlib.metadata
import json
import re
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT_PATH = ROOT / "license-report.json"
REQ_PATH = ROOT / "app" / "requirements.txt"
PACKAGE_LOCK_PATH = ROOT / "package-lock.json"

DISALLOWED = ("AGPL", "GPL", "LGPL", "SSPL", "BUSL")
REVIEW = ("unknown", "missing")

FRONTEND_DEPENDENCIES = [
    {"name": "react", "version": "18", "license": "MIT", "source": "cdn", "url": "https://unpkg.com/react@18/umd/react.production.min.js"},
    {"name": "react-dom", "version": "18", "license": "MIT", "source": "cdn", "url": "https://unpkg.com/react-dom@18/umd/react-dom.production.min.js"},
    {"name": "@babel/standalone", "version": "7", "license": "MIT", "source": "cdn", "url": "https://unpkg.com/@babel/standalone/babel.min.js"},
    {"name": "tailwindcss", "version": "browser", "license": "MIT", "source": "cdn", "url": "https://cdn.tailwindcss.com"},
    {"name": "lucide-react", "version": "latest", "license": "ISC", "source": "cdn", "url": "https://unpkg.com/lucide-react/dist/lucide-react.js"},
    {"name": "d3", "version": "7", "license": "ISC", "source": "cdn", "url": "https://cdn.jsdelivr.net/npm/d3@7/dist/d3.min.js"},
    {"name": "marked", "version": "12", "license": "MIT", "source": "cdn", "url": "https://cdn.jsdelivr.net/npm/marked/marked.min.js"},
    {"name": "cytoscape", "version": "3", "license": "MIT", "source": "cdn", "url": "https://cdn.jsdelivr.net/npm/cytoscape@3.28.1/dist/cytoscape.min.js"},
    {"name": "dagre", "version": "0.8", "license": "MIT", "source": "cdn", "url": "https://cdn.jsdelivr.net/npm/dagre@0.8.5/dist/dagre.min.js"},
    {"name": "cytoscape-dagre", "version": "2", "license": "MIT", "source": "cdn", "url": "https://cdn.jsdelivr.net/npm/cytoscape-dagre@2.5.0/cytoscape-dagre.min.js"},
    {"name": "layout-base", "version": "2", "license": "MIT", "source": "cdn", "url": "https://cdn.jsdelivr.net/npm/layout-base@2.0.1/layout-base.min.js"},
    {"name": "cose-base", "version": "2", "license": "MIT", "source": "cdn", "url": "https://cdn.jsdelivr.net/npm/cose-base@2.2.0/cose-base.min.js"},
    {"name": "cytoscape-cose-bilkent", "version": "4", "license": "MIT", "source": "cdn", "url": "https://cdn.jsdelivr.net/npm/cytoscape-cose-bilkent@4.1.0/cytoscape-cose-bilkent.min.js"},
]


def normalize_license(value: str | None) -> str:
    if not value:
        return "missing"
    clean = re.sub(r"\s+", " ", value).strip()
    return clean or "missing"


def requirement_names() -> list[str]:
    if not REQ_PATH.exists():
        return []
    names: list[str] = []
    for raw in REQ_PATH.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        match = re.match(r"([A-Za-z0-9_.-]+)", line)
        if match:
            names.append(match.group(1))
    return names


def python_dependencies() -> list[dict]:
    deps = []
    for name in requirement_names():
        try:
            meta = importlib.metadata.metadata(name)
            version = importlib.metadata.version(name)
            license_value = normalize_license(meta.get("License") or meta.get("Classifier"))
            installed = True
        except importlib.metadata.PackageNotFoundError:
            version = "not-installed"
            license_value = "unknown"
            installed = False
        deps.append(
            {
                "name": name,
                "version": version,
                "license": license_value,
                "source": "python",
                "installed": installed,
            }
        )
    return deps


def node_dependencies() -> list[dict]:
    if not PACKAGE_LOCK_PATH.exists():
        return []
    lock = json.loads(PACKAGE_LOCK_PATH.read_text(encoding="utf-8"))
    deps = []
    for path, meta in (lock.get("packages") or {}).items():
        if not path.startswith("node_modules/"):
            continue
        name = path.replace("node_modules/", "", 1)
        deps.append(
            {
                "name": name,
                "version": meta.get("version", "unknown"),
                "license": normalize_license(meta.get("license")),
                "source": "node-dev",
                "dev": bool(meta.get("dev")),
            }
        )
    return deps


def classify(dep: dict) -> str:
    license_value = str(dep.get("license", "")).upper()
    if any(token in license_value for token in DISALLOWED):
        return "disallowed"
    if license_value.lower() in REVIEW:
        return "review"
    return "ok"


def main() -> int:
    dependencies = FRONTEND_DEPENDENCIES + python_dependencies() + node_dependencies()
    findings = []
    for dep in dependencies:
        status = classify(dep)
        dep["status"] = status
        if status != "ok":
            findings.append(
                {
                    "name": dep["name"],
                    "license": dep.get("license", "missing"),
                    "severity": "blocker" if status == "disallowed" else "review",
                    "message": "Disallowed license family detected." if status == "disallowed" else "License could not be confirmed locally.",
                }
            )

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "policy": {
            "disallowed": list(DISALLOWED),
            "review": list(REVIEW),
            "notes": "Unknown/missing licenses are flagged for review. Disallowed licenses fail the audit.",
        },
        "dependencies": dependencies,
        "findings": findings,
        "summary": {
            "total": len(dependencies),
            "ok": sum(1 for d in dependencies if d["status"] == "ok"),
            "review": sum(1 for d in dependencies if d["status"] == "review"),
            "disallowed": sum(1 for d in dependencies if d["status"] == "disallowed"),
        },
    }
    REPORT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"license audit wrote {REPORT_PATH}")
    if report["summary"]["disallowed"]:
        print("disallowed license findings detected")
        return 1
    if report["summary"]["review"]:
        print(f"{report['summary']['review']} dependency license(s) need review")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
