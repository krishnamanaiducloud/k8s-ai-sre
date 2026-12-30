"""Optional Ollama advisor for Dockerfile generation.

The deterministic generator remains the source of truth. This module can infer
safe defaults from free text and ask a local model for explanatory suggestions.
Returned fields are allow-listed before they can affect generation.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List

import requests


ALLOW_FIELDS = {
    "language",
    "framework",
    "package_manager",
    "build_command",
    "dependency_install_command",
    "start_command",
    "port",
    "runtime_family",
    "target_platform",
    "stage_mode",
    "hardening",
}


def deterministic_infer(description: str) -> Dict[str, Any]:
    text = (description or "").lower()
    inferred: Dict[str, Any] = {}
    suggestions: List[str] = []
    if not text.strip():
        return {"inferred": inferred, "suggestions": suggestions}

    def has(*words: str) -> bool:
        return any(word in text for word in words)

    if has("fastapi"):
        inferred.update(
            language="python",
            framework="fastapi",
            package_manager="pip",
            port=8000,
            start_command="uvicorn main:app --host 0.0.0.0 --port 8000",
        )
    elif has("flask"):
        inferred.update(
            language="python",
            framework="flask",
            package_manager="pip",
            port=8000,
            start_command="gunicorn -b 0.0.0.0:8000 app:app",
        )
    elif has("django"):
        inferred.update(language="python", framework="django", package_manager="pip", port=8000)
    elif has("spring", "maven", "gradle", "jvm"):
        inferred.update(
            language="java",
            framework="spring-boot" if has("spring") else "generic",
            package_manager="gradle" if has("gradle") else "maven",
            port=8080,
        )
    elif has("node", "express", "nestjs", "next.js", "nextjs", "react", "vue", "angular"):
        inferred.update(
            language="node",
            package_manager="pnpm" if has("pnpm") else "yarn" if has("yarn") else "npm",
            port=3000 if has("next") else 8080,
        )
        if has("express"):
            inferred["framework"] = "express"
        elif has("nestjs"):
            inferred["framework"] = "nestjs"
        elif has("next.js", "nextjs"):
            inferred["framework"] = "next"
        elif has("react"):
            inferred["framework"] = "react-static"
        elif has("vue"):
            inferred["framework"] = "vue-static"
        elif has("angular"):
            inferred["framework"] = "angular"
    elif has("golang", " go "):
        inferred.update(
            language="go", package_manager="gomod", port=8080, runtime_family="distroless", start_command="/app/app"
        )
    elif has("rust", "cargo"):
        inferred.update(language="rust", package_manager="cargo", port=8080, runtime_family="distroless")
    elif has(".net", "dotnet", "aspnet"):
        inferred.update(language="dotnet", framework="aspnet", package_manager="nuget", port=8080)
    elif has("ruby", "rails"):
        inferred.update(
            language="ruby", framework="rails" if has("rails") else "generic", package_manager="bundler", port=3000
        )
    elif has("php", "laravel", "composer"):
        inferred.update(
            language="php", framework="laravel" if has("laravel") else "generic", package_manager="composer", port=8080
        )
    elif has("binary", "custom runtime", "unknown", "makefile", "on-prem"):
        inferred.update(language="custom", stage_mode="three-stage")

    port_match = re.search(r"(?:port|listen(?:s)? on)\s*[:=]?\s*(\d{2,5})", text)
    if port_match:
        inferred["port"] = int(port_match.group(1))
    if has("openshift", "restricted scc"):
        inferred.update(target_platform="openshift", runtime_family="ubi")
        suggestions.append("Use OpenShift random UID compatibility and root-group writable application directories.")
    elif has("eks"):
        inferred["target_platform"] = "eks"
    elif has("aks"):
        inferred["target_platform"] = "aks"
    elif has("gke"):
        inferred["target_platform"] = "gke"
    elif has("k3s"):
        inferred["target_platform"] = "k3s"
    elif has("rke2"):
        inferred["target_platform"] = "rke2"
    elif has("rke"):
        inferred["target_platform"] = "rke"
    elif has("kind"):
        inferred["target_platform"] = "kind"

    if has("distroless"):
        inferred.update(runtime_family="distroless", hardening="hardened")
    elif has("scratch"):
        inferred["runtime_family"] = "scratch"
    elif has("alpine"):
        inferred.update(runtime_family="alpine", hardening="alpine")
    if has("production", "prod", "secure", "hardened"):
        inferred.setdefault("hardening", "hardened")
        inferred.setdefault("stage_mode", "three-stage")
    if has("test stage", "run tests"):
        inferred["stage_mode"] = "test-stage"
    if has("lint stage", "eslint", "ruff", "hadolint"):
        inferred["stage_mode"] = "lint-stage"

    if "language" not in inferred:
        inferred["language"] = "custom"
        suggestions.append("No known stack was detected, so custom runtime builder mode is safest.")
    suggestions.append("Keep dependency manifests in an early layer and copy source only after dependency install.")
    suggestions.append("Use BuildKit secrets for private registries or package manager tokens.")
    return {"inferred": inferred, "suggestions": suggestions}


def _json_from_text(text: str) -> Dict[str, Any]:
    match = re.search(r"\{.*\}", text or "", re.S)
    if not match:
        return {}
    try:
        data = json.loads(match.group(0))
    except Exception:
        return {}
    if not isinstance(data, dict):
        return {}
    return data


def _call_ollama(description: str, spec: Dict[str, Any]) -> Dict[str, Any]:
    base_url = os.getenv("OLLAMA_BASE_URL", "http://ollama:11434").rstrip("/")
    model = os.getenv("OLLAMA_MODEL", "qwen3:8b")
    prompt = (
        "You advise a deterministic Dockerfile generator. Return only JSON with "
        "keys inferred, suggestions, explanation. Do not write a Dockerfile. "
        "Only suggest safe production defaults. Description: " + description[:2500]
    )
    response = requests.post(
        f"{base_url}/api/generate",
        json={"model": model, "prompt": prompt, "stream": False, "options": {"temperature": 0}},
        timeout=4,
    )
    response.raise_for_status()
    payload = response.json()
    return _json_from_text(str(payload.get("response") or ""))


def advise(spec: Dict[str, Any]) -> Dict[str, Any]:
    description = str(spec.get("app_description") or "").strip()
    deterministic = deterministic_infer(description)
    result = {
        "available": False,
        "source": "deterministic",
        "inferred": dict(deterministic["inferred"]),
        "suggestions": list(deterministic["suggestions"]),
        "explanation": "Deterministic stack inference was used.",
    }
    if not description:
        return result

    try:
        ai = _call_ollama(description, spec)
    except Exception as exc:
        result["error"] = f"Ollama unavailable or timed out: {exc.__class__.__name__}"
        return result

    inferred = ai.get("inferred") if isinstance(ai.get("inferred"), dict) else {}
    for key, value in inferred.items():
        if key in ALLOW_FIELDS and value not in (None, ""):
            result["inferred"][key] = value
    suggestions = ai.get("suggestions") if isinstance(ai.get("suggestions"), list) else []
    for suggestion in suggestions[:8]:
        text = str(suggestion).strip()
        if text and text not in result["suggestions"]:
            result["suggestions"].append(text)
    explanation = str(ai.get("explanation") or "").strip()
    if explanation:
        result["explanation"] = explanation[:1200]
    result["available"] = True
    result["source"] = "ollama"
    return result
