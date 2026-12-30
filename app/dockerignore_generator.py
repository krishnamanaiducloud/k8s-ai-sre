"""Advanced .dockerignore generation."""

from __future__ import annotations

from typing import Any, Dict, List


COMMON = [
    "# --- VCS / CI ---",
    ".git",
    ".gitignore",
    ".github",
    ".gitlab-ci.yml",
    "# --- Secrets (never bake into an image) ---",
    ".env",
    ".env.*",
    "*.pem",
    "*.key",
    "*.crt",
    "secrets/",
    "credentials*",
    "# --- Docs / local ---",
    "README.md",
    "*.md",
    "docs/",
    "# --- Editor / OS junk ---",
    ".vscode",
    ".idea",
    ".DS_Store",
    "Thumbs.db",
    "# --- Docker and compose outputs ---",
    "Dockerfile",
    "Dockerfile.*",
    ".dockerignore",
    "docker-compose*.yml",
    "# --- Test and coverage output ---",
    "tests/",
    "test/",
    "*.log",
    "coverage/",
    ".coverage",
]


PER_LANGUAGE = {
    "python": [
        "__pycache__/",
        "*.pyc",
        ".venv/",
        "venv/",
        ".pytest_cache/",
        ".mypy_cache/",
        "*.egg-info/",
        "dist/",
        "build/",
    ],
    "node": [
        "node_modules/",
        "npm-debug.log",
        "yarn-error.log",
        "pnpm-debug.log",
        "dist/",
        "build/",
        ".next/",
        ".cache/",
        ".turbo/",
        ".nx/",
    ],
    "go": ["bin/", "vendor/", "*.test"],
    "java": ["target/", "build/", ".gradle/", "*.class"],
    "rust": ["target/"],
    "dotnet": ["bin/", "obj/", "TestResults/"],
    "ruby": ["log/", "tmp/", "vendor/bundle/"],
    "php": ["vendor/", "var/cache/", "var/log/"],
    "static": ["node_modules/", "dist/", "build/"],
    "custom": ["tmp/", "dist/", "build/", "target/", "node_modules/", "vendor/", "bin/", "obj/"],
}


def generate_dockerignore(language: str, spec: Dict[str, Any]) -> str:
    lines: List[str] = list(COMMON)
    lines.extend(["# --- Language-specific ---"])
    lines.extend(PER_LANGUAGE.get(language, PER_LANGUAGE["custom"]))
    architecture = str(spec.get("architecture") or "")
    if architecture.startswith("angular"):
        lines.extend(
            [
                "# --- Multi-project workspaces ---",
                "backend/node_modules/",
                "frontend/node_modules/",
                "frontend/dist/",
                "frontend/.angular/",
                "api/target/",
            ]
        )
    extra = spec.get("dockerignore_extra")
    if extra:
        lines.extend(["# --- User additions ---"])
        if isinstance(extra, str):
            lines.extend([line.strip() for line in extra.replace(",", "\n").splitlines() if line.strip()])
        elif isinstance(extra, (list, tuple, set)):
            lines.extend([str(item).strip() for item in extra if str(item).strip()])
    out: List[str] = []
    seen = set()
    for line in lines:
        key = line if line.startswith("#") else line.lower()
        if not line.startswith("#") and key in seen:
            continue
        if not line.startswith("#"):
            seen.add(key)
        out.append(line)
    return "\n".join(out) + "\n"
