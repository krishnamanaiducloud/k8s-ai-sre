"""Local Pipeline Factory smoke test. Only generate files in memory."""

import argparse
import json
import os
import urllib.request
from urllib.parse import urlsplit


def run_smoke(providers, application_type):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://localhost:8800")
    args = parser.parse_args()
    url = urlsplit(args.base_url)
    if url.scheme not in ("http", "https") or url.hostname not in ("localhost", "127.0.0.1", "::1"):
        parser.error("Use a local port-forward for this check")
    token = os.environ.get("BROWSER_ADMIN_TOKEN", "")

    def request(path, payload=None):
        body = None if payload is None else json.dumps(payload).encode()
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(
            f"{args.base_url.rstrip('/')}/api/pipeline_factory/{path}", data=body, headers=headers
        )
        with urllib.request.urlopen(req, timeout=15) as response:
            return json.load(response)

    catalog = request("providers")
    available = {item["id"] for group in catalog.values() for item in group}
    for provider in providers:
        if provider not in available:
            raise RuntimeError(f"Provider missing from catalog: {provider}")
        result = request("generate", {
            "pipeline_provider": provider,
            "source_provider": "github",
            "repository": "https://github.com/org/repo",
            "application_type": application_type,
        })
        files = result.get("files")
        if result.get("provider") != provider or result.get("validation", {}).get("valid") is not True:
            raise RuntimeError(f"Invalid pipeline result for {provider}")
        if not isinstance(files, list) or not files or not all(
            f.get("path") and isinstance(f.get("content"), str) and f["content"].strip() for f in files
        ):
            raise RuntimeError(f"Missing or empty pipeline files for {provider}")
        print(f"{provider} passed validation with {len(files)} generated files")


if __name__ == "__main__":
    run_smoke(["github"], "nodejs")
