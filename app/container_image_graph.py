"""Container image dependency graph — registry and tag visualization.

Maps all container images in the cluster to a hierarchical graph:
registry → repository → tag, showing image reuse and tag freshness.
"""

import json
import logging
import re
import threading
from collections import Counter, defaultdict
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
            raw = _kubectl_run(cmd, timeout=20, max_output=0)
            if not raw or raw.startswith("COMMAND:"):
                return None
            return json.loads(raw)
        return None
    except Exception:
        return None


def _parse_image(image: str) -> Dict:
    """Parse image string into registry/repo/tag components."""
    tag = "latest"
    digest = ""

    if "@" in image:
        image, digest = image.split("@", 1)
    if ":" in image.split("/")[-1]:
        parts = image.rsplit(":", 1)
        image = parts[0]
        tag = parts[1]

    # Determine registry
    segments = image.split("/")
    if len(segments) == 1:
        registry = "docker.io"
        repo = f"library/{segments[0]}"
    elif "." in segments[0] or ":" in segments[0]:
        registry = segments[0]
        repo = "/".join(segments[1:])
    else:
        registry = "docker.io"
        repo = image

    return {"registry": registry, "repository": repo, "tag": tag, "digest": digest, "full": f"{image}:{tag}"}


def analyze() -> Dict:
    pods = _kube_json("get pods --all-namespaces -o json")
    if not pods:
        return {"graph": {"nodes": [], "edges": []}, "summary": {}}

    image_usage = Counter()
    registry_repos: Dict[str, Dict[str, set]] = defaultdict(lambda: defaultdict(set))
    tag_issues = []

    for pod in pods.get("items", []):
        meta = pod.get("metadata", {})
        ns = meta.get("namespace", "")
        for c in pod.get("spec", {}).get("containers", []) + pod.get("spec", {}).get("initContainers", []):
            img = c.get("image", "")
            if not img:
                continue
            parsed = _parse_image(img)
            image_usage[parsed["full"]] += 1
            registry_repos[parsed["registry"]][parsed["repository"]].add(parsed["tag"])

            # Flag risky tags
            if parsed["tag"] == "latest":
                tag_issues.append(
                    {
                        "namespace": ns,
                        "pod": meta.get("name", ""),
                        "container": c.get("name", ""),
                        "image": img,
                        "issue": "Uses :latest tag — non-deterministic",
                    }
                )

    # Build hierarchical graph
    graph_nodes = []
    graph_edges = []
    node_id = 0

    for registry, repos in registry_repos.items():
        reg_id = f"reg_{node_id}"
        node_id += 1
        graph_nodes.append(
            {
                "id": reg_id,
                "label": registry,
                "type": "registry",
                "color": "#6366f1",
                "size": len(repos),
            }
        )

        for repo, tags in list(repos.items())[:20]:
            repo_id = f"repo_{node_id}"
            node_id += 1
            graph_nodes.append(
                {
                    "id": repo_id,
                    "label": repo.split("/")[-1],
                    "full_name": repo,
                    "type": "repository",
                    "color": "#3b82f6",
                    "size": len(tags),
                }
            )
            graph_edges.append({"source": reg_id, "target": repo_id})

            for tag in sorted(tags)[:5]:
                tag_id = f"tag_{node_id}"
                node_id += 1
                full_img = f"{registry}/{repo}:{tag}"
                usage = image_usage.get(f"{repo}:{tag}", image_usage.get(full_img, 0))
                graph_nodes.append(
                    {
                        "id": tag_id,
                        "label": tag,
                        "type": "tag",
                        "color": "#22c55e" if tag != "latest" else "#ef4444",
                        "usage_count": usage,
                    }
                )
                graph_edges.append({"source": repo_id, "target": tag_id})

    result = {
        "graph": {
            "nodes": graph_nodes[:200],
            "edges": graph_edges[:300],
            "chart_type": "tree",
            "layout": "hierarchical",
        },
        "top_images": [{"image": img, "count": cnt} for img, cnt in image_usage.most_common(20)],
        "tag_issues": tag_issues[:50],
        "registries": {
            reg: {"repos": len(repos), "total_tags": sum(len(t) for t in repos.values())}
            for reg, repos in registry_repos.items()
        },
        "summary": {
            "unique_images": len(image_usage),
            "registries": len(registry_repos),
            "repositories": sum(len(r) for r in registry_repos.values()),
            "latest_tag_usage": sum(1 for i in image_usage if ":latest" in i),
            "tag_issues_count": len(tag_issues),
        },
        "analyzed_at": datetime.now(timezone.utc).isoformat(),
    }
    with _lock:
        global _last
        _last = result
    return result


def get_graph() -> Dict:
    with _lock:
        return _last.get("graph", {}) if _last else {}


def get_summary() -> Dict:
    with _lock:
        return _last.get("summary", {}) if _last else {}
