"""Shared thread-pool executor for the K8s AI SRE API.

All routers and the main app module import the executor from here to ensure
a single pool is used across the application. This avoids duplicate
ThreadPoolExecutor instances and keeps resource usage bounded.
"""

import os
import concurrent.futures


def _executor_workers() -> int:
    raw_value = os.environ.get("K8S_AI_SRE_EXECUTOR_WORKERS", "")
    try:
        configured = int(raw_value)
    except ValueError:
        configured = 0
    if configured > 0:
        return max(2, min(configured, 64))
    cpu_count = os.cpu_count() or 2
    return max(4, min(cpu_count * 4, 32))


executor = concurrent.futures.ThreadPoolExecutor(max_workers=_executor_workers())
