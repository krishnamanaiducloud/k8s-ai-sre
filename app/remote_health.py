"""Local progress for the remote collector. No HTTP listener or cluster access."""

import json
import os
from pathlib import Path
import sys
import tempfile
import time


def record(worker: str, delivered: bool) -> None:
    """One writer per worker. A probe sees the old or the new complete record."""
    directory = os.environ.get("REMOTE_HEALTH_DIR")
    if not directory:
        return
    root = Path(directory)
    root.mkdir(mode=0o700, exist_ok=True)
    path = root / worker
    with tempfile.NamedTemporaryFile("w", dir=root, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            json.dump([time.monotonic(), delivered], stream)
            stream.close()
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def healthy(mode: str) -> bool:
    """Liveness measures progress. Readiness also requires two acknowledged deliveries."""
    if mode not in {"live", "ready"}:
        return False
    try:
        root = Path(os.environ["REMOTE_HEALTH_DIR"])
        # Allow for registration, a bounded HTTP call, and the collector's
        # sequential kubectl requests. Idle time between cycles is configurable.
        limits = {
            "heartbeat": int(os.getenv("HEARTBEAT_INTERVAL", "30")) + 90,
            "collection": int(os.getenv("COLLECT_INTERVAL", "60")) + 240,
        }
        for worker, limit in limits.items():
            stamp, delivered = json.loads((root / worker).read_text(encoding="utf-8"))
            if type(stamp) not in (float, int) or type(delivered) is not bool:
                return False
            if not 0 <= time.monotonic() - stamp <= limit:
                return False
            if mode == "ready" and not delivered:
                return False
    except (KeyError, OSError, ValueError, TypeError, OverflowError):
        return False
    return True


if __name__ == "__main__":
    sys.exit(0 if len(sys.argv) == 2 and healthy(sys.argv[1]) else 1)
