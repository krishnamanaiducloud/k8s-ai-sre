"""Structured logging setup.

Set LOG_FORMAT=json for JSON lines, otherwise plain text.
Level via LOG_LEVEL env (default INFO). Safe to call multiple times.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from typing import Any


_CONFIGURED = False


class JsonFormatter(logging.Formatter):
    """JSON-lines formatter. One object per record, extras under 'context'."""

    _RESERVED = {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "message",
        "module",
        "msecs",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "thread",
        "threadName",
        "taskName",
    }

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created)) + f".{int(record.msecs):03d}Z",
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        if record.stack_info:
            payload["stack"] = record.stack_info

        # Include any user-supplied extras.
        extras = {k: v for k, v in record.__dict__.items() if k not in self._RESERVED and not k.startswith("_")}
        if extras:
            # Make sure we can serialise; fall back to str() on exotic types.
            clean: dict[str, Any] = {}
            for k, v in extras.items():
                try:
                    json.dumps(v)
                    clean[k] = v
                except (TypeError, ValueError):
                    clean[k] = str(v)
            if clean:
                payload["context"] = clean

        return json.dumps(payload, ensure_ascii=False)


def configure_logging(
    level: str | int | None = None,
    fmt: str | None = None,
) -> None:
    """Configure the root logger based on env or explicit args.

    Args:
        level: log level name (e.g. 'INFO') or numeric level. Defaults to
            LOG_LEVEL env var, then INFO.
        fmt: 'json' or 'text'. Defaults to LOG_FORMAT env var, then 'text'.
    """
    global _CONFIGURED

    resolved_level = level if level is not None else os.environ.get("LOG_LEVEL", "INFO")
    if isinstance(resolved_level, str):
        resolved_level = logging.getLevelName(resolved_level.upper())
    if not isinstance(resolved_level, int):
        resolved_level = logging.INFO

    resolved_fmt = (fmt or os.environ.get("LOG_FORMAT", "text")).lower()

    handler = logging.StreamHandler(stream=sys.stdout)
    if resolved_fmt == "json":
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(
            logging.Formatter(
                "%(asctime)s %(levelname)-7s %(name)s: %(message)s",
                datefmt="%Y-%m-%dT%H:%M:%S%z",
            )
        )

    root = logging.getLogger()
    # Replace handlers rather than append, so re-invocation doesn't duplicate.
    for existing in list(root.handlers):
        root.removeHandler(existing)
    root.addHandler(handler)
    root.setLevel(resolved_level)

    # Silence noisy libraries at INFO by default; they still show WARNING+.
    for noisy in ("urllib3", "httpx", "httpcore"):
        logging.getLogger(noisy).setLevel(max(resolved_level, logging.WARNING))

    _CONFIGURED = True
