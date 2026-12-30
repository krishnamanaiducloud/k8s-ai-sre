"""Grafana API helper. Passive - if GRAFANA_URL isn't set, everything just returns 'unavailable'."""

from __future__ import annotations

import os
from typing import Any, Dict

import requests


GRAFANA_URL = os.environ.get("GRAFANA_URL", "").rstrip("/")
GRAFANA_TOKEN = os.environ.get("GRAFANA_TOKEN", "")
GRAFANA_USER = os.environ.get("GRAFANA_USER", "")
GRAFANA_PASS = os.environ.get("GRAFANA_PASS", "")
_TIMEOUT = int(os.environ.get("GRAFANA_TIMEOUT", "10"))


def is_available() -> bool:
    return bool(GRAFANA_URL)


def _headers() -> Dict[str, str]:
    if GRAFANA_TOKEN:
        return {"Authorization": f"Bearer {GRAFANA_TOKEN}"}
    return {}


def _auth():
    if GRAFANA_USER and GRAFANA_PASS:
        return (GRAFANA_USER, GRAFANA_PASS)
    return None


def test_connection() -> Dict[str, Any]:
    """Check Grafana API health."""
    if not is_available():
        return {"available": False, "reason": "GRAFANA_URL not set"}
    try:
        resp = requests.get(
            f"{GRAFANA_URL}/api/health",
            headers=_headers(),
            auth=_auth(),
            timeout=_TIMEOUT,
        )
        payload: Dict[str, Any] = {}
        try:
            payload = resp.json() if resp.content else {}
        except Exception:
            payload = {}
        return {
            "available": resp.status_code == 200,
            "url": GRAFANA_URL,
            "status_code": resp.status_code,
            "version": payload.get("version", ""),
            "database": payload.get("database", ""),
            "commit": payload.get("commit", ""),
        }
    except Exception as exc:
        return {"available": False, "url": GRAFANA_URL, "reason": str(exc)}


def list_datasources() -> Dict[str, Any]:
    """Return configured Grafana datasources when credentials allow it."""
    conn = test_connection()
    if not conn.get("available"):
        return {**conn, "datasources": []}
    try:
        resp = requests.get(
            f"{GRAFANA_URL}/api/datasources",
            headers=_headers(),
            auth=_auth(),
            timeout=_TIMEOUT,
        )
        if resp.status_code == 401:
            return {**conn, "datasources": [], "detail": "Grafana auth required for datasource listing"}
        resp.raise_for_status()
        rows = resp.json() if resp.content else []
        if not isinstance(rows, list):
            rows = []
        return {
            **conn,
            "datasources": [
                {
                    "name": item.get("name", ""),
                    "type": item.get("type", ""),
                    "url": item.get("url", ""),
                    "is_default": item.get("isDefault", False),
                }
                for item in rows
            ],
        }
    except Exception as exc:
        return {**conn, "datasources": [], "detail": str(exc)}
