"""Runtime feature toggles for advanced AI capabilities.

Toggles are read from environment variables once at import time so they are
inexpensive to check on every request. Default is "off" for all advanced
features so operators must explicitly opt-in.
"""
from __future__ import annotations

import os


def _truthy(value: str | None) -> bool:
    if not value:
        return False
    return value.strip().lower() in {"1", "true", "yes", "on", "enabled"}


# --- Advanced AI feature toggles ---
ENABLE_SELF_HEALING = _truthy(os.environ.get("ENABLE_SELF_HEALING"))
ENABLE_AUTONOMOUS_RCA = _truthy(os.environ.get("ENABLE_AUTONOMOUS_RCA"))
ENABLE_PREDICTIVE_COST = _truthy(os.environ.get("ENABLE_PREDICTIVE_COST"))


def advanced_features_status() -> dict[str, bool]:
    """Return the current on/off state of all advanced feature toggles."""
    return {
        "self_healing": ENABLE_SELF_HEALING,
        "autonomous_rca": ENABLE_AUTONOMOUS_RCA,
        "predictive_cost": ENABLE_PREDICTIVE_COST,
    }
