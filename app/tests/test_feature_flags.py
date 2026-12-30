from __future__ import annotations

import os
import sys
from contextlib import contextmanager

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import feature_flags


_ENV_KEYS = (
    "FEATURE_PROFILE",
    "INSTALL_PROFILE",
    "FEATURE_MAIN_ENABLED",
    "FEATURE_ADVANCED_ENABLED",
    "FEATURE_LABS_ENABLED",
    "FEATURE_GROUP_MAIN_ENABLED",
    "FEATURE_GROUP_ADVANCED_ENABLED",
    "FEATURE_GROUP_LABS_ENABLED",
    "FEATURE_FLAGS_JSON",
    "FEATURE_SECURITY_SCANNING_VISIBLE",
    "FEATURE_TERRAFORM_FACTORY_VISIBLE",
    "FEATURE_BACKSTAGE_VISIBLE",
)


@contextmanager
def _feature_env(**values: str):
    saved = {key: os.environ.get(key) for key in _ENV_KEYS}
    try:
        for key in _ENV_KEYS:
            os.environ.pop(key, None)
        for key, value in values.items():
            os.environ[key] = value
        yield
    finally:
        for key, value in saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def _feature(payload: dict, feature_id: str) -> dict:
    for feature in payload["features"]:
        if feature["id"] == feature_id:
            return feature
    raise AssertionError(f"feature not found: {feature_id}")


def test_local_defaults_show_main_and_advanced_hide_labs():
    with _feature_env():
        payload = feature_flags.visibility_payload()

    assert payload["profile"] == "local"
    assert _feature(payload, "dashboard")["visible"] is True
    assert _feature(payload, "security_scanning")["visible"] is True
    assert _feature(payload, "backstage")["visible"] is True
    assert _feature(payload, "terraform_factory")["visible"] is False
    assert payload["routes_removed"] is False
    assert payload["route_enforcement"] == "none"


def test_production_defaults_focus_on_main_features():
    with _feature_env(FEATURE_PROFILE="production"):
        payload = feature_flags.visibility_payload()

    assert _feature(payload, "dashboard")["visible"] is True
    assert _feature(payload, "finops")["visible"] is False
    assert _feature(payload, "backstage")["visible"] is False
    assert _feature(payload, "experimental_visualizations")["visible"] is False


def test_env_and_json_overrides_control_visibility():
    with _feature_env(
        FEATURE_PROFILE="production",
        FEATURE_ADVANCED_ENABLED="true",
        FEATURE_FLAGS_JSON='{"labs": true, "terraform_factory": true}',
    ):
        payload = feature_flags.visibility_payload()

    assert _feature(payload, "security_scanning")["visible"] is True
    assert _feature(payload, "terraform_factory")["visible"] is True
    assert _feature(payload, "backstage")["visible"] is True


def test_per_feature_env_override_can_enable_advanced_feature():
    with _feature_env(
        FEATURE_PROFILE="production",
        FEATURE_SECURITY_SCANNING_VISIBLE="true",
    ):
        payload = feature_flags.visibility_payload()

    assert _feature(payload, "security_scanning")["visible"] is True


if __name__ == "__main__":
    test_local_defaults_show_main_and_advanced_hide_labs()
    test_production_defaults_focus_on_main_features()
    test_env_and_json_overrides_control_visibility()
    test_per_feature_env_override_can_enable_advanced_feature()
    print("PASS test_feature_flags")
