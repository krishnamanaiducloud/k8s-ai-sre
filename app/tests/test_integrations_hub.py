from __future__ import annotations

import os
import sys
from contextlib import contextmanager

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import integrations_hub


_ENV_KEYS = ("BACKSTAGE_URL", "BACKSTAGE_CATALOG_URL", "BACKSTAGE_TOKEN", "BACKSTAGE_API_TOKEN")


@contextmanager
def _integration_env(**values: str):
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


def test_backstage_status_defaults_to_not_configured():
    with _integration_env():
        status = integrations_hub.backstage_status()

    assert status["available"] is False
    assert status["url"] == ""
    assert status["token_configured"] is False


def test_backstage_status_uses_url_and_redacts_token():
    with _integration_env(BACKSTAGE_URL="https://backstage.example.com/", BACKSTAGE_TOKEN="secret-value"):
        status = integrations_hub.backstage_status()
        integrations = integrations_hub.get_status()["integrations"]["backstage"]

    assert status["available"] is True
    assert status["url"] == "https://backstage.example.com"
    assert status["catalog_url"] == "https://backstage.example.com/catalog"
    assert integrations["enabled"] is True
    assert integrations["token_configured"] is True
    assert "secret-value" not in str(integrations)


if __name__ == "__main__":
    test_backstage_status_defaults_to_not_configured()
    test_backstage_status_uses_url_and_redacts_token()
    print("PASS test_integrations_hub")
