from __future__ import annotations

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import security_posture


def test_security_posture_warns_on_production_wildcard_cors():
    old_env = {
        key: os.environ.get(key) for key in ("INSTALL_PROFILE", "AUTH_ENABLED", "READONLY_OPEN", "CORS_ALLOW_ORIGINS")
    }
    os.environ["INSTALL_PROFILE"] = "production"
    os.environ["AUTH_ENABLED"] = "false"
    os.environ["READONLY_OPEN"] = "true"
    os.environ["CORS_ALLOW_ORIGINS"] = "*"
    try:
        posture = security_posture.current_posture()
    finally:
        for key, value in old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    assert posture["production_like"] is True
    assert posture["status"] == "warning"
    assert any("AUTH_ENABLED" in warning for warning in posture["warnings"])
    assert any("CORS_ALLOW_ORIGINS" in warning for warning in posture["warnings"])


if __name__ == "__main__":
    test_security_posture_warns_on_production_wildcard_cors()
    print("PASS test_security_posture")
