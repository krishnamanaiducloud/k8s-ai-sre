"""Optionally extend container trust with a mounted internal CA bundle."""

import os
import ssl
import sys
import tempfile
from pathlib import Path

SYSTEM_CA_BUNDLE = Path("/etc/ssl/certs/ca-certificates.crt")


def with_internal_ca(env, system_ca=SYSTEM_CA_BUNDLE):
    ca_file = env.get("INTERNAL_CA_FILE")
    if not ca_file:
        return env

    internal_ca = Path(ca_file).read_bytes()
    if b"PRIVATE KEY" in internal_ca:
        raise ValueError("INTERNAL_CA_FILE must contain certificates only")
    context = ssl.create_default_context(cafile=str(system_ca))
    context.load_verify_locations(cadata=internal_ca.decode("ascii"))

    with tempfile.NamedTemporaryFile(
        prefix="ca-bundle-",
        suffix=".pem",
        dir=env.get("INTERNAL_CA_BUNDLE_DIR"),
        delete=False,
    ) as bundle:
        bundle.write(system_ca.read_bytes().rstrip() + b"\n" + internal_ca.rstrip() + b"\n")

    return {
        **env,
        "SSL_CERT_FILE": bundle.name,
        "REQUESTS_CA_BUNDLE": bundle.name,
        "CURL_CA_BUNDLE": bundle.name,
        "GIT_SSL_CAINFO": bundle.name,
    }


if __name__ == "__main__":
    try:
        environment = with_internal_ca(os.environ.copy())
    except (ValueError, OSError) as exc:
        raise SystemExit(f"Unable to configure the internal CA bundle: {exc}") from None
    os.execvpe(sys.argv[1], sys.argv[1:], environment)
