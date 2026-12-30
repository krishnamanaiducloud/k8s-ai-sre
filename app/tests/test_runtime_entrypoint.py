import ssl
import sys
from pathlib import Path

import certifi
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from runtime_entrypoint import with_internal_ca


def test_existing_environment_is_preserved_when_no_internal_ca_is_mounted():
    env = {"SSL_CERT_FILE": "/existing/ca.pem"}
    assert with_internal_ca(env) == env


def test_internal_ca_extends_public_bundle_for_outbound_clients(tmp_path):
    public_bundle = Path(certifi.where())
    marker = b"-----END CERTIFICATE-----"
    pem = public_bundle.read_bytes().split(marker, 1)[0]
    pem = pem[pem.index(b"-----BEGIN CERTIFICATE-----") :] + marker
    internal_cert = tmp_path / "internal.pem"
    internal_cert.write_bytes(pem)
    env = with_internal_ca(
        {"INTERNAL_CA_FILE": str(internal_cert), "INTERNAL_CA_BUNDLE_DIR": str(tmp_path)},
        public_bundle,
    )

    bundle = Path(env["SSL_CERT_FILE"])
    assert bundle.parent == tmp_path
    assert bundle.read_bytes() == public_bundle.read_bytes().rstrip() + b"\n" + pem + b"\n"
    assert internal_cert.read_bytes() == pem
    assert env["REQUESTS_CA_BUNDLE"] == env["GIT_SSL_CAINFO"] == env["CURL_CA_BUNDLE"] == str(bundle)


@pytest.mark.parametrize(
    ("text", "error"),
    [(b"invalid certificate", ssl.SSLError), (b"-----BEGIN PRIVATE KEY-----", ValueError)],
)
def test_invalid_internal_ca_fails_before_creating_a_bundle(tmp_path, text, error):
    internal_cert = tmp_path / "internal.pem"
    internal_cert.write_bytes(text)
    with pytest.raises(error):
        with_internal_ca(
            {"INTERNAL_CA_FILE": str(internal_cert), "INTERNAL_CA_BUNDLE_DIR": str(tmp_path)},
            Path(certifi.where()),
        )
    assert list(tmp_path.iterdir()) == [internal_cert]
