"""Signing canonicalisation and mTLS helpers."""

import ssl
from pathlib import Path

import pytest

from revenant_backend.config import Settings
from revenant_backend.security import mtls, signing

CERTS = Path(__file__).resolve().parents[2] / "infra" / "certs"


def test_canonical_bytes_is_key_order_independent():
    a = signing.canonical_bytes({"kind": "terminate", "target": "pid:1", "nonce": "x"})
    b = signing.canonical_bytes({"nonce": "x", "target": "pid:1", "kind": "terminate"})
    assert a == b


def test_sign_then_verify_round_trip():
    signer = signing.CommandSigner.generate()
    body = signing.build_command_body(
        endpoint_id=1, kind="restore", target="C:/a.txt", args={"version": 3}, nonce="n1"
    )
    payload, signature = signer.sign(body)
    assert signing.verify(signer.public_key, payload, signature) == body


def test_verify_rejects_wrong_signature():
    signer = signing.CommandSigner.generate()
    payload, signature = signer.sign({"kind": "isolate"})
    bad = signature[:-4] + ("AAAA" if not signature.endswith("AAAA") else "BBBB")
    with pytest.raises(signing.InvalidSignature):
        signing.verify(signer.public_key, payload, bad)


def test_common_name_extraction():
    subject = ((("countryName", "EG"),), (("commonName", "agent-pc01"),))
    assert mtls.common_name(subject) == "agent-pc01"
    assert mtls.common_name(()) is None


@pytest.mark.skipif(
    not (CERTS / "backend" / "backend.crt").exists(), reason="run gen-certs first"
)
def test_build_server_ssl_context_requires_client_cert():
    settings = Settings(
        tls_cert_path=CERTS / "backend" / "backend.crt",
        tls_key_path=CERTS / "backend" / "backend.key",
        ca_cert_path=CERTS / "ca" / "ca.crt",
    )
    context = mtls.build_server_ssl_context(settings)
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_build_server_ssl_context_missing_material(tmp_path):
    settings = Settings(
        tls_cert_path=tmp_path / "nope.crt",
        tls_key_path=tmp_path / "nope.key",
        ca_cert_path=tmp_path / "nope-ca.crt",
    )
    with pytest.raises(FileNotFoundError):
        mtls.build_server_ssl_context(settings)


# --------------------------------------------------------------------------- the mTLS listener
def test_serve_refuses_to_start_with_the_dev_header_enabled(tmp_path):
    """The dev header is a complete bypass of the listener: both on at once is not a configuration
    we should ever serve to a network."""
    from revenant_backend import serve

    settings = Settings(
        database_url=f"sqlite:///{(tmp_path / 'x.db').as_posix()}",
        vault_url="http://127.0.0.1:8100",
        dev_trust_cn_header=True,
    )
    problems = serve.check_settings(settings)
    assert any("X-Client-Cert-CN" in p for p in problems)


def test_serve_warns_when_the_database_or_vault_is_missing(tmp_path):
    from revenant_backend import serve

    problems = serve.check_settings(Settings(dev_trust_cn_header=False))
    assert any("REVENANT_DATABASE_URL" in p for p in problems)
    assert any("REVENANT_VAULT_URL" in p for p in problems)


def test_serve_accepts_a_deployment_configuration(tmp_path):
    from revenant_backend import serve

    settings = Settings(
        database_url=f"sqlite:///{(tmp_path / 'x.db').as_posix()}",
        vault_url="http://127.0.0.1:8100",
        dev_trust_cn_header=False,
    )
    assert serve.check_settings(settings) == []


# --------------------------------------------------------------------------- the ASGI TLS bridge
def test_tls_extension_is_built_from_a_verified_peer_certificate():
    """uvicorn does not implement the ASGI TLS extension, so we populate it ourselves — without
    this the handshake succeeds and every route answers 403."""
    from revenant_backend.security import uvicorn_tls

    peer_cert = {"subject": ((("commonName", "agent-pc01"),),), "serialNumber": "0A1F"}
    tls = uvicorn_tls._tls_extension(peer_cert)
    assert tls["client_cert_serial"] == "A1F"  # as ca.serial_hex writes it
    assert tls["client_cert_name"] == "agent-pc01"
    assert tls["client_cert_error"] is None


def test_no_tls_extension_without_a_peer_certificate():
    from revenant_backend.security import uvicorn_tls

    assert uvicorn_tls._tls_extension(None) is None
    assert uvicorn_tls._tls_extension({}) is None            # {} = peer sent no certificate
    assert uvicorn_tls._tls_extension({"subject": ()}) is None  # present but no common name


def test_the_protocol_wrapper_injects_the_extension_into_each_scope():
    """The wrapper intercepts uvicorn's scope assignment rather than copying protocol internals."""
    from revenant_backend.security import uvicorn_tls

    class FakeBase:
        def __init__(self):
            self.scope = None

        def connection_made(self, transport):
            self.transport = transport

    class FakeSSLObject:
        @staticmethod
        def getpeercert():
            return {"subject": ((("commonName", "agent-pc01"),),), "serialNumber": "01"}

    class FakeTransport:
        @staticmethod
        def get_extra_info(name):
            return FakeSSLObject() if name == "ssl_object" else None

    protocol = uvicorn_tls.with_client_certificate(FakeBase)()
    protocol.connection_made(FakeTransport())
    protocol.scope = {"type": "http", "path": "/api/v1/events"}
    assert protocol.scope["extensions"]["tls"]["client_cert_name"] == "agent-pc01"


def test_the_protocol_wrapper_leaves_a_plain_http_scope_alone():
    from revenant_backend.security import uvicorn_tls

    class FakeBase:
        def __init__(self):
            self.scope = None

        def connection_made(self, transport):
            self.transport = transport

    class PlainTransport:
        @staticmethod
        def get_extra_info(name):
            return None  # no TLS on this connection

    protocol = uvicorn_tls.with_client_certificate(FakeBase)()
    protocol.connection_made(PlainTransport())
    protocol.scope = {"type": "http"}
    assert "extensions" not in protocol.scope
