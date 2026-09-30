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
