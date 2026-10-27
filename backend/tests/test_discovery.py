"""LAN discovery: an agent re-finds the server after the server's address changes."""

import datetime
import hashlib
import json
import socket

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from revenant_backend import discovery
from revenant_backend.config import Settings


def _ca(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Revenant Test CA")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(key, hashes.SHA256())
    )
    path = tmp_path / "ca.crt"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path, cert


def _settings(ca_path) -> Settings:
    return Settings(ca_cert_path=ca_path, agent_api_port=8443, vault_port=8100, console_port=8000)


def test_the_fingerprint_is_the_sha256_of_the_ca_der_bytes(tmp_path):
    path, cert = _ca(tmp_path)
    expected = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()
    assert discovery.ca_fingerprint(path) == expected


def test_a_discovery_question_gets_the_ports_and_the_ca_fingerprint(tmp_path):
    path, _ = _ca(tmp_path)
    reply = json.loads(discovery.answer(discovery.QUESTION, _settings(path), "ab" * 32))
    assert reply == {
        "service": "revenant", "version": 1, "agent_api_port": 8443, "vault_port": 8100,
        "console_port": 8000, "ca_sha256": "ab" * 32,
    }


def test_anything_else_is_ignored(tmp_path):
    path, _ = _ca(tmp_path)
    for junk in (b"", b"hello", b"revenant-discover/2", discovery.QUESTION + b"x"):
        assert discovery.answer(junk, _settings(path), "ab" * 32) is None


def test_answers_are_rate_limited():
    now = [0.0]
    limit = discovery.RateLimit(limit=3, window=10.0, clock=lambda: now[0])
    assert [limit.allow() for _ in range(5)] == [True, True, True, False, False]
    now[0] = 10.5
    assert limit.allow() is True


def test_the_responder_answers_over_udp(tmp_path):
    path, cert = _ca(tmp_path)
    responder = discovery.DiscoveryResponder(_settings(path), host="127.0.0.1", port=0).start()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as asker:
            asker.settimeout(5)
            asker.sendto(discovery.QUESTION, ("127.0.0.1", responder.port))
            reply, sender = asker.recvfrom(1024)
    finally:
        responder.stop()
    body = json.loads(reply)
    assert sender[0] == "127.0.0.1"  # the agent takes the server's address from the reply's source
    assert body["ca_sha256"] == hashlib.sha256(
        cert.public_bytes(serialization.Encoding.DER)).hexdigest()
