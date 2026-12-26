"""Endpoint enrollment: the CA signs an agent's CSR in return for a one-time code, no USB stick."""

import datetime
import ipaddress

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi.testclient import TestClient
from sqlalchemy import select

from revenant_backend.main import create_app
from revenant_backend.models import Endpoint
from revenant_backend.security import ca
from revenant_backend.services.identity import vault_key

TOKEN = "s3cret-operator-token"


def _make_ca(tmp_path):
    """A throwaway CA like gen-certs makes: EC P-256, and a backend cert naming a test address."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Revenant Test CA")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    ca_dir = tmp_path / "ca"
    ca_dir.mkdir()
    (ca_dir / "ca.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (ca_dir / "ca.key").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))
    # a backend cert that lists the address the test agent dials, so the SAN check passes
    backend = tmp_path / "backend"
    backend.mkdir()
    bkey = ec.generate_private_key(ec.SECP256R1())
    bcert = (
        x509.CertificateBuilder().subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "revenant-backend")]))
        .issuer_name(name).public_key(bkey.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=397))
        .add_extension(x509.SubjectAlternativeName(
            [x509.DNSName("testserver"), x509.IPAddress(ipaddress.ip_address("192.168.1.128"))]
        ), critical=False)
        .sign(key, hashes.SHA256())
    )
    (backend / "backend.crt").write_bytes(bcert.public_bytes(serialization.Encoding.PEM))
    return ca_dir, backend, cert


def _make_csr(common_name: str = "whatever-the-agent-asks") -> str:
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
           .sign(key, hashes.SHA256()))
    return csr.public_bytes(serialization.Encoding.PEM).decode()


# ---- the CA signing, on its own
def test_sign_csr_issues_a_client_cert_chaining_to_the_ca(tmp_path):
    ca_dir, _, ca_cert = _make_ca(tmp_path)
    pem, serial = ca.sign_csr(_make_csr(), "agent-pc02", ca_dir / "ca.crt", ca_dir / "ca.key")
    cert = x509.load_pem_x509_certificate(pem.encode())
    assert int(serial, 16) == cert.serial_number

    assert cert.subject.rfc4514_string() == "CN=agent-pc02"  # server sets the CN, not the CSR
    assert cert.issuer == ca_cert.subject
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert ExtendedKeyUsageOID.CLIENT_AUTH in eku
    assert cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
    # signed by the CA's key
    ca_cert.public_key().verify(cert.signature, cert.tbs_certificate_bytes,
                                ec.ECDSA(cert.signature_hash_algorithm))


def test_sign_csr_rejects_rubbish_and_a_missing_ca(tmp_path):
    ca_dir, _, _ = _make_ca(tmp_path)
    with pytest.raises(ca.EnrollmentError):
        ca.sign_csr("not a csr", "agent-x", ca_dir / "ca.crt", ca_dir / "ca.key")
    with pytest.raises(ca.EnrollmentError):
        ca.sign_csr(_make_csr(), "agent-x", ca_dir / "ca.crt", tmp_path / "nope.key")


# ---- the enrollment flow over HTTP
@pytest.fixture
def enrolling(app, settings, tmp_path):
    ca_dir, backend, _ = _make_ca(tmp_path)
    settings.operator_token = TOKEN
    settings.ca_cert_path = ca_dir / "ca.crt"
    settings.ca_key_path = ca_dir / "ca.key"
    # Its own signing key: the default is this machine's real one, which a fresh clone has not got.
    settings.signing_key_path = tmp_path / "command-signing.key"
    settings.signing_key_path.write_bytes(
        ed25519.Ed25519PrivateKey.generate().private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption()))
    settings.tls_cert_path = backend / "backend.crt"
    settings.vault_backend_token = "the-vault-token"
    settings.agent_api_port = 8443
    settings.vault_port = 8100
    return app


def _server(app):
    return TestClient(app, client=("127.0.0.1", 5000))


def _remote(app):
    return TestClient(app, client=("192.168.1.127", 5000))


def _admin(client):
    assert client.post("/api/v1/session/admin", json={"token": TOKEN}).status_code == 200
    return client


def test_admin_creates_a_code_and_an_endpoint_enrolls(enrolling, session):
    server = _admin(_server(enrolling))
    made = server.post("/api/v1/enroll/codes", json={"name": "agent-pc02", "label": "lab PC"})
    assert made.status_code == 201
    code = made.json()["code"]
    assert made.json()["command"].startswith(".\\Revenant.Agent.exe --enroll ")

    # the endpoint, unauthenticated, redeems the code with its own CSR
    agent = TestClient(enrolling, client=("192.168.1.127", 5000), base_url="http://192.168.1.128:8000")
    result = agent.post("/api/v1/enroll", json={"code": code, "csr": _make_csr()})
    assert result.status_code == 200
    body = result.json()
    assert body["common_name"] == "agent-pc02"
    assert body["warning"] is None
    assert body["backend_url"] == "https://192.168.1.128:8443"
    assert body["vault_url"] == "http://192.168.1.128:8100"
    endpoint = session.scalar(select(Endpoint).where(Endpoint.client_cn == "agent-pc02"))
    assert body["vault_token"] == vault_key("the-vault-token", endpoint.id, 0)
    assert "the-vault-token" not in result.text
    assert body["reconnected"] is False
    assert "BEGIN CERTIFICATE" in body["certificate_pem"]
    assert "BEGIN PUBLIC KEY" in body["command_signing_pub_pem"]
    issued = x509.load_pem_x509_certificate(body["certificate_pem"].encode())
    assert issued.subject.rfc4514_string() == "CN=agent-pc02"


def test_an_agent_is_told_to_reach_a_tls_vault_over_https(enrolling, settings):
    # The launcher serves the vault over TLS whenever the agent API is on, and the backend dials it
    # at https://127.0.0.1:8100; the enrolled agent must use HTTPS too, at the server's address.
    settings.vault_url = "https://127.0.0.1:8100"
    server = _admin(_server(enrolling))
    made = server.post("/api/v1/enroll/codes", json={"name": "agent-pc03", "label": ""})
    code = made.json()["code"]

    agent = TestClient(enrolling, client=("192.168.1.127", 5000), base_url="http://192.168.1.128:8000")
    body = agent.post("/api/v1/enroll", json={"code": code, "csr": _make_csr()}).json()

    assert body["vault_url"] == "https://192.168.1.128:8100"


def test_the_backend_checks_a_tls_vault_against_its_own_ca(tmp_path):
    from revenant_backend.vault_client import tls_verify

    ca_file = tmp_path / "ca.crt"
    ca_file.write_text("pem")
    assert tls_verify("https://127.0.0.1:8100", ca_file) == str(ca_file)
    assert tls_verify("https://127.0.0.1:8100", tmp_path / "missing.crt") is True  # system store
    assert tls_verify("http://127.0.0.1:8100", ca_file) is True  # plain loopback: nothing to verify


def test_a_code_is_one_time_and_wrong_codes_are_refused(enrolling):
    code = _admin(_server(enrolling)).post("/api/v1/enroll/codes", json={}).json()["code"]
    first = _remote(enrolling).post("/api/v1/enroll", json={"code": code, "csr": _make_csr()})
    assert first.status_code == 200
    again = _remote(enrolling).post("/api/v1/enroll", json={"code": code, "csr": _make_csr()})
    assert again.status_code == 401  # already used
    assert _remote(enrolling).post(
        "/api/v1/enroll", json={"code": "00-00-00", "csr": _make_csr()}).status_code == 401


def test_a_code_typed_in_capitals_or_with_spaces_still_works_once(enrolling):
    code = _admin(_server(enrolling)).post("/api/v1/enroll/codes", json={}).json()["code"]
    assert code == code.lower()  # the console shows lowercase
    typed = " " + code.upper().replace("-", " ") + " "  # e.g. " A1B2 C3D4 E5F6 "
    pc = _remote(enrolling)
    first = pc.post("/api/v1/enroll", json={"code": typed, "csr": _make_csr()})
    assert first.status_code == 200
    again = pc.post("/api/v1/enroll", json={"code": code.replace("-", ""), "csr": _make_csr()})
    assert again.status_code == 401  # still one-time, however it is spelled


def test_codes_are_managed_only_from_the_server(enrolling):
    assert _admin(_remote(enrolling)).post("/api/v1/enroll/codes", json={}).status_code == 403
    assert _server(enrolling).post("/api/v1/enroll/codes", json={}).status_code == 401  # signed out
    # an admin anywhere may still *see* the codes
    assert _admin(_remote(enrolling)).get("/api/v1/enroll/codes").status_code == 200


def test_enroll_works_on_an_address_the_backend_cert_does_not_list(enrolling):
    # The server's address changes; agents authenticate it by CA and server usage, not address, so
    # an address missing from the certificate is no reason to warn or refuse.
    code = _admin(_server(enrolling)).post("/api/v1/enroll/codes", json={}).json()["code"]
    other = TestClient(enrolling, client=("10.0.0.9", 5000), base_url="http://10.0.0.9")
    body = other.post("/api/v1/enroll", json={"code": code, "csr": _make_csr()}).json()
    assert body["warning"] is None
    assert body["backend_url"] == "https://10.0.0.9:8443"


def test_enroll_info_reports_no_download_until_one_is_built(enrolling):
    info = _remote(enrolling).get("/api/v1/enroll/info").json()
    assert info["download_available"] is False and info["download_url"] is None
    assert info["enroll_url"].endswith("/api/v1/enroll")


def test_agent_program_download_is_served_only_when_built(app, settings, tmp_path):
    # Not built: no route, and info says so.
    assert TestClient(app).get("/download/revenant-agent.zip").status_code == 404

    zip_path = tmp_path / "revenant-agent.zip"
    zip_path.write_bytes(b"PK\x03\x04 pretend this is the agent program, no secrets")
    settings.agent_download_path = zip_path
    built = create_app(settings)  # the route is wired at app creation
    response = TestClient(built).get("/download/revenant-agent.zip")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/zip"
    assert TestClient(built).get("/api/v1/enroll/info").json()["download_available"] is True
