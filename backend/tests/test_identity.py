"""Connecting a PC again leads back to its backups, disconnecting one ends what it may do, and every
PC has a vault key of its own."""

import base64
import datetime
import hashlib

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from revenant_vault import access as vault_access
from revenant_vault.config import Settings as VaultSettings
from revenant_vault.main import create_app as create_vault_app
from sqlalchemy import select

from revenant_backend.models import Endpoint
from revenant_backend.security import ca
from revenant_backend.services import identity
from revenant_backend.services.caretaker import Caretaker, tell_vault_which_keys_count
from revenant_backend.vault_client import VaultClient, VaultUnavailable

TOKEN = "s3cret-operator-token"
SECRET, SHARED = "the-vault-token", "the-shared-key"


def make_ca(folder):
    """A throwaway CA: EC P-256, as gen-certs makes it."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Revenant Test CA")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=900))
        .not_valid_after(now + datetime.timedelta(days=900))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    folder.mkdir()
    (folder / "ca.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (folder / "ca.key").write_bytes(private_pem(key))
    return folder


def private_pem(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


@pytest.fixture
def vault(app, settings, tmp_path):
    settings.vault_backend_token = SECRET
    vault_app = create_vault_app(VaultSettings(
        data_dir=tmp_path / "vault", agent_token=SHARED, backend_token=SECRET, min_free_mb=0))
    http = TestClient(vault_app)
    app.state.vault = VaultClient("http://testserver", SECRET, client=http)
    return http


@pytest.fixture
def admin(app, settings, tmp_path, vault):
    folder = make_ca(tmp_path / "ca")
    settings.operator_token = TOKEN
    settings.ca_cert_path, settings.ca_key_path = folder / "ca.crt", folder / "ca.key"
    settings.signing_key_path = tmp_path / "command-signing.key"
    settings.signing_key_path.write_bytes(private_pem(ed25519.Ed25519PrivateKey.generate()))
    return sign_in(TestClient(app, client=("127.0.0.1", 5000)))


def sign_in(client):
    assert client.post("/api/v1/session/admin", json={"token": TOKEN}).status_code == 200
    return client


class Pc:
    """What the agent does: makes a key, asks for a certificate, reports, stores versions."""

    def __init__(self, app, vault):
        self._http = TestClient(app, client=("192.168.1.127", 5000))
        self._vault = vault
        self.key = self.certificate = self.name = self.token = None

    def request(self):
        """A new key and the certificate request for it."""
        key = ec.generate_private_key(ec.SECP256R1())
        csr = (x509.CertificateSigningRequestBuilder()
               .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "whatever")]))
               .sign(key, hashes.SHA256()))
        return key, csr.public_bytes(serialization.Encoding.PEM).decode()

    def proof(self, csr: str, key=None, certificate=None) -> dict:
        signature = (key or self.key).sign(
            b"revenant: this request comes from the same PC\n" + csr.encode(),
            ec.ECDSA(hashes.SHA256()))
        return {"certificate": certificate or self.certificate,
                "signature": base64.b64encode(signature).decode()}

    def ask(self, code: str, csr: str, previous: dict | None = None):
        return self._http.post("/api/v1/enroll", json={
            "code": code, "csr": csr, **({"previous": previous} if previous else {})})

    def connect(self, code: str, *, prove: bool = False) -> dict:
        key, csr = self.request()
        answer = self.ask(code, csr, self.proof(csr) if prove else None)
        assert answer.status_code == 200, answer.text
        body = answer.json()
        self.key, self.certificate = key, body["certificate_pem"]
        self.name, self.token = body["common_name"], body["vault_token"]
        return body

    def headers(self) -> dict:
        serial = x509.load_pem_x509_certificate(self.certificate.encode()).serial_number
        return {"X-Client-Cert-CN": self.name, "X-Client-Cert-Serial": f"{serial:X}"}

    def report(self, headers=None, **batch):
        return self._http.post("/api/v1/events", headers=headers or self.headers(), json={
            "hostname": "PC-01", "agent_version": "0.3.0.0", "events": [], "features": [],
            "vault_key": identity.fingerprint(self.token), **batch})

    def store(self, endpoint_id: int, content: bytes = b"text", token=None) -> int:
        return self._vault.post(
            "/v1/versions/stream", content=content,
            headers={"Authorization": f"Bearer {token or self.token}"},
            params={"endpoint_id": endpoint_id, "path": "C:/a.txt",
                    "sha256": hashlib.sha256(content).hexdigest()}).status_code


@pytest.fixture
def pc(app, vault):
    return Pc(app, vault)


@pytest.fixture
def look_after(app):
    """One round of the job that tells the vault which keys count."""
    return Caretaker(app, jobs=(tell_vault_which_keys_count,)).run_once


def code(admin, **body) -> str:
    made = admin.post("/api/v1/enroll/codes", json=body)
    assert made.status_code == 201, made.text
    return made.json()["code"]


def rows(session) -> list[Endpoint]:
    session.expire_all()
    return list(session.scalars(select(Endpoint).order_by(Endpoint.id)))


# ---- connecting the same PC again ----
def test_a_pc_that_proves_it_is_the_same_one_keeps_its_place(admin, pc, session, look_after):
    first = pc.connect(code(admin, name="office"))
    assert first["reconnected"] is False
    mine = pc.report().json()["endpoint_id"]
    old_headers, old_token = pc.headers(), pc.token

    again = pc.connect(code(admin), prove=True)  # a code like for any new PC

    assert (again["reconnected"], again["common_name"]) == (True, "office")
    assert pc.report().json()["endpoint_id"] == mine and len(rows(session)) == 1
    # From its first use on, only the new certificate and the new vault key count.
    refused = pc.report(headers=old_headers)
    assert refused.status_code == 403 and "connected again" in refused.json()["detail"]
    look_after()
    assert pc.store(mine, token=old_token) == 401
    assert pc.store(mine) == 200


def test_the_old_connection_goes_on_until_the_new_one_is_used(admin, pc, session, look_after):
    """The answer was lost, or the installation failed: the PC must not be left unprotected."""
    pc.connect(code(admin))
    old = pc.headers(), pc.token
    pc.report()
    pc.connect(code(admin), prove=True)
    look_after()
    assert pc.report(headers=old[0]).status_code == 200
    assert pc.store(1, token=old[1]) == 200
    assert pc.store(1) == 200  # the new key too: the agent may copy a file before it reports


def test_an_expired_certificate_still_shows_who_is_asking(admin, pc, settings, session):
    pc.connect(code(admin, name="long-off"))
    mine = rows(session)[0]
    pc.certificate = issue(
        settings, pc.key, "long-off", int(mine.cert_serial, 16), days=(-800, -400))
    assert pc.connect(code(admin), prove=True)["common_name"] == "long-off"


def issue(settings, key, name: str, serial: int, days=(-1, 100), authority=None) -> str:
    folder = authority or settings.ca_cert_path.parent
    ca_cert = x509.load_pem_x509_certificate((folder / "ca.crt").read_bytes())
    ca_key = serialization.load_pem_private_key((folder / "ca.key").read_bytes(), None)
    now = datetime.datetime.now(datetime.UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(ca_cert.subject).public_key(key.public_key()).serial_number(serial)
        .not_valid_before(now + datetime.timedelta(days=days[0]))
        .not_valid_after(now + datetime.timedelta(days=days[1]))
        .sign(ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()
    )


def test_what_proves_nothing_makes_it_a_new_pc(admin, pc, settings, session, tmp_path):
    pc.connect(code(admin, name="victim"))
    pc.report()
    replaced = pc.key, pc.certificate
    pc.connect(code(admin), prove=True)
    pc.report()
    serial = int(rows(session)[0].cert_serial, 16)
    stranger = ec.generate_private_key(ec.SECP256R1())
    other_ca = make_ca(tmp_path / "other")
    _, another_csr = pc.request()

    _, csr = pc.request()
    for what, previous in {
        "a certificate without its key": pc.proof(csr, key=stranger),
        "a signature under another request": pc.proof(another_csr),
        "a certificate of another server": pc.proof(csr, key=stranger, certificate=issue(
            settings, stranger, "victim", serial, authority=other_ca)),
        "a certificate that was replaced": pc.proof(csr, *replaced),
        "rubbish": {"certificate": "x", "signature": "not base64"},
        "a name this server does not know": pc.proof(csr, key=stranger, certificate=issue(
            settings, stranger, "nobody", serial)),
    }.items():
        body = pc.ask(code(admin), csr, previous).json()
        assert body["reconnected"] is False and body["common_name"] != "victim", what
    assert len(rows(session)) == 7


def test_the_admin_can_say_which_pc_it_is(admin, pc, app, vault, session):
    """Windows was installed anew: the old key is gone, and only the admin knows it is the same."""
    pc.connect(code(admin, name="office"))
    mine = pc.report().json()["endpoint_id"]

    fresh = Pc(app, vault)
    answer = fresh.connect(code(admin, endpoint_id=mine, name="ignored"))
    assert (answer["reconnected"], answer["common_name"]) == (True, "office")
    assert fresh.report().json()["endpoint_id"] == mine
    assert pc.report().status_code == 403

    listed = admin.get("/api/v1/enroll/codes").json()
    assert {row["endpoint_id"] for row in listed} == {None, mine}
    assert admin.post("/api/v1/enroll/codes", json={"endpoint_id": 99}).status_code == 404


def test_a_second_pc_cannot_take_a_name_that_is_in_use(admin, pc, app, vault, session):
    two_codes = code(admin, name="office"), code(admin, name="office")
    pc.connect(two_codes[0])
    late = Pc(app, vault)
    refused = late.ask(two_codes[1], late.request()[1])
    assert refused.status_code == 409 and "already a PC called office" in refused.json()["detail"]
    assert admin.post("/api/v1/enroll/codes", json={"name": "office"}).status_code == 409
    assert len(rows(session)) == 1


def test_a_pc_that_was_set_up_by_hand_is_known_by_its_name_until_it_gets_a_code(
    admin, pc, settings, session
):
    pc.key, pc.name, pc.token = ec.generate_private_key(ec.SECP256R1()), "by-hand", SHARED
    for serial in (7, 8):  # gen-certs was run again
        pc.certificate = issue(settings, pc.key, "by-hand", serial)
        assert pc.report().json()["endpoint_id"] == 1
    old = pc.headers()
    assert pc.connect(code(admin), prove=True)["reconnected"] is True
    assert pc.report().json()["endpoint_id"] == 1
    assert pc.report(headers=old).status_code == 403


# ---- disconnecting ----
def test_a_disconnected_pc_is_refused_and_everything_it_had_stays(admin, pc, session, look_after):
    pc.connect(code(admin))
    pc.report(events=[{"type": "file", "payload": {"path": "C:/a.txt"}}])
    assert pc.store(1) == 200
    seen = rows(session)[0].last_seen

    answer = admin.post("/api/v1/endpoints/1/disconnect")

    assert answer.json()["status"] == "disconnected" and answer.json()["disconnected_at"]
    refused = pc.report()
    assert refused.status_code == 403 and "disconnected" in refused.json()["detail"]
    assert pc.store(1, b"new") == 401  # the vault was told at once
    assert rows(session)[0].last_seen == seen
    assert len(admin.app.state.vault.list_versions(1, "C:/a.txt")) == 1
    assert admin.get("/api/v1/endpoints").json()[0]["status"] == "disconnected"
    assert admin.get("/api/v1/metrics/operational").json()["endpoints"]["by_status"] == {
        "disconnected": 1}

    generation = rows(session)[0].vault_generation
    admin.post("/api/v1/endpoints/1/disconnect")  # twice is once
    assert rows(session)[0].vault_generation == generation


@pytest.mark.parametrize("proves", [True, False])
def test_a_disconnected_pc_can_be_connected_again(admin, pc, session, look_after, proves):
    pc.connect(code(admin))
    pc.report()
    admin.post("/api/v1/endpoints/1/disconnect")
    pc.connect(code(admin) if proves else code(admin, endpoint_id=1), prove=proves)
    assert pc.store(1) == 200
    assert pc.report().json()["endpoint_id"] == 1
    look_after()
    assert pc.store(1, b"later") == 200
    assert admin.get("/api/v1/endpoints").json()[0]["status"] == "healthy"


def test_a_certificate_on_its_way_does_not_undo_a_disconnect(admin, pc):
    pc.connect(code(admin))
    pc.report()
    pc.connect(code(admin), prove=True)
    admin.post("/api/v1/endpoints/1/disconnect")
    assert pc.report().status_code == 403


def test_disconnecting_is_for_the_admin_at_the_server(app, admin, pc):
    pc.connect(code(admin))
    elsewhere = sign_in(TestClient(app, client=("192.168.1.127", 5000)))
    assert elsewhere.post("/api/v1/endpoints/1/disconnect").status_code == 403
    assert TestClient(app, client=("127.0.0.1", 5000)).post(
        "/api/v1/endpoints/1/disconnect").status_code == 401
    assert admin.post("/api/v1/endpoints/99/disconnect").status_code == 404
    assert pc.report().status_code == 200


def test_a_vault_that_was_off_learns_it_later(app, admin, pc, look_after, monkeypatch):
    pc.connect(code(admin))

    def no_answer(**_):
        raise VaultUnavailable("no answer")

    with monkeypatch.context() as off:
        off.setattr(app.state.vault, "set_access", no_answer)
        assert admin.post("/api/v1/endpoints/1/disconnect").status_code == 200
        look_after()
        assert pc.store(1) == 200
    look_after()
    assert pc.store(1) == 401


# ---- a vault key for each PC ----
def test_the_server_and_the_vault_make_the_same_keys():
    key = identity.vault_key("secret", 5, 1)
    assert key == vault_access.vault_key("secret", 5, 1)
    assert key.startswith("rv1.5.1.") and "secret" not in key


def test_a_key_is_good_for_one_pc_only(admin, app, vault, look_after):
    one, two = Pc(app, vault), Pc(app, vault)
    for each in (one, two):
        each.connect(code(admin))
    look_after()
    assert (one.store(1), one.store(2)) == (200, 401)
    assert (two.store(2), two.store(1)) == (200, 401)


def by_hand(app, vault, name: str) -> Pc:
    """A PC from before: any certificate with its name, and the key that all PCs shared."""
    pc = Pc(app, vault)
    pc.name, pc.token = name, SHARED
    pc.headers = lambda: {"X-Client-Cert-CN": name}
    return pc


def test_a_pc_with_the_shared_key_gets_its_own_with_the_next_report(
    app, vault, admin, session, look_after
):
    pc = by_hand(app, vault, "one")
    own = pc.report().json()["vault_token"]
    assert own == identity.vault_key(SECRET, 1, 0)
    look_after()
    assert pc.store(1) == 200  # it has the new one only once it says so
    pc.token = own
    assert pc.report().json()["vault_token"] is None
    assert admin.get("/api/v1/endpoints").json()[0]["own_vault_key"] is True
    look_after()
    assert pc.store(1, b"more") == 200
    assert pc.store(1, b"x", token=SHARED) == 401  # nobody needs it any more


def test_the_shared_key_counts_while_a_connected_pc_needs_it(app, vault, admin, look_after):
    new, old = by_hand(app, vault, "new"), by_hand(app, vault, "old")
    new.token = new.report().json()["vault_token"]
    new.report()
    answer = old.report(vault_key=None).json()  # an agent from before 0.3 does not say
    assert answer["vault_token"] is None
    look_after()
    assert old.store(2) == 200

    admin.post(f"/api/v1/endpoints/{answer['endpoint_id']}/disconnect")
    assert old.store(2, b"x") == 401
    assert new.store(1) == 200


def test_after_the_vault_token_was_changed_every_pc_gets_a_new_key(admin, pc, settings):
    pc.connect(code(admin))
    assert pc.report().json()["vault_token"] is None
    settings.vault_backend_token = "another"
    assert pc.report().json()["vault_token"] == identity.vault_key("another", 1, 0)


def test_nobody_is_connected_without_a_vault_token(admin, pc, settings, session):
    settings.vault_backend_token = ""
    assert pc.ask(code(admin), pc.request()[1]).status_code == 503
    assert rows(session) == []


def test_a_certificate_reads_the_same_from_a_file_and_from_a_connection():
    assert ca.serial_hex(int("0A1F", 16)) == "A1F"
