"""Recovery: last-known-clean selection, restore orchestration, and hash verification."""

import base64
import json
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from revenant_vault.config import Settings as VaultSettings
from revenant_vault.main import create_app as create_vault_app
from revenant_vault.store import VersionStore, sha256_hex

from revenant_backend.models import Command, Endpoint, Incident, RecoveryFile
from revenant_backend.services import recovery
from revenant_backend.vault_client import VaultClient


def signed_args(command):
    """What the agent executes: the arguments inside the signed payload."""
    return json.loads(base64.b64decode(command.signed_payload))["args"]


A = datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)


def _v(version, sha, ts):
    return {"id": version, "version": version, "sha256": sha, "ts": ts.isoformat()}


# ---- last known-clean version selection (pure function) ----
def test_selects_newest_version_before_attack():
    versions = [
        _v(1, "aaa", A - timedelta(hours=3)),
        _v(2, "bbb", A - timedelta(hours=1)),
        _v(3, "enc", A + timedelta(minutes=5)),  # written during the attack
    ]
    chosen = recovery.select_clean_version(versions, attack_started_at=A, encrypted_sha256="enc")
    assert chosen["version"] == 2


def test_skips_encrypted_hash_even_if_newest_before_attack():
    versions = [
        _v(1, "clean", A - timedelta(hours=2)),
        _v(2, "enc", A - timedelta(minutes=1)),  # already encrypted just before detection
    ]
    chosen = recovery.select_clean_version(versions, attack_started_at=A, encrypted_sha256="enc")
    assert chosen["version"] == 1


def test_a_new_file_is_never_restored_to_the_empty_moment_of_its_creation():
    """Windows reports a new file before its program wrote to it, so its first version is empty."""
    versions = [_v(1, sha256_hex(b""), A - timedelta(seconds=2)), _v(2, "enc", A)]
    chosen = recovery.select_clean_version(
        versions, A, evidence_from=A - timedelta(seconds=35), suspect_hashes=frozenset({"enc"})
    )
    assert chosen is None
    # A file that was already empty before the attack is rightly restored to that.
    versions[0]["ts"] = (A - timedelta(days=1)).isoformat()
    chosen = recovery.select_clean_version(versions, A, evidence_from=A - timedelta(seconds=35))
    assert chosen["version"] == 1


def test_the_attackers_output_is_not_clean_for_being_older_than_the_window():
    """The vault dates the encrypted copy when the PC sent it, the server when the PC's report came,
    a few seconds later: a file encrypted just before the window is listed by an incident whose
    window it falls outside. Seen with a second incident 35 s into a slow attack."""
    window = A - timedelta(seconds=35)
    versions = [
        _v(1, "clean", A - timedelta(minutes=2)),
        _v(2, "enc", window - timedelta(seconds=1)),  # pushed 1 s before the window began
    ]
    chosen = recovery.select_clean_version(
        versions, A, evidence_from=window, suspect_hashes=frozenset({"enc"})
    )
    assert chosen["version"] == 1
    # Without that knowledge the newest version before the window is still the choice.
    assert recovery.select_clean_version(versions, A, evidence_from=window)["version"] == 2


def test_no_clean_version_returns_none():
    versions = [_v(1, "enc", A - timedelta(hours=1))]
    assert recovery.select_clean_version(versions, A, encrypted_sha256="enc") is None
    # also none when every version is after the attack window
    future = [_v(1, "clean", A + timedelta(hours=1))]
    assert recovery.select_clean_version(future, A) is None


# ---- orchestration against the real vault ----
@pytest.fixture
def vault(tmp_path):
    settings = VaultSettings(data_dir=tmp_path / "vault", agent_token="a", backend_token="b")
    app = create_vault_app(settings)
    store = VersionStore(settings.data_dir)
    # Starlette's TestClient is a sync httpx.Client that drives the ASGI app in-process.
    test_client = TestClient(app)
    return VaultClient("http://testserver", "b", client=test_client), store


def _incident(session) -> Incident:
    ep = Endpoint(hostname="PC-01", client_cn="agent-pc01", status="infected")
    session.add(ep)
    session.flush()
    incident = Incident(endpoint_id=ep.id, severity="critical", state="responding", title="ransom")
    session.add(incident)
    session.flush()
    return incident


def test_run_recovery_issues_restore_with_clean_bytes(session, signer, vault):
    client, store = vault
    incident = _incident(session)
    path = "C:/docs/report.docx"
    clean = b"the real report"
    store.push(incident.endpoint_id, path, b"older", sha256_hex(b"older"))
    store.push(incident.endpoint_id, path, clean, sha256_hex(clean))
    store.push(incident.endpoint_id, path, b"ENCRYPTED!!", sha256_hex(b"ENCRYPTED!!"))

    job = recovery.run_recovery(
        session, signer, incident, client,
        damaged_files=[path],
        attack_started_at=datetime.now(UTC) + timedelta(hours=1),  # all versions predate it
        encrypted_hashes={path: sha256_hex(b"ENCRYPTED!!")},
    )
    assert job.total_files == 1
    record = session.query(RecoveryFile).filter_by(job_id=job.id).one()
    assert record.status == "restoring"
    assert record.clean_sha256 == sha256_hex(clean)

    command = session.get(Command, record.command_id)
    assert command.kind == "restore" and command.target == path
    assert base64.b64decode(signed_args(command)["content_base64"]) == clean


def test_verify_restore_marks_restored_or_mismatch(session, signer, vault):
    client, store = vault
    incident = _incident(session)
    path = "C:/docs/a.txt"
    clean = b"clean bytes"
    store.push(incident.endpoint_id, path, clean, sha256_hex(clean))
    job = recovery.run_recovery(
        session, signer, incident, client, damaged_files=[path],
        attack_started_at=datetime.now(UTC) + timedelta(hours=1),
    )
    record = session.query(RecoveryFile).filter_by(job_id=job.id).one()
    command = session.get(Command, record.command_id)

    # agent reports the correct hash -> restored, job done
    assert recovery.verify_restore(session, command, sha256_hex(clean)) is True
    session.refresh(record)
    assert record.status == "restored"
    session.refresh(job)
    assert job.status == "done" and job.restored_files == 1


def test_verify_restore_detects_tampered_restore(session, signer, vault):
    client, store = vault
    incident = _incident(session)
    path = "C:/docs/a.txt"
    clean = b"clean bytes"
    store.push(incident.endpoint_id, path, clean, sha256_hex(clean))
    job = recovery.run_recovery(
        session, signer, incident, client, damaged_files=[path],
        attack_started_at=datetime.now(UTC) + timedelta(hours=1),
    )
    record = session.query(RecoveryFile).filter_by(job_id=job.id).one()
    command = session.get(Command, record.command_id)

    assert recovery.verify_restore(session, command, "deadbeef") is False
    session.refresh(record)
    assert record.status == "hash_mismatch"


def test_no_clean_version_marks_file(session, signer, vault):
    client, store = vault
    incident = _incident(session)
    path = "C:/docs/new.txt"
    enc = b"ENCRYPTED"
    store.push(incident.endpoint_id, path, enc, sha256_hex(enc))
    job = recovery.run_recovery(
        session, signer, incident, client, damaged_files=[path],
        attack_started_at=datetime.now(UTC) + timedelta(hours=1),
        encrypted_hashes={path: sha256_hex(enc)},
    )
    record = session.query(RecoveryFile).filter_by(job_id=job.id).one()
    assert record.status == "no_clean_version" and record.command_id is None


# ---- operator restore from the management server ----
def _seed_alert(session, paths):
    from revenant_backend.models import Alert, Detection, Event

    ep = Endpoint(hostname="PC-01", client_cn="agent-pc01", status="suspicious")
    session.add(ep)
    session.flush()
    for path in paths:
        session.add(Event(endpoint_id=ep.id, type="file_version",
                          payload={"path": path, "sha256": "e" * 64}))
    detection = Detection(endpoint_id=ep.id, model_kind="behaviour", verdict="ransomware",
                          score=0.8, technique="T1486")
    session.add(detection)
    session.flush()
    alert = Alert(detection_id=detection.id, severity="high")
    session.add(alert)
    session.commit()
    return ep, alert


def test_operator_restore_rolls_back_from_the_server(app, client, session, vault):
    import base64
    import sqlite3

    from sqlalchemy import select

    from revenant_backend.models import Action

    vault_client, store = vault
    app.state.vault = vault_client
    old, new = "C:/ProtectedData/doc1.txt", "C:/ProtectedData/.original/doc1.txt"
    ep, alert = _seed_alert(session, [old, new])
    clean = store.push(ep.id, old, b"the clean document", sha256_hex(b"the clean document"))
    earlier = (datetime.now(UTC) - timedelta(minutes=10)).isoformat(timespec="seconds")
    with sqlite3.connect(store.data_dir / "index.db") as conn:
        conn.execute("UPDATE versions SET ts = ? WHERE id = ?", (earlier, clean.id))
    store.push(ep.id, old, b"\x8f encrypted", sha256_hex(b"\x8f encrypted"))
    store.push(ep.id, new, b"made during the attack", sha256_hex(b"made during the attack"))

    response = client.post(f"/api/v1/detections/{alert.detection_id}/restore")

    assert response.status_code == 200
    body = response.json()
    assert body["files"] == 2 and body["restoring"] == 1 and body["no_clean_version"] == 1
    restore = session.scalars(select(Command).where(Command.kind == "restore")).one()
    assert restore.target == old
    assert base64.b64decode(signed_args(restore)["content_base64"]) == b"the clean document"
    incident = session.get(Incident, body["incident_id"])
    assert incident.title == "operator restore on PC-01"
    assert [a.kind for a in session.scalars(select(Action))] == ["operator_restore"]


def test_operator_restore_needs_a_vault_and_a_real_detection(app, client, session):
    app.state.vault = None
    _, alert = _seed_alert(session, ["C:/ProtectedData/a.txt"])
    assert client.post(f"/api/v1/detections/{alert.detection_id}/restore").status_code == 503
    assert client.post("/api/v1/detections/9999/restore").status_code == 404
