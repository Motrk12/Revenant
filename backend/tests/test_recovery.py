"""Recovery: last-known-clean selection, restore orchestration, and hash verification."""

from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from revenant_vault.config import Settings as VaultSettings
from revenant_vault.main import create_app as create_vault_app
from revenant_vault.store import VersionStore, sha256_hex

from revenant_backend.models import Command, Endpoint, Incident, RecoveryFile
from revenant_backend.services import recovery
from revenant_backend.vault_client import VaultClient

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
    import base64
    assert base64.b64decode(command.args["content_base64"]) == clean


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
