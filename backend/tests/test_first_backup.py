"""The files a PC already had: recorded without ever looking like an attack, and still the clean
version to go back to when one comes."""

import hashlib
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from revenant_vault.config import Settings as VaultSettings
from revenant_vault.main import create_app as create_vault_app
from sqlalchemy import func, select

from revenant_backend.models import (
    Action,
    Detection,
    Endpoint,
    Event,
    FileVersion,
    Incident,
    RecoveryFile,
)
from revenant_backend.services.caretaker import Caretaker, note_backup_set
from revenant_backend.vault_client import VaultClient, VaultUnavailable

DOCS = [f"C:\\docs\\{i}.txt" for i in range(5)]
WEEK_AGO = datetime.now(UTC) - timedelta(days=7)


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def found(path, content, ratio=0.1, kind="", at=WEEK_AGO):
    return {"path": path, "sha256": sha(content), "size_bytes": len(content),
            "high_entropy_ratio": ratio, "format": kind, "changed_at": at.isoformat()}


def saved(path, content, ratio=0.1, kind=""):
    return {"type": "file_version", "payload": {
        "path": path, "sha256": sha(content), "size_bytes": len(content),
        "high_entropy_ratio": ratio, "format": kind}}


@pytest.fixture
def send(client, agent_headers):
    def _send(events=(), found=(), **batch):
        response = client.post("/api/v1/events", headers=agent_headers, json={
            "hostname": "PC-01", "agent_version": "0.2.0.0",
            "events": list(events), "features": [], "found": list(found), **batch,
        })
        assert response.status_code == 200, response.text
        return response.json()

    return _send


@pytest.fixture
def vault(app, tmp_path):
    vault_app = create_vault_app(VaultSettings(
        data_dir=tmp_path / "vault", agent_token="agent", backend_token="backend"))
    app.state.vault = VaultClient("http://testserver", "backend", client=TestClient(vault_app))
    return vault_app.state.store


def count(session, model) -> int:
    session.expire_all()
    return session.scalar(select(func.count()).select_from(model))


# ---- being there is not a change ----
def test_a_first_backup_is_recorded_and_nothing_else_happens(send, session):
    """Hundreds of photos and archives look as random as encrypted files, and arrive at once."""
    photos = [found(f"C:\\docs\\{i}.jpg", f"photo {i}", 1.0, "jpeg") for i in range(300)]
    random = [found(f"C:\\docs\\{i}.kdbx", f"passwords {i}", 1.0) for i in range(50)]
    reply = send(found=photos + random)
    assert reply["detections"] == [] and reply["accepted_events"] == 0
    versions = session.scalars(select(FileVersion)).all()
    assert len(versions) == 350 and all(v.first_backup and v.replaces is None for v in versions)
    assert count(session, Event) == 0  # not telemetry: a PC can have a hundred thousand of them


def test_the_same_files_reported_again_add_nothing(send, session):
    """The agent's list was lost, or the answer to its report was."""
    files = [found(p, "text") for p in DOCS]
    send(found=files)
    send(found=files + files[:2])
    assert count(session, FileVersion) == 5 and count(session, Event) == 0


def test_a_behaviour_alarm_does_not_restore_files_that_were_only_copied(
    app, send, session, vault
):
    """The model judges the last half minute. What was copied then, but not changed, is fine."""
    changed = ["C:\\docs\\changed.txt", "C:\\docs\\too.txt"]
    send([saved(p, "before") for p in changed], [found(p, "text") for p in DOCS])
    send([saved(p, "encrypted", 1.0) for p in changed], [found("C:\\docs\\more.txt", "text")],
         features=[{"kind": "behaviour", "values": [[0.0] * 4] * 30}])
    assert session.scalars(select(RecoveryFile.path)).all() == changed
    assert not [a for a in session.scalars(select(Action)) if "more.txt" in a.target]


# ---- what it is for ----
def test_files_nobody_ever_touched_are_restored_after_an_attack(send, session, vault):
    """The point of it all: their only version is the first backup."""
    for path in DOCS:
        vault.push(1, path, path.encode(), hashlib.sha256(path.encode()).hexdigest())
    send(found=[found(p, p) for p in DOCS])

    reply = send([saved(p, f"encrypted {p}", 1.0) for p in DOCS])

    assert [d["verdict"] for d in reply["detections"]] == ["ransomware"]
    files = session.scalars(select(RecoveryFile)).all()
    assert sorted(f.path for f in files) == DOCS
    assert all(f.status == "restoring" and f.clean_sha256 == sha(f.path) for f in files)


def test_a_random_looking_file_copied_a_moment_before_the_attack_is_still_clean(
    send, session, vault
):
    """A password database looks like encrypted data and has no format the agent knows."""
    everything = [*DOCS, "C:\\docs\\passwords.kdbx"]
    for path in everything:
        vault.push(1, path, path.encode(), hashlib.sha256(path.encode()).hexdigest())
    send(found=[found(p, p, 1.0 if p.endswith("kdbx") else 0.1) for p in everything])
    change = {"type": "file", "payload": {"path": everything[-1], "kind": "Modified"}}
    send([change, *(saved(p, f"encrypted {p}", 1.0) for p in everything)],
         features=[{"kind": "behaviour", "values": [[0.0] * 4] * 30}])
    states = dict(session.execute(select(RecoveryFile.path, RecoveryFile.status)).all())
    assert states == dict.fromkeys(everything, "restoring")


def test_the_operator_gets_back_files_copied_a_moment_before_the_attack(
    client, send, session, vault
):
    """Their content is a week old, however recently it was copied."""
    client.post("/api/v1/mode", json={"mode": "manual"})
    for path in DOCS:
        vault.push(1, path, path.encode(), hashlib.sha256(path.encode()).hexdigest())
    send(found=[found(p, p) for p in DOCS])
    # The last one is scrambled in a way that does not look random.
    for path in DOCS:
        vault.push(1, path, b"scrambled" + path.encode(), sha(f"scrambled{path}"))
    detection = send([
        saved(p, f"scrambled{p}", 1.0) for p in DOCS
    ] + [saved(DOCS[-1], f"scrambled{DOCS[-1]}", 0.7)])["detections"][0]
    body = client.post(f"/api/v1/detections/{detection['id']}/restore").json()
    assert body["files"] == 5 and body["restoring"] == 5
    ordered = session.scalars(select(RecoveryFile).where(RecoveryFile.status == "restoring"))
    assert all(f.clean_sha256 == sha(f.path) for f in ordered)


def test_a_first_backup_made_during_the_attack_is_used(send, session, vault):
    """The copying was still going on: these files were copied just before it was their turn."""
    late = [f"C:\\docs\\late{i}.txt" for i in range(3)]
    for path in [*DOCS, *late]:
        vault.push(1, path, path.encode(), hashlib.sha256(path.encode()).hexdigest())
    send(found=[found(p, p) for p in DOCS])
    send([saved(p, f"encrypted {p}", 1.0) for p in DOCS])
    incident = session.scalars(select(Incident)).one()
    incident.opened_at -= timedelta(seconds=20)  # so the copies below come after it
    for job in incident.recovery_jobs:
        job.attack_started_at -= timedelta(seconds=20)
        job.evidence_from -= timedelta(seconds=20)
    session.commit()
    send(found=[found(p, p) for p in late])
    send([saved(p, f"encrypted {p}", 1.0) for p in late])
    states = dict(session.execute(select(RecoveryFile.path, RecoveryFile.status)).all())
    assert states == dict.fromkeys([*DOCS, *late], "restoring")


# ---- changed while the agent was not running ----
def test_files_encrypted_while_protection_was_off_are_noticed(send, session):
    send(found=[found(p, "text") for p in DOCS])
    reply = send(found=[found(p, f"encrypted {p}", 1.0) for p in DOCS])
    assert [d["model_kind"] for d in reply["detections"]] == ["rule"]
    assert session.scalars(select(Incident)).one().severity == "critical"
    versions = session.scalars(select(FileVersion).where(FileVersion.replaces.is_not(None))).all()
    assert sorted(v.path for v in versions) == DOCS


def test_files_edited_while_protection_was_off_are_ordinary_changes(send, session):
    send(found=[found(p, "draft") for p in DOCS])
    reply = send(found=[found(p, "final", at=WEEK_AGO) for p in DOCS])
    assert reply["detections"] == [] and reply["accepted_events"] == 5
    event = session.scalars(select(Event)).first()
    # Dated when it was written, so that it is not taken for something that happened just now.
    assert event.ts.date() == WEEK_AGO.date() and event.payload["while_agent_was_off"] is True
    assert count(session, FileVersion) == 10


def test_a_clock_that_is_ahead_does_not_date_a_change_in_the_future(send, session):
    send(found=[found("C:\\a.txt", "one")])
    send(found=[found("C:\\a.txt", "two", at=datetime.now(UTC) + timedelta(days=400))])
    at = session.scalars(select(Event.ts)).one().replace(tzinfo=UTC)
    assert at <= datetime.now(UTC)


def test_a_report_that_was_kept_during_an_outage_is_recorded_but_starts_nothing(send, session):
    send(found=[found(p, "text") for p in DOCS])
    send(found=[found(p, "encrypted", 1.0) for p in DOCS], age_seconds=600,
         backup={"state": "copying", "files_total": 5})
    assert count(session, Detection) == 1 and count(session, Incident) == 0
    assert session.scalars(select(Endpoint)).one().backup is None  # that was ten minutes ago


def test_an_encrypted_copy_counts_even_when_the_first_backup_saw_it_first(send):
    """The agent goes through the folders while an attack writes copies into them."""
    copies = [f"{p}.locked" for p in DOCS]
    send(found=[found(p, "text") for p in DOCS])
    send(found=[found(c, c, 1.0) for c in copies])
    assert send([saved(c, c, 1.0) for c in copies])["detections"] == []
    gone = [{"type": "file", "payload": {"path": p, "kind": "Deleted"}} for p in DOCS]
    assert [d["model_kind"] for d in send(gone)["detections"]] == ["rule"]


# ---- how far it is ----
def test_the_console_sees_how_far_a_pc_is(client, send):
    status = {"state": "copying", "files_total": 1200, "files_stored": 300,
              "bytes_total": 5_000_000_000, "bytes_stored": 1_000_000_000, "unreadable": 2,
              "cloud_only": 7, "problem": "the server's backup disk is full"}
    send(backup=status)
    assert client.get("/api/v1/endpoints").json()[0]["backup"] == status
    send([saved("C:\\a.txt", "x")])  # a report without one changes nothing
    assert client.get("/api/v1/endpoints").json()[0]["backup"] == status


# ---- a server on the same PC as the agent ----
def test_only_an_agent_on_this_computer_is_told_where_the_server_keeps_its_data(
    app, settings, agent_headers, tmp_path,
):
    def told(address):
        reply = TestClient(app, client=(address, 5000)).post(
            "/api/v1/events", headers=agent_headers, json={"hostname": "PC-01"})
        assert reply.status_code == 200, reply.text
        return reply.json()["server_data"]

    assert told("127.0.0.1") is None  # not known, as with the Docker set-up
    settings.data_dir = tmp_path
    assert told("127.0.0.1") == str(tmp_path)
    assert told("192.168.1.127") is None


# ---- whose list of stored files is still true ----
def test_the_agent_is_told_when_its_backups_are_gone(app, send, vault, tmp_path):
    caretaker = Caretaker(app, jobs=(note_backup_set,))
    assert send()["backup_set"] is None  # not known yet: no reason to copy anything again
    caretaker.run_once()
    first = send()["backup_set"]
    assert first and send()["backup_set"] == first

    class Down(VaultClient):
        def _get(self, *args, **kwargs):
            raise VaultUnavailable("no answer")

    working, app.state.vault = app.state.vault, Down("http://testserver", "backend")
    caretaker.run_once()
    assert send()["backup_set"] == first  # not answering is not the same as being another one

    empty = create_vault_app(VaultSettings(
        data_dir=tmp_path / "new", agent_token="agent", backend_token="backend"))
    app.state.vault = VaultClient("http://testserver", "backend", client=TestClient(empty))
    caretaker.run_once()
    second = send()["backup_set"]
    assert second != first and second.split("/")[0] == first.split("/")[0]
    app.state.vault = working
    caretaker.run_once()
    assert send()["backup_set"] == first
