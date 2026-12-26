"""Recovery when something goes wrong on the way: a damaged backup, a vault that is down, a PC that
cannot write a file or never answers. None of it may stop the other files, and none is final at
once."""

import base64
import hashlib
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi.testclient import TestClient
from revenant_vault.config import Settings as VaultSettings
from revenant_vault.main import create_app as create_vault_app
from revenant_vault.store import VersionStore, sha256_hex
from sqlalchemy import select

from revenant_backend.models import Command, Endpoint, Event, Incident, RecoveryFile, RecoveryJob
from revenant_backend.services import recovery
from revenant_backend.services.caretaker import Caretaker, resume_recoveries
from revenant_backend.vault_client import VaultClient, VaultUnavailable, VersionDamaged

from .conftest import AGENT_CN
from .test_recovery import signed_args

HOUR = timedelta(hours=1)


class SwitchableVault(VaultClient):
    """The real vault behind a switch."""

    down = False
    asked = 0

    def _get(self, *args, **kwargs):
        self.asked += 1
        if self.down:
            raise VaultUnavailable("no answer (ConnectError)")
        return super()._get(*args, **kwargs)


@pytest.fixture
def vault(tmp_path):
    settings = VaultSettings(data_dir=tmp_path / "vault", agent_token="a", backend_token="b")
    client = SwitchableVault(
        "http://testserver", "b", client=TestClient(create_vault_app(settings))
    )
    return client, VersionStore(settings.data_dir)


@pytest.fixture
def incident(session) -> Incident:
    return _incident(session, agent_version="0.2.0.0")


@pytest.fixture
def resume(app, vault):
    """The caretaker's round, `later` from now: in its own database session, as it runs."""
    app.state.vault = vault[0]
    caretaker = Caretaker(app, jobs=(resume_recoveries,))
    return lambda **later: caretaker.run_once(datetime.now(UTC) + timedelta(**later))


def _incident(session, agent_version: str) -> Incident:
    pc = Endpoint(hostname="PC-01", client_cn=AGENT_CN, agent_version=agent_version)
    session.add(pc)
    session.flush()
    incident = Incident(endpoint_id=pc.id, severity="critical", state="responding", title="attack")
    session.add(incident)
    session.commit()
    return incident


def _push(store, incident, path, *contents: bytes) -> None:
    for content in contents:
        store.push(incident.endpoint_id, path, content, sha256_hex(content))


def _damage(store, incident, path, version: int) -> None:
    name = hashlib.sha256(path.encode()).hexdigest()[:32]
    blob = store.blobs / str(incident.endpoint_id) / name / f"{version}.bin"
    assert blob.exists()
    blob.write_bytes(b"rotten")


def _recover(session, signer, vault, incident, paths) -> RecoveryJob:
    return recovery.run_recovery(
        session, signer, incident, vault, damaged_files=paths,
        attack_started_at=datetime.now(UTC) + HOUR,  # every version is from before it
    )


def _files(session, job) -> dict[str, RecoveryFile]:
    session.expire_all()
    return {f.path: f for f in session.scalars(
        select(RecoveryFile).where(RecoveryFile.job_id == job.id).order_by(RecoveryFile.id)
    )}


def _statuses(session, job) -> list[str]:
    return [f.status for f in _files(session, job).values()]


# ---- a damaged backup ----
def test_one_damaged_copy_does_not_stop_the_other_files(session, signer, vault, incident):
    """It used to end in an error for the whole recovery: one bad copy of ten, nothing restored."""
    client, store = vault
    paths = [f"C:/docs/{i}.txt" for i in range(10)]
    for path in paths:
        _push(store, incident, path, b"older " + path.encode(), b"newer " + path.encode())
    _damage(store, incident, paths[3], version=2)

    files = _files(session, _recover(session, signer, client, incident, paths))

    assert {f.status for f in files.values()} == {"restoring"}
    assert files[paths[3]].clean_version == 1 and "damaged" in files[paths[3]].detail

    # Still said once the file is back: its newest backup is lost, and somebody should know.
    command = session.get(Command, files[paths[3]].command_id)
    assert recovery.verify_restore(session, command, files[paths[3]].clean_sha256)
    assert files[paths[3]].status == "restored" and "damaged" in files[paths[3]].detail
    assert all(files[p].clean_version == 2 for p in paths if p != paths[3])


def test_a_file_whose_every_copy_is_damaged_fails_alone(session, signer, vault, incident):
    client, store = vault
    _push(store, incident, "C:/lost.txt", b"one", b"two")
    _push(store, incident, "C:/fine.txt", b"fine")
    _damage(store, incident, "C:/lost.txt", 1)
    _damage(store, incident, "C:/lost.txt", 2)

    files = _files(
        session, _recover(session, signer, client, incident, ["C:/lost.txt", "C:/fine.txt"])
    )
    assert files["C:/lost.txt"].status == "failed" and "damaged" in files["C:/lost.txt"].detail
    assert files["C:/fine.txt"].status == "restoring"


# ---- the vault is down ----
def test_files_wait_for_a_vault_that_is_down_and_are_then_restored(
    session, signer, vault, incident, resume
):
    client, store = vault
    paths = [f"C:/docs/{i}.txt" for i in range(40)]  # more than one slice
    for path in paths:
        _push(store, incident, path, b"clean " + path.encode())

    client.down = True
    job = _recover(session, signer, client, incident, paths)
    assert set(_statuses(session, job)) == {"waiting"}
    assert client.asked == 1  # the first file finds out, the others do not ask again
    assert job.status == "running"

    resume(minutes=2)  # still down
    assert set(_statuses(session, job)) == {"waiting"}

    client.down = False
    resume(minutes=2)
    assert set(_statuses(session, job)) == {"restoring"}
    assert len(session.scalars(select(Command)).all()) == 40


def test_a_vault_that_fails_halfway_leaves_only_the_rest_waiting(session, signer, vault, incident):
    client, store = vault
    paths = [f"C:/docs/{i}.txt" for i in range(3)]
    for path in paths:
        _push(store, incident, path, b"clean " + path.encode())
    answer = client.check

    def check(version_id):
        answer(version_id)
        client.down = True

    client.check = check
    job = _recover(session, signer, client, incident, paths)
    assert _statuses(session, job) == ["restoring", "waiting", "waiting"]


def test_waiting_ends_after_a_day(session, signer, vault, incident, resume):
    client, store = vault
    _push(store, incident, "C:/a.txt", b"clean")
    client.down = True
    job = _recover(session, signer, client, incident, ["C:/a.txt"])
    resume(hours=25)
    [record] = _files(session, job).values()
    assert record.status == "failed" and "not available" in record.detail
    assert session.get(RecoveryJob, job.id).status == "completed_with_errors"


def test_a_pass_that_was_cut_short_is_finished_by_the_caretaker(
    session, signer, vault, incident, resume, monkeypatch
):
    """The server is stopped while it plans a large recovery."""
    client, store = vault
    _push(store, incident, "C:/a.txt", b"clean")

    def stopped(*_):
        raise KeyboardInterrupt

    with monkeypatch.context() as patched:
        patched.setattr(client, "check", stopped)
        with pytest.raises(KeyboardInterrupt):
            _recover(session, signer, client, incident, ["C:/a.txt"])
    session.rollback()
    job = session.scalar(select(RecoveryJob))
    assert _statuses(session, job) == ["waiting"]
    resume()  # at once: the first pass may still be at it
    assert _statuses(session, job) == ["waiting"]
    resume(minutes=1)
    assert _statuses(session, job) == ["restoring"]


# ---- the PC could not write the file ----
def _answer(client, headers, command_id: int, success: bool, result: str) -> None:
    client.post("/api/v1/commands/ack", headers=headers,
                json={"command_id": command_id, "success": success, "result": result})


def test_a_failed_restore_is_tried_again(
    client, session, signer, vault, incident, resume, agent_headers
):
    vault_client, store = vault
    _push(store, incident, "C:/open.docx", b"clean")
    job = _recover(session, signer, vault_client, incident, ["C:/open.docx"])
    first = session.scalar(select(Command))
    assert "not_if_saved_after" not in signed_args(first)

    _answer(client, agent_headers, first.id, False, "The process cannot access the file")
    [record] = _files(session, job).values()
    assert record.status == "waiting" and "cannot access the file" in record.detail
    assert session.get(RecoveryJob, job.id).status == "running"

    resume()  # not before the delay is over
    assert _statuses(session, job) == ["waiting"]
    resume(seconds=16)
    [record] = _files(session, job).values()
    assert record.status == "restoring" and record.attempts == 2
    second = session.get(Command, record.command_id)
    assert second.id != first.id
    # Whoever had it open may have saved it: the agent must look before it overwrites.
    assert signed_args(second)["not_if_saved_after"].startswith(
        f"{incident.opened_at:%Y-%m-%dT%H:%M:%S}"
    )

    _answer(client, agent_headers, second.id, True, sha256_hex(b"clean"))
    assert _statuses(session, job) == ["restored"]
    assert session.get(RecoveryJob, job.id).status == "done"


def test_a_restore_is_not_tried_for_ever(
    client, session, signer, vault, incident, resume, agent_headers
):
    vault_client, store = vault
    _push(store, incident, "C:/a.txt", b"clean")
    job = _recover(session, signer, vault_client, incident, ["C:/a.txt"])
    orders = 0
    while (record := next(iter(_files(session, job).values()))).status == "restoring":
        orders += 1
        _answer(client, agent_headers, record.command_id, False, "disk full")
        resume(hours=2)
    assert record.status == "failed" and record.detail == "on the PC: disk full"
    assert orders == 1 + len(recovery.RETRY_DELAYS)


def test_a_file_saved_since_the_attack_counts_as_settled(
    client, session, signer, vault, incident, agent_headers
):
    vault_client, store = vault
    _push(store, incident, "C:/a.txt", b"clean")
    job = _recover(session, signer, vault_client, incident, ["C:/a.txt"])
    [record] = _files(session, job).values()
    _answer(client, agent_headers, record.command_id, False, recovery.RESULT_CHANGED_SINCE)
    assert _statuses(session, job) == ["changed_since"]
    assert session.get(RecoveryJob, job.id).status == "done"


def test_an_old_agent_gets_late_restores_for_a_quarter_of_an_hour_only(
    session, signer, vault, resume
):
    """It has the content inside the order, and overwrites whatever it finds."""
    client, store = vault
    incident = _incident(session, agent_version="0.1.0.0")
    _push(store, incident, "C:/a.txt", b"clean")
    client.down = True
    job = _recover(session, signer, client, incident, ["C:/a.txt"])
    client.down = False
    resume(minutes=14)
    assert _statuses(session, job) == ["restoring"]
    args = signed_args(session.scalar(select(Command)))
    assert base64.b64decode(args["content_base64"]) == b"clean" and "version_id" not in args

    client.down = True
    other = Incident(endpoint_id=incident.endpoint_id, severity="critical", title="another")
    session.add(other)
    job = _recover(session, signer, client, other, ["C:/a.txt"])
    client.down = False
    resume(minutes=16)
    assert _statuses(session, job) == ["failed"]


# ---- the content travels over the agent API, not inside the order ----
def test_the_agent_downloads_what_it_was_told_to_restore(
    app, client, session, signer, vault, incident, agent_headers
):
    vault_client, store = vault
    app.state.vault = vault_client
    content = b"a large file" * 100_000
    _push(store, incident, "C:/big.bin", content)
    _recover(session, signer, vault_client, incident, ["C:/big.bin"])
    [order] = client.get("/api/v1/commands", headers=agent_headers).json()["commands"]
    assert order["args"]["sha256"] == sha256_hex(content)
    assert order["args"]["size"] == len(content)
    assert len(order["signed_payload"]) < 1000  # the file itself is not in the order

    url = f"/api/v1/commands/{order['id']}/content"
    assert client.get(url, headers=agent_headers).content == content
    # Nobody else's, and not once it is done: this is not a way to read the vault.
    assert client.get(url, headers={"X-Client-Cert-CN": "agent-other"}).status_code == 404
    _answer(client, agent_headers, order["id"], True, sha256_hex(content))
    assert client.get(url, headers=agent_headers).status_code == 404


def test_the_download_reports_a_damaged_copy_and_a_missing_vault(
    app, client, session, signer, vault, incident, agent_headers
):
    vault_client, store = vault
    app.state.vault = vault_client
    _push(store, incident, "C:/a.txt", b"clean")
    _recover(session, signer, vault_client, incident, ["C:/a.txt"])
    [order] = client.get("/api/v1/commands", headers=agent_headers).json()["commands"]
    url = f"/api/v1/commands/{order['id']}/content"
    vault_client.down = True
    assert client.get(url, headers=agent_headers).status_code == 503
    vault_client.down = False
    _damage(store, incident, "C:/a.txt", 1)
    assert client.get(url, headers=agent_headers).status_code == 409


# ---- deciding while nothing is known yet ----
def test_a_file_that_still_waits_for_the_vault_is_never_deleted(session, signer, vault, incident):
    from revenant_backend.services.control_unit import RESULT_ONLY_COPY, _Deletions

    client, _ = vault
    client.down = True
    _recover(session, signer, client, incident, ["C:/encrypted-in-place.docx"])
    deletions = _Deletions(session, incident, {})
    assert deletions.reason_to_keep("C:/encrypted-in-place.docx") == RESULT_ONLY_COPY


def test_an_attack_is_answered_even_while_the_vault_is_down(app, client, session, vault):
    """The report that carried the evidence used to fail with the vault, and the agent sent it
    again and again."""
    vault_client, _ = vault
    vault_client.down = True
    app.state.vault = vault_client
    batch = {
        "hostname": "PC-01", "agent_version": "0.2.0.0", "os_version": "Windows 11",
        "events": [
            {"type": "file_version", "payload": {"path": path, "sha256": sha * 64,
                                                 "high_entropy_ratio": 1.0, "format": ""}}
            for path, sha in (("C:/a.docx", "e"), ("C:/b.docx", "f"))
        ],
        "features": [{"kind": "behaviour", "values": [[0.0] * 8] * 30}],
    }
    response = client.post(
        "/api/v1/events", json=batch, headers={"X-Client-Cert-CN": AGENT_CN}
    )
    assert response.status_code == 200
    assert {f.status for f in session.scalars(select(RecoveryFile))} == {"waiting"}
    assert session.scalar(select(Event)) is not None


# ---- an operator asks again ----
def test_an_operator_can_ask_for_another_try(session, signer, vault, incident, resume):
    client, store = vault
    paths = ["C:/a.txt", "C:/b.txt"]
    for path in paths:
        _push(store, incident, path, b"clean " + path.encode())
    client.down = True
    job = _recover(session, signer, client, incident, paths)
    resume(hours=25)
    assert _statuses(session, job) == ["failed", "failed"]

    client.down = False
    session.expire_all()
    assert recovery.retry(session, signer, client, job) == 2
    assert _statuses(session, job) == ["restoring", "restoring"]
    assert recovery.retry(session, signer, client, session.get(RecoveryJob, job.id)) == 0


def test_the_retry_route_reports_and_records_what_it_did(
    app, client, session, signer, vault, incident, resume
):
    from revenant_backend.models import Action

    vault_client, store = vault
    app.state.vault = vault_client
    _push(store, incident, "C:/a.txt", b"clean")
    vault_client.down = True
    job = _recover(session, signer, vault_client, incident, ["C:/a.txt"])
    resume(hours=25)
    vault_client.down = False
    reply = client.post(f"/api/v1/recovery-jobs/{job.id}/retry").json()
    assert reply["restoring"] == 1 and reply["waiting"] == 0
    [entry] = session.scalars(select(Action)).all()
    assert entry.kind == "retry_recovery" and entry.autonomous is False

    assert client.post("/api/v1/recovery-jobs/99/retry").status_code == 404
    planned_long_ago = RecoveryJob(incident_id=incident.id, total_files=1)
    planned_long_ago.files.append(RecoveryFile(path="C:/a.txt", status="failed"))
    session.add(planned_long_ago)
    session.commit()
    refused = client.post(f"/api/v1/recovery-jobs/{planned_long_ago.id}/retry")
    assert refused.status_code == 409 and "older version" in refused.json()["detail"]


# ---- the caretaker ----
def test_one_failing_job_does_not_stop_the_others(app, session, caplog):
    ran = []

    def broken(*_):
        raise RuntimeError("this job always fails")

    def fine(_app, _session, now):
        ran.append(now)

    caretaker = Caretaker(app, jobs=(broken, fine))
    caretaker.run_once()
    caretaker.run_once()
    assert len(ran) == 2
    assert caplog.text.count("caretaker: broken failed") == 1  # once per outage, not every round


def test_the_caretaker_runs_only_where_it_is_asked_to(app, settings):
    import threading

    def caretakers():
        return [t for t in threading.enumerate() if t.name == "caretaker"]

    with TestClient(app):
        assert caretakers() == []
    app.state.settings = settings.model_copy(update={"run_caretaker": True})
    with TestClient(app):
        assert len(caretakers()) == 1
    assert caretakers() == []


# ---- what the vault client makes of an answer ----
@pytest.mark.parametrize("status, error", [
    (409, VersionDamaged), (404, VersionDamaged), (500, VaultUnavailable), (401, VaultUnavailable),
])
def test_the_vault_client_tells_a_bad_copy_from_a_vault_in_trouble(status, error):
    transport = httpx.MockTransport(lambda _: httpx.Response(status))
    client = VaultClient("http://vault", "b", client=httpx.Client(transport=transport))
    with pytest.raises(error):
        client.check(7)
    with pytest.raises(VaultUnavailable):  # nothing to do with a single version
        client.list_versions(1, "C:/a.txt")
    assert client.available() is False


def test_a_vault_that_does_not_answer_is_unavailable():
    def refuse(request):
        raise httpx.ConnectError("refused", request=request)

    client = VaultClient(
        "http://vault", "b", client=httpx.Client(transport=httpx.MockTransport(refuse))
    )
    with pytest.raises(VaultUnavailable):
        client.list_versions(1, "C:/a.txt")
    assert client.available() is False
