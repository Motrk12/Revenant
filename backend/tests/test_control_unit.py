"""Control unit: thresholds, ordered autonomous response, guardrails, hash-chained audit."""

import base64
import json
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest
from revenant_vault.store import sha256_hex
from sqlalchemy import select

from revenant_backend import db
from revenant_backend.config import Settings
from revenant_backend.models import (
    Action,
    Alert,
    Command,
    Endpoint,
    Event,
    FileVersion,
    Incident,
    RecoveryJob,
)
from revenant_backend.security import signing
from revenant_backend.services import assistant, audit, control_unit, evaluation
from revenant_backend.services.runtime import Runtime


def signed_args(command):
    """What the agent executes: the arguments inside the signed payload."""
    return json.loads(base64.b64decode(command.signed_payload))["args"]


@pytest.fixture
def endpoint(session) -> Endpoint:
    ep = Endpoint(hostname="PC-01", client_cn="agent-pc01", status="healthy")
    session.add(ep)
    session.flush()
    return ep


def _detect(session, endpoint, *, kind="behaviour", verdict="ransomware", score=0.97,
            technique="T1486"):
    from revenant_backend.models import Detection

    d = Detection(endpoint_id=endpoint.id, model_kind=kind, verdict=verdict, score=score,
                  technique=technique)
    session.add(d)
    session.flush()
    return d


def _push_before_attack(store, endpoint_id, path, data):
    """A version the agent backed up well before the attack, outside any evidence window."""
    version = store.push(endpoint_id, path, data, sha256_hex(data))
    earlier = (datetime.now(UTC) - timedelta(minutes=10)).isoformat(timespec="seconds")
    with sqlite3.connect(store.data_dir / "index.db") as conn:
        conn.execute("UPDATE versions SET ts = ? WHERE id = ?", (earlier, version.id))
    return version


def test_decide_thresholds(settings):
    assert control_unit.decide(0.4, settings) == "log"
    assert control_unit.decide(0.6, settings) == "alert"
    assert control_unit.decide(0.9, settings) == "respond"


def test_low_score_logs_only(session, endpoint, settings):
    d = _detect(session, endpoint, score=0.3)
    outcome = control_unit.handle_detection(session, Runtime(), None, settings, endpoint, d)
    assert outcome.level == "log"
    assert session.scalars(select(Alert)).all() == []
    assert endpoint.status == "healthy"


def test_mid_score_alerts_and_marks_suspicious(session, endpoint, settings):
    d = _detect(session, endpoint, score=0.6)
    outcome = control_unit.handle_detection(session, Runtime(), None, settings, endpoint, d)
    assert outcome.level == "alert"
    assert endpoint.status == "suspicious"
    assert len(session.scalars(select(Alert)).all()) == 1
    assert session.scalars(select(Incident)).all() == []  # no incident for an alert


def test_high_score_autonomous_full_response_in_order(session, endpoint, settings, signer):
    d = _detect(session, endpoint, score=0.97)
    outcome = control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint, d,
        target_process={"image": "evil.exe", "pid": 4321},
        target_files=["C:/docs/report.docx"],
    )
    assert outcome.level == "respond" and outcome.incident_id is not None
    # ordered: contain, repair, and only then delete
    assert outcome.steps == ["terminate", "quarantine", control_unit.STEP_START_RECOVERY, "delete"]
    assert endpoint.status == "infected"

    # signed commands issued for the three destructive steps (not for start_recovery)
    kinds = [c.kind for c in session.scalars(select(Command).order_by(Command.id))]
    assert kinds == ["terminate", "quarantine", "delete"]
    assert outcome.commands_issued == 3

    # each command verifies against the backend's key
    for command in session.scalars(select(Command)):
        body = signing.verify(signer.public_key, command.signed_payload, command.signature)
        assert body["kind"] == command.kind

    assert session.scalars(select(RecoveryJob)).one().total_files == 1
    assert audit.verify_chain(session) is True


def test_network_detection_isolates(session, endpoint, settings, signer):
    d = _detect(session, endpoint, kind="network", verdict="portscan", score=0.9, technique="T1046")
    outcome = control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint, d,
    )
    assert "isolate" in outcome.steps
    assert "isolate" in [c.kind for c in session.scalars(select(Command))]


def test_critical_process_not_terminated(session, endpoint, settings, signer):
    d = _detect(session, endpoint, score=0.99)
    outcome = control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint, d,
        target_process={"image": "lsass.exe", "pid": 700}, target_files=[],
    )
    assert control_unit.STEP_ALERT_CRITICAL in outcome.steps
    assert "terminate" not in outcome.steps
    assert [c.kind for c in session.scalars(select(Command))] == []  # no kill command


PYTHON = r"C:\Users\me\AppData\Local\Programs\Python\Python311\python.exe"


def test_script_attacker_is_stopped_but_its_interpreter_stays(session, endpoint, settings, signer):
    # 18 December 2026: quarantining "the attacker's program" moved python.exe aside, and every
    # Python program on the PC stopped working, the management server included.
    d = _detect(session, endpoint, score=0.99)
    outcome = control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint, d,
        target_process={"image": "python.exe", "pid": 23576, "path": PYTHON}, target_files=[],
    )
    assert outcome.steps[:2] == ["terminate", control_unit.STEP_KEEP_SCRIPT_HOST]
    assert "quarantine" not in outcome.steps
    assert [c.kind for c in session.scalars(select(Command))] == ["terminate"]
    kept = session.scalars(
        select(Action).where(Action.kind == control_unit.STEP_KEEP_SCRIPT_HOST)
    ).one()
    assert kept.target == PYTHON and kept.result == "recorded"
    assert audit.verify_chain(session) is True


@pytest.mark.parametrize("image, path", [
    ("powershell.exe", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
    ("NODE.EXE", r"D:\tools\node\NODE.EXE"),
    ("python.exe", None),  # no path reported: the image name decides
])
def test_no_interpreter_is_quarantined(session, endpoint, settings, signer, image, path):
    d = _detect(session, endpoint, score=0.99)
    process = {"image": image, "pid": 50} | ({"path": path} if path else {})
    control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint, d,
        target_process=process, target_files=[],
    )
    assert [c.kind for c in session.scalars(select(Command))] == ["terminate"]


def test_manual_approval_never_offers_to_quarantine_an_interpreter(
    session, endpoint, settings, signer
):
    d = _detect(session, endpoint, score=0.99)
    control_unit.handle_detection(
        session, Runtime(mode="manual"), signer, settings, endpoint, d,
        target_process={"image": "python.exe", "pid": 23576, "path": PYTHON}, target_files=[],
    )
    waiting = session.scalars(
        select(Action.kind).where(Action.result == "awaiting_approval")
    ).all()
    assert waiting == ["terminate"]


def test_a_repeated_detection_records_the_kept_interpreter_once(
    session, endpoint, settings, signer
):
    process = {"image": "python.exe", "pid": 23576, "path": PYTHON, "started_at": "10:55:04"}
    for _ in range(3):
        control_unit.handle_detection(
            session, Runtime(mode="autonomous"), signer, settings, endpoint,
            _detect(session, endpoint), target_process=process, target_files=[],
        )
    kinds = session.scalars(select(Action.kind).order_by(Action.id)).all()
    assert kinds.count(control_unit.STEP_KEEP_SCRIPT_HOST) == 1
    assert kinds.count("terminate") == 1


def test_manual_mode_waits_for_approval(session, endpoint, settings, signer):
    d = _detect(session, endpoint, score=0.97)
    outcome = control_unit.handle_detection(
        session, Runtime(mode="manual"), signer, settings, endpoint, d,
        target_process={"image": "evil.exe", "pid": 10}, target_files=["C:/a.txt"],
    )
    assert outcome.approval_required is True and outcome.commands_issued == 0
    assert session.scalars(select(Command)).all() == []
    incident = session.get(Incident, outcome.incident_id)
    assert incident.state == "open"
    assert all(a.result == "awaiting_approval" for a in incident.actions
               if a.kind in ("terminate", "quarantine", "delete"))

    # approval releases the signed commands
    issued = control_unit.approve_incident(session, signer, incident)
    assert issued == 3 and incident.state == "responding"
    assert [c.kind for c in session.scalars(select(Command).order_by(Command.id))] == [
        "terminate", "quarantine", "delete"
    ]


def test_rate_limit_caps_commands(session, endpoint, signer):
    settings = Settings(alert_threshold=0.5, respond_threshold=0.85, rate_limit_max_commands=2)
    d = _detect(session, endpoint, score=0.97)
    outcome = control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint, d,
        target_process={"image": "evil.exe", "pid": 1}, target_files=["C:/a.txt", "C:/b.txt"],
    )
    # terminate, quarantine, delete a.txt, delete b.txt = 4 destructive steps, capped at 2 commands
    assert outcome.commands_issued == 2
    rate_limited = [a for a in session.scalars(select(Action)) if a.result == "rate_limited"]
    assert len(rate_limited) == 2


def test_audit_chain_detects_tampering(session, endpoint, settings, signer):
    d = _detect(session, endpoint, score=0.97)
    control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint, d,
        target_process={"image": "evil.exe", "pid": 5}, target_files=["C:/a.txt"],
    )
    assert audit.verify_chain(session) is True
    # tamper with a recorded action's target -> chain must break
    action = session.scalars(select(Action).order_by(Action.id)).first()
    action.target = "pid:9999"
    session.flush()
    assert audit.verify_chain(session) is False


# --------------------------------------------------------------------------- semi-automatic mode
# The middle rung of the ladder: everything reversible happens immediately, only irreversible
# deletion waits for a human. See services/policy.py for the table these assert.
@pytest.fixture
def vault(tmp_path):
    """A real in-process vault (agent pushes, backend reads), so recovery is exercised for real."""
    from fastapi.testclient import TestClient
    from revenant_vault.config import Settings as VaultSettings
    from revenant_vault.main import create_app as create_vault_app
    from revenant_vault.store import VersionStore

    from revenant_backend.vault_client import VaultClient

    vault_settings = VaultSettings(data_dir=tmp_path / "vault", agent_token="a", backend_token="b")
    client = TestClient(create_vault_app(vault_settings))
    store = VersionStore(vault_settings.data_dir)
    return VaultClient("http://testserver", "b", client=client), store


def test_semi_auto_stops_the_attack_immediately(session, endpoint, settings, signer):
    """terminate and quarantine are reversible, so they must not wait for anyone."""
    d = _detect(session, endpoint, score=0.97)
    outcome = control_unit.handle_detection(
        session, Runtime(mode="semi_auto"), signer, settings, endpoint, d,
        target_process={"image": "evil.exe", "pid": 4321},
    )
    assert [c.kind for c in session.scalars(select(Command).order_by(Command.id))] == [
        "terminate", "quarantine"
    ]
    assert outcome.commands_issued == 2
    assert outcome.approval_required is False  # nothing was held back
    assert session.get(Incident, outcome.incident_id).state == "responding"


def test_semi_auto_isolates_and_blocks_immediately(session, endpoint, settings, signer):
    """Network containment is a firewall rule, so it is reversible and immediate."""
    d = _detect(session, endpoint, kind="network", verdict="portscan", score=0.9, technique="T1046")
    control_unit.handle_detection(
        session, Runtime(mode="semi_auto"), signer, settings, endpoint, d, source_ip="10.0.0.66",
    )
    kinds = [c.kind for c in session.scalars(select(Command).order_by(Command.id))]
    assert kinds == ["block_ip", "isolate"]


def test_semi_auto_holds_delete_for_approval(session, endpoint, settings, signer):
    """The one irreversible action: recorded, but no command issued."""
    d = _detect(session, endpoint, score=0.97)
    outcome = control_unit.handle_detection(
        session, Runtime(mode="semi_auto"), signer, settings, endpoint, d,
        target_process={"image": "evil.exe", "pid": 1}, target_files=["C:/docs/report.docx"],
    )
    assert outcome.approval_required is True
    assert "delete" not in [c.kind for c in session.scalars(select(Command))]

    delete_action = next(
        a for a in session.get(Incident, outcome.incident_id).actions if a.kind == "delete"
    )
    assert delete_action.result == "awaiting_approval"
    assert delete_action.autonomous is False  # not issued without a human

    # The attack was still stopped, so the incident is responding, not merely open.
    assert session.get(Incident, outcome.incident_id).state == "responding"


def test_semi_auto_recovers_files_with_no_approval(session, endpoint, settings, signer, vault):
    """Restoring a verified clean version is reversible, so semi_auto repairs the damage itself."""
    vault_client, store = vault
    path = "C:/docs/report.docx"
    clean = b"the original clean bytes"
    store.push(endpoint.id, path, clean, sha256_hex(clean))

    d = _detect(session, endpoint, score=0.97)
    outcome = control_unit.handle_detection(
        session, Runtime(mode="semi_auto"), signer, settings, endpoint, d,
        target_files=[path], vault=vault_client,
    )

    restores = [c for c in session.scalars(select(Command)) if c.kind == "restore"]
    assert len(restores) == 1
    assert restores[0].target == path
    job = session.scalars(select(RecoveryJob)).one()
    assert job.status == "running" and job.total_files == 1
    assert outcome.incident_id is not None


def test_manual_mode_does_not_recover(session, endpoint, settings, signer, vault):
    """In manual mode even the restore waits, so no restore command is issued up front."""
    vault_client, store = vault
    path = "C:/docs/report.docx"
    store.push(endpoint.id, path, b"clean", sha256_hex(b"clean"))

    d = _detect(session, endpoint, score=0.97)
    control_unit.handle_detection(
        session, Runtime(mode="manual"), signer, settings, endpoint, d,
        target_files=[path], vault=vault_client,
    )
    assert [c for c in session.scalars(select(Command)) if c.kind == "restore"] == []


def test_approving_a_semi_auto_incident_releases_only_the_held_delete(
    session, endpoint, settings, signer
):
    d = _detect(session, endpoint, score=0.97)
    outcome = control_unit.handle_detection(
        session, Runtime(mode="semi_auto"), signer, settings, endpoint, d,
        target_process={"image": "evil.exe", "pid": 1},
        target_files=["C:/a.txt", "C:/b.txt"],
    )
    incident = session.get(Incident, outcome.incident_id)
    before = [c.kind for c in session.scalars(select(Command).order_by(Command.id))]
    assert before == ["terminate", "quarantine"]  # the two deletes are held

    issued = control_unit.approve_incident(session, signer, incident)

    assert issued == 2  # only the deletes
    after = [c.kind for c in session.scalars(select(Command).order_by(Command.id))]
    assert after == ["terminate", "quarantine", "delete", "delete"]
    assert incident.state == "responding"
    assert audit.verify_chain(session) is True


def test_approving_never_deletes_a_file_recovery_put_back(
    session, endpoint, settings, signer, vault
):
    """semi_auto restores the damaged files and only then asks about deleting. Approving must remove
    the attacker's own file, never the document that was just repaired."""
    vault_client, store = vault
    document, locked = "C:/docs/report.docx", "C:/docs/report.docx.locked"
    _push_before_attack(store, endpoint.id, document, b"clean")

    outcome = control_unit.handle_detection(
        session, Runtime(mode="semi_auto"), signer, settings, endpoint,
        _detect(session, endpoint), target_files=[document, locked], vault=vault_client,
    )
    incident = session.get(Incident, outcome.incident_id)
    deletes = {a.target: a.result for a in incident.actions if a.kind == "delete"}
    assert deletes == {document: control_unit.RESULT_NOT_NEEDED, locked: "awaiting_approval"}
    assert outcome.approval_required is True

    assert control_unit.approve_incident(session, signer, incident) == 1
    commands = session.scalars(select(Command).order_by(Command.id)).all()
    assert [(c.kind, c.target) for c in commands] == [("restore", document), ("delete", locked)]
    assert audit.verify_chain(session) is True


def test_nothing_waits_for_approval_when_every_file_was_restored(
    session, endpoint, settings, signer, vault
):
    vault_client, store = vault
    path = "C:/docs/report.docx"
    _push_before_attack(store, endpoint.id, path, b"clean")

    outcome = control_unit.handle_detection(
        session, Runtime(mode="semi_auto"), signer, settings, endpoint,
        _detect(session, endpoint), target_files=[path], vault=vault_client,
    )
    assert outcome.approval_required is False
    incident = session.get(Incident, outcome.incident_id)
    assert incident.state == "responding"

    # A withdrawn delete is not reported as something that waited for, or got, an approval.
    assert evaluation.response_metrics(session)["actions_with_a_command"] == 0
    explained = assistant.render_context(assistant.build_context(session, incident))
    assert "needed approval" not in explained and "restored instead" in explained


def _rename(session, endpoint, old, new, ratio=1.0):
    """A rename the agent reported, and what it found in the file (None: not read yet)."""
    session.add(Event(endpoint_id=endpoint.id, type="file", ts=datetime.now(UTC),
                      payload={"path": new, "kind": "Renamed", "old_path": old}))
    if ratio is not None:
        payload = {"path": new, "sha256": f"sha of {new}", "high_entropy_ratio": ratio,
                   "previous_path": old}
        session.add(Event(endpoint_id=endpoint.id, type="file_version", ts=datetime.now(UTC),
                          payload=payload))
        session.add(FileVersion(endpoint_id=endpoint.id, path=new, sha256=f"sha of {new}",
                                high_entropy_ratio=ratio))
    session.flush()


@pytest.mark.parametrize("mode", ["autonomous", "semi_auto", "manual"])
def test_the_only_copy_of_a_file_is_never_deleted(
    session, endpoint, settings, signer, vault, mode
):
    """Never backed up before the attack: the encrypted file is all that is left of it."""
    vault_client, _ = vault
    lost = "C:/docs/never-backed-up.docx"
    _rename(session, endpoint, lost, f"{lost}.locked")

    outcome = control_unit.handle_detection(
        session, Runtime(mode=mode), signer, settings, endpoint, _detect(session, endpoint),
        target_files=[lost, f"{lost}.locked"], damaged_files=[lost], vault=vault_client,
    )
    incident = session.get(Incident, outcome.incident_id)
    control_unit.approve_incident(session, signer, incident, vault=vault_client)

    assert [c.kind for c in session.scalars(select(Command))] == []
    kept = [a.result for a in session.scalars(select(Action).where(Action.kind == "delete"))]
    assert kept == [control_unit.RESULT_ONLY_COPY] * 2


@pytest.mark.parametrize("ratio", [1.0, None])  # a photo looks as random as ciphertext
def test_a_file_the_user_renamed_during_an_attack_is_not_deleted(
    session, endpoint, settings, signer, vault, ratio
):
    vault_client, _ = vault
    _rename(session, endpoint, "C:/docs/IMG_1.jpg", "C:/docs/holiday.jpg", ratio)
    control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint,
        _detect(session, endpoint), target_files=["C:/docs/holiday.jpg"], damaged_files=[],
        vault=vault_client,
    )
    assert session.scalars(select(Command)).all() == []


@pytest.mark.parametrize("seen", [0.1, None])
def test_a_document_saved_the_way_office_saves_is_rolled_back_not_deleted(
    session, endpoint, settings, signer, vault, seen
):
    """Word writes a temporary file and renames it over the document. In a false alarm the document
    must not be deleted as if it were the temporary file's encrypted copy."""
    from revenant_backend.services import recovery

    vault_client, store = vault
    document, temporary = "C:/docs/thesis.docx", "C:/docs/~tmp1.tmp"
    _push_before_attack(store, endpoint.id, document, b"yesterday")
    session.add(FileVersion(endpoint_id=endpoint.id, path=document, sha256="old",
                            high_entropy_ratio=0.1, ts=datetime.now(UTC) - timedelta(days=1)))
    session.add(Event(endpoint_id=endpoint.id, type="file", ts=datetime.now(UTC),
                      payload={"path": temporary, "kind": "Created"}))
    _rename(session, endpoint, temporary, document, ratio=seen)

    since = datetime.now(UTC) - timedelta(seconds=35)
    damaged, suspect = recovery.changed_since(session, endpoint.id, since)
    # Nothing is lost with the temporary file, so it is not brought back.
    assert (damaged, suspect) == ([document], frozenset())

    control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint,
        _detect(session, endpoint), target_files=[temporary, document], damaged_files=damaged,
        vault=vault_client,
    )
    assert ("restore", document) in _issued(session)
    assert ("delete", document) not in _issued(session)


def test_a_photo_or_office_document_is_never_the_attackers_output(
    session, endpoint, settings, signer
):
    """They look random, but start like the format they are. Only what starts like nothing known is
    deleted as an encrypted copy."""
    for name, kind in (("photo.jpg", "jpeg"), ("report.docx", "zip"), ("x.docx.locked", "")):
        session.add(FileVersion(endpoint_id=endpoint.id, path=f"C:/docs/{name}", sha256=name,
                                high_entropy_ratio=1.0, format=kind))
    session.flush()
    control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint,
        _detect(session, endpoint),
        target_files=["C:/docs/photo.jpg", "C:/docs/report.docx", "C:/docs/x.docx.locked"],
    )
    assert _issued(session) == [("delete", "C:/docs/x.docx.locked")]


def test_a_new_document_saved_through_a_temporary_file_is_left_alone(
    session, endpoint, settings, signer, vault
):
    from revenant_backend.services import recovery

    vault_client, _ = vault
    document, temporary = "C:/docs/new.docx", "C:/docs/~tmp2.tmp"
    _rename(session, endpoint, temporary, document, ratio=0.1)
    since = datetime.now(UTC) - timedelta(seconds=35)
    damaged, suspect = recovery.changed_since(session, endpoint.id, since)
    control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint,
        _detect(session, endpoint), target_files=[document], damaged_files=damaged,
        suspect_hashes=suspect, vault=vault_client,
    )
    assert ("delete", document) not in _issued(session)


def _issued(session):
    return [(c.kind, c.target) for c in session.scalars(select(Command).order_by(Command.id))]


def test_approving_in_manual_mode_restores_the_files_before_deleting_anything(
    session, endpoint, settings, signer, vault
):
    """Manual mode holds the restore too. Approving used to release only the deletes, which left
    nothing of the attacked files on the PC."""
    vault_client, store = vault
    document, locked = "C:/docs/report.docx", "C:/docs/report.docx.locked"
    _push_before_attack(store, endpoint.id, document, b"clean")
    _rename(session, endpoint, document, locked)

    outcome = control_unit.handle_detection(
        session, Runtime(mode="manual"), signer, settings, endpoint, _detect(session, endpoint),
        target_process={"image": "evil.exe", "pid": 10}, target_files=[document, locked],
        damaged_files=[document], vault=vault_client,
    )
    assert session.scalars(select(Command)).all() == []
    incident = session.get(Incident, outcome.incident_id)
    assert control_unit.approve_incident(session, signer, incident, vault=vault_client) == 3

    commands = session.scalars(select(Command).order_by(Command.id)).all()
    assert [(c.kind, c.target) for c in commands] == [
        ("terminate", "pid:10"), ("quarantine", "evil.exe"),
        ("restore", document), ("delete", locked),
    ]
    assert base64.b64decode(signed_args(commands[2])["content_base64"]) == b"clean"
    assert audit.verify_chain(session) is True


def test_the_stop_order_does_not_wait_for_the_restores(
    session, endpoint, settings, signer, vault
):
    """Preparing the restores of a large attack takes seconds. By the time the first file is read
    from the vault, another connection (the agent's long-poll) can already see the stop order."""
    vault_client, store = vault
    paths = [f"C:/docs/{i}.txt" for i in range(40)]
    for path in paths:
        _push_before_attack(store, endpoint.id, path, path.encode())
    seen: list[list[str]] = []
    read = vault_client.read_content_base64

    def watched(version_id):
        with db.session_scope() as other:
            seen.append([c.kind for c in other.scalars(select(Command).order_by(Command.id))])
        return read(version_id)

    vault_client.read_content_base64 = watched
    control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint,
        _detect(session, endpoint), target_process={"image": "evil.exe", "pid": 7},
        damaged_files=paths, vault=vault_client,
    )
    assert seen[0] == ["terminate", "quarantine"]
    assert seen[-1].count("restore") == 32  # and the first slices of restores as well


def test_a_job_is_not_done_before_its_last_file_is_planned(
    session, endpoint, settings, signer, vault
):
    """The agent acknowledges the first files while later ones are still being prepared."""
    from revenant_backend.services import recovery

    vault_client, store = vault
    paths = [f"C:/docs/{i}.txt" for i in range(20)]
    for path in paths:
        _push_before_attack(store, endpoint.id, path, path.encode())
    read = vault_client.read_content_base64
    statuses = []

    def acknowledge_early(version_id):
        with db.session_scope() as agent:
            for command in agent.scalars(select(Command).where(Command.status == "pending")):
                command.status = "acked"
                recovery.verify_restore(agent, command, signed_args(command)["sha256"])
            agent.commit()
            statuses.extend(agent.scalars(select(RecoveryJob.status)))
        return read(version_id)

    vault_client.read_content_base64 = acknowledge_early
    control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint,
        _detect(session, endpoint), damaged_files=paths, vault=vault_client,
    )
    session.commit()
    assert set(statuses) == {"running"}
    acknowledge_early(1)
    assert statuses[-1] == "done"


def test_a_large_recovery_does_not_use_up_the_budget_for_the_next_attack(
    session, endpoint, signer, vault
):
    settings = Settings(rate_limit_max_commands=3)
    vault_client, store = vault
    paths = [f"C:/docs/{i}.txt" for i in range(10)]
    for path in paths:
        _push_before_attack(store, endpoint.id, path, path.encode())

    def attack(pid, files):
        control_unit.handle_detection(
            session, Runtime(mode="autonomous"), signer, settings, endpoint,
            _detect(session, endpoint), target_process={"image": "evil.exe", "pid": pid},
            damaged_files=files, vault=vault_client,
        )

    attack(1, paths)
    attack(2, [])
    stopped = session.scalars(select(Command.target).where(Command.kind == "terminate")).all()
    assert stopped == ["pid:1", "pid:2"]


@pytest.mark.parametrize("mode", ["autonomous", "manual"])
def test_the_same_order_is_not_given_twice(session, endpoint, settings, signer, mode):
    """The rule and the model both judge one batch, and the next batch repeats the same attack."""
    for _ in range(3):
        outcome = control_unit.handle_detection(
            session, Runtime(mode=mode), signer, settings, endpoint, _detect(session, endpoint),
            target_process={"image": "evil.exe", "pid": 7}, target_files=["C:/docs/a.locked"],
        )
    actions = session.scalars(select(Action).where(Action.kind != "start_recovery")).all()
    assert sorted(a.kind for a in actions) == ["delete", "quarantine", "terminate"]
    assert outcome.approval_required is (mode == "manual")
    incident = session.get(Incident, outcome.incident_id)
    assert incident.state == ("open" if mode == "manual" else "responding")


def test_an_approved_stop_order_still_names_the_program(session, endpoint, settings, signer):
    """Windows may give the PID to another program while a person decides, so the order must carry
    the name and start time the agent compares."""
    process = {"image": "evil.exe", "pid": 7, "started_at": "10:00"}
    outcome = control_unit.handle_detection(
        session, Runtime(mode="manual"), signer, settings, endpoint, _detect(session, endpoint),
        target_process=process,
    )
    control_unit.approve_incident(session, signer, session.get(Incident, outcome.incident_id))
    order = session.scalar(select(Command).where(Command.kind == "terminate"))
    assert order.args == {"image": "evil.exe", "started_at": "10:00"}
    # The approval is on the record, and the orders' own entries still verify after it.
    entry = session.scalar(select(Action).where(Action.kind == "approve"))
    assert entry.autonomous is False
    assert audit.verify_chain(session)


def test_a_new_program_with_a_reused_pid_is_still_stopped(session, endpoint, settings, signer):
    for image, started in (("evil.exe", "10:00"), ("evil.exe", "10:00"), ("other.exe", "10:05")):
        control_unit.handle_detection(
            session, Runtime(mode="autonomous"), signer, settings, endpoint,
            _detect(session, endpoint),
            target_process={"image": image, "pid": 7, "started_at": started},
        )
        for action in session.scalars(select(Action).where(Action.kind == "terminate")):
            action.result = "ok"
        session.flush()
    stopped = session.scalars(
        select(Command).where(Command.kind == "terminate").order_by(Command.id)
    )
    assert [c.args["image"] for c in stopped] == ["evil.exe", "other.exe"]


def test_a_program_already_stopped_and_quarantined_costs_no_more_commands(
    session, endpoint, settings, signer
):
    process = {"image": "evil.exe", "pid": 7, "started_at": "10:00"}
    for _ in range(3):
        control_unit.handle_detection(
            session, Runtime(mode="autonomous"), signer, settings, endpoint,
            _detect(session, endpoint), target_process=process,
        )
        for action in session.scalars(select(Action).where(Action.result == "pending")):
            action.result = "ok"
        session.flush()
    assert [kind for kind, _ in _issued(session)] == ["terminate", "quarantine"]
    # The same program started again: stop it and move it aside again.
    control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint,
        _detect(session, endpoint), target_process=process | {"pid": 8, "started_at": "10:01"},
    )
    assert [kind for kind, _ in _issued(session)] == ["terminate", "quarantine"] * 2


def test_an_order_that_failed_is_given_again(session, endpoint, settings, signer):
    def detect():
        control_unit.handle_detection(
            session, Runtime(mode="autonomous"), signer, settings, endpoint,
            _detect(session, endpoint), target_process={"image": "evil.exe", "pid": 7},
        )

    detect()
    for action in session.scalars(select(Action).where(Action.kind == "terminate")):
        action.result = "error: access denied"
    session.flush()
    detect()
    kinds = [c.kind for c in session.scalars(select(Command).order_by(Command.id))]
    assert kinds == ["terminate", "quarantine", "terminate"]


def test_cleaning_up_never_uses_the_commands_that_stop_the_attacker(session, endpoint, signer):
    """The encryption rule can fire before the agent knows which process is writing. Its clean-up
    must leave room for the stop order that follows."""
    settings = Settings(rate_limit_max_commands=25)
    control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint,
        _detect(session, endpoint), target_files=[f"C:/docs/{i}.locked" for i in range(60)],
    )
    control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint,
        _detect(session, endpoint), target_process={"image": "evil.exe", "pid": 7},
    )
    kinds = [c.kind for c in session.scalars(select(Command).order_by(Command.id))]
    assert kinds == ["delete"] * 20 + ["terminate", "quarantine"]


def test_simultaneous_responses_keep_one_audit_chain(session, settings, signer):
    """Two PCs attacked at once are handled on two threads; both extend the same chain."""
    import threading

    endpoints = [Endpoint(hostname=f"PC-{i}", client_cn=f"cn-{i}") for i in range(4)]
    session.add_all(endpoints)
    session.commit()

    def respond(endpoint_id):
        with db.session_scope() as own:
            endpoint = own.get(Endpoint, endpoint_id)
            for pid in range(5):
                control_unit.handle_detection(
                    own, Runtime(mode="autonomous"), signer, settings, endpoint,
                    _detect(own, endpoint), target_process={"image": "evil.exe", "pid": pid},
                )
                own.commit()

    threads = [threading.Thread(target=respond, args=(e.id,)) for e in endpoints]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(session.scalars(select(Action)).all()) >= 20
    assert audit.verify_chain(session) is True


def test_a_late_manual_approval_spares_files_the_operator_already_restored(
    session, endpoint, settings, signer, vault
):
    """The operator's restore opens its own incident; the first one still holds its deletes."""
    vault_client, store = vault
    path = "C:/docs/report.docx"
    _push_before_attack(store, endpoint.id, path, b"clean")
    session.add(Event(endpoint_id=endpoint.id, type="file", ts=datetime.now(UTC),
                      payload={"path": path, "kind": "Modified"}))
    detection = _detect(session, endpoint)
    # Windows paths ignore case, so the same file may be named differently in the two events.
    outcome = control_unit.handle_detection(
        session, Runtime(mode="manual"), signer, settings, endpoint, detection,
        target_process={"image": "evil.exe", "pid": 10}, target_files=[path.upper()],
        vault=vault_client,
    )
    control_unit.restore_from_detection(session, signer, settings, vault_client, detection)

    incident = session.get(Incident, outcome.incident_id)
    control_unit.approve_incident(session, signer, incident)

    kinds = [c.kind for c in session.scalars(select(Command).order_by(Command.id))]
    assert kinds == ["restore", "terminate", "quarantine"]


@pytest.mark.parametrize("mode", ["autonomous", "semi_auto"])
def test_a_repeat_detection_never_deletes_a_restored_file(
    session, endpoint, settings, signer, vault, mode
):
    """The agent's own restore shows up as a file change in the next batch, while the 30 s
    behaviour window still scores as an attack. Recovery plans a file once, so a delete issued then
    would never be repaired."""
    vault_client, store = vault
    path = "C:/docs/report.docx"
    _push_before_attack(store, endpoint.id, path, b"clean")

    for _ in range(2):
        outcome = control_unit.handle_detection(
            session, Runtime(mode=mode), signer, settings, endpoint,
            _detect(session, endpoint), target_files=[path], vault=vault_client,
        )
    incident = session.get(Incident, outcome.incident_id)
    control_unit.approve_incident(session, signer, incident)

    commands = session.scalars(select(Command).order_by(Command.id)).all()
    assert commands[-1].kind == "restore"


def test_the_three_modes_differ_only_where_they_should(session, endpoint, settings, signer):
    """autonomous issues everything, manual issues nothing, semi_auto issues all but the delete."""
    issued_by_mode = {}
    for mode in ("autonomous", "semi_auto", "manual"):
        ep = Endpoint(hostname=f"PC-{mode}", client_cn=f"cn-{mode}", status="healthy")
        session.add(ep)
        session.flush()
        d = _detect(session, ep, score=0.97)
        control_unit.handle_detection(
            session, Runtime(mode=mode), signer, settings, ep, d,
            target_process={"image": "evil.exe", "pid": 7}, target_files=["C:/a.txt"],
        )
        issued_by_mode[mode] = sorted(
            c.kind for c in session.scalars(select(Command)) if c.endpoint_id == ep.id
        )

    assert issued_by_mode["autonomous"] == ["delete", "quarantine", "terminate"]
    assert issued_by_mode["semi_auto"] == ["quarantine", "terminate"]
    assert issued_by_mode["manual"] == []


def test_restore_skips_the_attackers_newest_version(session, endpoint, settings, signer, vault):
    """The agent backs up every write, so the encrypted bytes are in the vault too, and newest."""
    vault_client, store = vault
    path = "C:/docs/report.docx"
    clean = b"the original clean bytes"
    _push_before_attack(store, endpoint.id, path, clean)
    store.push(endpoint.id, path, b"\x8f\x02 encrypted", sha256_hex(b"\x8f\x02 encrypted"))

    control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint,
        _detect(session, endpoint, score=0.97), damaged_files=[path], vault=vault_client,
    )

    restore = session.scalars(select(Command).where(Command.kind == "restore")).one()
    assert base64.b64decode(signed_args(restore)["content_base64"]) == clean


def test_a_file_newer_than_the_window_restores_its_last_non_suspect_version(
    session, endpoint, settings, signer, vault
):
    """Created just before the attack: no version predates the window, so the high-entropy write
    the agent flagged is skipped instead."""
    vault_client, store = vault
    path = "C:/docs/new.txt"
    clean, encrypted = b"written a moment ago", b"\x8f\x02 encrypted"
    store.push(endpoint.id, path, clean, sha256_hex(clean))
    store.push(endpoint.id, path, encrypted, sha256_hex(encrypted))

    control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint,
        _detect(session, endpoint, score=0.97), damaged_files=[path], vault=vault_client,
        suspect_hashes=frozenset({sha256_hex(encrypted)}),
    )

    restore = session.scalars(select(Command).where(Command.kind == "restore")).one()
    assert base64.b64decode(signed_args(restore)["content_base64"]) == clean


def test_repeat_detection_joins_the_incident(session, endpoint, settings, signer, vault):
    """The agent re-sends the last 30 s every batch: one attack must stay one incident, still be
    contained on every detection, and only newly damaged files get added to its recovery."""
    vault_client, store = vault
    for name in ("a", "b"):
        _push_before_attack(store, endpoint.id, f"C:/docs/{name}.txt", name.encode())

    first = control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint,
        _detect(session, endpoint, score=0.97), target_process={"image": "evil.exe", "pid": 7},
        damaged_files=["C:/docs/a.txt"], vault=vault_client,
    )
    second = control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint,
        _detect(session, endpoint, score=0.95), target_process={"image": "evil.exe", "pid": 8},
        damaged_files=["C:/docs/a.txt", "C:/docs/b.txt"], vault=vault_client,
    )

    assert second.incident_id == first.incident_id
    assert len(session.scalars(select(Incident)).all()) == 1
    commands = session.scalars(select(Command).order_by(Command.id)).all()
    assert [c.target for c in commands if c.kind == "terminate"] == ["pid:7", "pid:8"]
    assert [c.target for c in commands if c.kind == "restore"] == ["C:/docs/a.txt", "C:/docs/b.txt"]
    job = session.scalars(select(RecoveryJob)).one()
    assert job.total_files == 2


def test_a_detection_after_the_window_opens_a_new_incident(session, endpoint, signer):
    settings = Settings(evidence_window_seconds=0)
    first = control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint,
        _detect(session, endpoint, score=0.97),
    )
    # Windows' clock can give both detections the same time; the second comes later.
    session.get(Incident, first.incident_id).opened_at -= timedelta(seconds=1)
    session.flush()
    second = control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint,
        _detect(session, endpoint, score=0.97),
    )
    assert second.incident_id != first.incident_id
