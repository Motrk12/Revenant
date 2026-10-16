"""Control unit: thresholds, ordered autonomous response, guardrails, hash-chained audit."""

import base64
import sqlite3
from datetime import UTC, datetime, timedelta

import pytest
from revenant_vault.store import sha256_hex
from sqlalchemy import select

from revenant_backend.config import Settings
from revenant_backend.models import Action, Alert, Command, Endpoint, Incident, RecoveryJob
from revenant_backend.security import signing
from revenant_backend.services import audit, control_unit
from revenant_backend.services.runtime import Runtime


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
    # ordered: terminate, quarantine, delete, start_recovery
    assert outcome.steps == ["terminate", "quarantine", "delete", control_unit.STEP_START_RECOVERY]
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
    assert base64.b64decode(restore.args["content_base64"]) == clean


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
    assert base64.b64decode(restore.args["content_base64"]) == clean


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
    second = control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint,
        _detect(session, endpoint, score=0.97),
    )
    assert second.incident_id != first.incident_id
