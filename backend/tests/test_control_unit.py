"""Control unit: thresholds, ordered autonomous response, guardrails, hash-chained audit."""

import pytest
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
