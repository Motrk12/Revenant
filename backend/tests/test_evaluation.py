"""Operational metrics (P9): the numbers the evaluation chapter quotes about the system itself.

These are measurements of recorded rows, so the tests drive a real response through the control unit
and then assert the derived figures, rather than asserting on hand-built numbers.
"""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from revenant_backend.models import (
    Action,
    Command,
    Detection,
    Endpoint,
    Incident,
    RecoveryFile,
    RecoveryJob,
)
from revenant_backend.services import evaluation
from revenant_backend.services.runtime import Runtime


@pytest.fixture
def endpoint(session) -> Endpoint:
    ep = Endpoint(hostname="PC-01", client_cn="agent-pc01", status="healthy")
    session.add(ep)
    session.flush()
    return ep


def _detect(session, endpoint, *, score=0.97, verdict="ransomware", kind="behaviour",
            technique="T1486", ts=None):
    d = Detection(endpoint_id=endpoint.id, model_kind=kind, verdict=verdict, score=score,
                  technique=technique, ts=ts or datetime.now(UTC))
    session.add(d)
    session.flush()
    return d


def _respond(session, endpoint, settings, signer, *, mode="autonomous", **kwargs):
    from revenant_backend.services import control_unit

    d = _detect(session, endpoint, score=kwargs.pop("score", 0.97))
    return control_unit.handle_detection(
        session, Runtime(mode=mode), signer, settings, endpoint, d, **kwargs
    )


# --------------------------------------------------------------------------- empty database
def test_an_empty_system_reports_zeroes_not_errors(session):
    report = evaluation.operational_report(session)

    assert report["detections"]["total"] == 0
    assert report["response"]["autonomy_rate"] is None  # no actions: undefined, not 0
    assert report["recovery"]["restore_success_rate"] is None
    assert report["latency"]["command_to_ack_seconds"]["count"] == 0
    assert report["integrity"]["audit_chain_verified"] is True  # an empty chain is a valid chain


# --------------------------------------------------------------------------- detections
def test_detection_metrics_group_by_verdict_model_and_technique(session, endpoint):
    _detect(session, endpoint, verdict="ransomware", kind="behaviour", technique="T1486")
    _detect(session, endpoint, verdict="portscan", kind="network", technique="T1046")
    _detect(session, endpoint, verdict="portscan", kind="network", technique="T1046")

    metrics = evaluation.detection_metrics(session)

    assert metrics["total"] == 3
    assert metrics["by_verdict"] == {"ransomware": 1, "portscan": 2}
    assert metrics["by_model_kind"] == {"behaviour": 1, "network": 2}
    assert metrics["by_technique"] == {"T1486": 1, "T1046": 2}
    assert metrics["score"]["count"] == 3


# --------------------------------------------------------------------------- autonomy
def test_autonomy_rate_is_one_when_nothing_needed_a_human(session, endpoint, settings, signer):
    _respond(session, endpoint, settings, signer, mode="autonomous",
             target_process={"image": "evil.exe", "pid": 1}, target_files=["C:/a.txt"])

    metrics = evaluation.response_metrics(session)

    assert metrics["autonomy_rate"] == 1.0
    assert metrics["awaiting_approval"] == 0
    # start_recovery is a record, not an action, so it must not dilute the rate.
    assert metrics["actions_with_a_command"] == 3
    assert metrics["actions_total"] == 4


def test_autonomy_rate_is_zero_in_manual_mode(session, endpoint, settings, signer):
    _respond(session, endpoint, settings, signer, mode="manual",
             target_process={"image": "evil.exe", "pid": 1}, target_files=["C:/a.txt"])

    metrics = evaluation.response_metrics(session)

    assert metrics["autonomy_rate"] == 0.0
    assert metrics["awaiting_approval"] == 3


def test_semi_auto_autonomy_rate_is_the_share_not_held(session, endpoint, settings, signer):
    """terminate + quarantine issued, delete held: two of three."""
    _respond(session, endpoint, settings, signer, mode="semi_auto",
             target_process={"image": "evil.exe", "pid": 1}, target_files=["C:/a.txt"])

    metrics = evaluation.response_metrics(session)

    assert metrics["actions_with_a_command"] == 3
    assert metrics["issued_without_approval"] == 2
    assert metrics["awaiting_approval"] == 1
    assert metrics["autonomy_rate"] == pytest.approx(2 / 3)


def test_guardrail_blocks_are_counted(session, endpoint, settings, signer):
    _respond(session, endpoint, settings, signer, mode="autonomous",
             target_process={"image": "lsass.exe", "pid": 700}, target_files=[])

    metrics = evaluation.response_metrics(session)

    assert metrics["guardrail_blocks"]["critical_process_skipped"] == 1
    assert "terminate" not in metrics["by_kind"]


def test_rate_limited_actions_are_counted(session, endpoint, signer):
    from revenant_backend.config import Settings

    capped = Settings(alert_threshold=0.5, respond_threshold=0.85, rate_limit_max_commands=1)
    _respond(session, endpoint, capped, signer, mode="autonomous",
             target_process={"image": "evil.exe", "pid": 1}, target_files=["C:/a.txt"])

    assert evaluation.response_metrics(session)["guardrail_blocks"]["rate_limited"] > 0


# --------------------------------------------------------------------------- latency
def test_detection_to_command_latency_is_measured(session, endpoint, settings, signer):
    """Backdate the detection so the measured gap is a known, non-zero value."""
    from revenant_backend.services import control_unit

    earlier = datetime.now(UTC) - timedelta(seconds=30)
    d = _detect(session, endpoint, ts=earlier)
    control_unit.handle_detection(
        session, Runtime(mode="autonomous"), signer, settings, endpoint, d,
        target_process={"image": "evil.exe", "pid": 1},
    )

    series = evaluation.latency_metrics(session)["detection_to_command_seconds"]

    assert series["count"] == 2  # terminate + quarantine
    assert series["min"] >= 29  # at least the backdated gap
    assert series["max"] < 120


def test_command_to_ack_latency_uses_recorded_timestamps(session, endpoint, settings, signer):
    _respond(session, endpoint, settings, signer, target_process={"image": "evil.exe", "pid": 1})
    command = session.scalars(select(Command).order_by(Command.id)).first()
    command.issued_at = datetime.now(UTC) - timedelta(seconds=10)
    command.delivered_at = datetime.now(UTC) - timedelta(seconds=6)
    command.acked_at = datetime.now(UTC) - timedelta(seconds=4)
    session.flush()

    latency = evaluation.latency_metrics(session)

    assert latency["command_to_delivery_seconds"]["max"] == pytest.approx(4, abs=1)
    assert latency["command_to_ack_seconds"]["max"] == pytest.approx(6, abs=1)


def test_out_of_order_timestamps_are_ignored_rather_than_reported_negative(
    session, endpoint, settings, signer
):
    _respond(session, endpoint, settings, signer, target_process={"image": "evil.exe", "pid": 1})
    command = session.scalars(select(Command).order_by(Command.id)).first()
    command.acked_at = command.issued_at - timedelta(seconds=5)  # impossible: clock skew
    session.flush()

    series = evaluation.latency_metrics(session)["command_to_ack_seconds"]

    assert series["count"] == 0
    assert series["mean"] is None


def test_naive_and_aware_timestamps_can_be_mixed(session, endpoint, settings, signer):
    """SQLite hands back naive datetimes and PostgreSQL aware ones; both must subtract cleanly."""
    _respond(session, endpoint, settings, signer, target_process={"image": "evil.exe", "pid": 1})
    command = session.scalars(select(Command).order_by(Command.id)).first()
    # Naive, as SQLite returns: the tzinfo is stripped but the value is still UTC wall-clock,
    # which is the convention every writer in the backend follows (always datetime.now(UTC)).
    # Using a bare datetime.now() here would fabricate a naive *local* time the system never
    # produces, and the test would then fail on any machine not set to UTC.
    command.issued_at = datetime.now(UTC).replace(tzinfo=None)
    command.acked_at = datetime.now(UTC) + timedelta(seconds=2)  # aware, as PostgreSQL returns
    session.flush()

    series = evaluation.latency_metrics(session)["command_to_ack_seconds"]
    assert series["count"] == 1  # no TypeError, and the sample was kept


# --------------------------------------------------------------------------- recovery
def test_recovery_metrics_count_only_hash_verified_restores(session, endpoint):
    incident = Incident(endpoint_id=endpoint.id, severity="critical", state="responding")
    session.add(incident)
    session.flush()
    job = RecoveryJob(incident_id=incident.id, status="done", total_files=3, restored_files=1)
    session.add(job)
    session.flush()
    session.add_all([
        RecoveryFile(job_id=job.id, path="a", status="restored",
                     clean_sha256="aaa", restored_sha256="aaa"),
        RecoveryFile(job_id=job.id, path="b", status="hash_mismatch",
                     clean_sha256="bbb", restored_sha256="xxx"),
        RecoveryFile(job_id=job.id, path="c", status="no_clean_version"),
    ])
    session.flush()

    metrics = evaluation.recovery_metrics(session)

    assert metrics["files_total"] == 3
    assert metrics["files_restored"] == 1
    assert metrics["files_hash_verified"] == 1  # the mismatch does not count as recovered
    assert metrics["hash_mismatch"] == 1
    assert metrics["no_clean_version"] == 1
    assert metrics["restore_success_rate"] == pytest.approx(1 / 3)


# --------------------------------------------------------------------------- integrity
def test_integrity_reports_a_broken_chain(session, endpoint, settings, signer):
    _respond(session, endpoint, settings, signer, target_process={"image": "evil.exe", "pid": 1})
    assert evaluation.integrity_metrics(session)["audit_chain_verified"] is True

    action = session.scalars(select(Action).order_by(Action.id)).first()
    action.target = "pid:9999"  # tamper
    session.flush()

    metrics = evaluation.integrity_metrics(session)
    assert metrics["audit_chain_verified"] is False
    assert metrics["audit_entries"] > 0


# --------------------------------------------------------------------------- the whole report
def test_the_report_has_every_section_and_is_json_safe(session, endpoint, settings, signer):
    import json

    _respond(session, endpoint, settings, signer, mode="semi_auto",
             target_process={"image": "evil.exe", "pid": 1}, target_files=["C:/a.txt"])

    report = evaluation.operational_report(session)

    for section in ("endpoints", "incidents", "detections", "response", "latency", "recovery",
                    "integrity"):
        assert section in report, section
    json.dumps(report)  # must be serialisable as-is for the API and the report


def test_the_route_requires_the_operator_token_and_returns_the_report(app, settings):
    from fastapi.testclient import TestClient

    settings.operator_token = "s3cret"
    client = TestClient(app)

    assert client.get("/api/v1/metrics/operational").status_code == 401
    ok = client.get("/api/v1/metrics/operational", headers={"X-Operator-Token": "s3cret"})
    assert ok.status_code == 200
    assert "latency" in ok.json()
