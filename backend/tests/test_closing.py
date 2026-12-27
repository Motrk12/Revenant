"""Closing incidents: by a person, never while something is still going on. And a PC's status."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from revenant_backend.models import (
    Action,
    Alert,
    Detection,
    Endpoint,
    Incident,
    RecoveryFile,
    RecoveryJob,
)
from revenant_backend.services import audit, endpoint_status
from revenant_backend.services.caretaker import Caretaker, settle_statuses

NOW = datetime.now(UTC)


@pytest.fixture
def pc(session) -> int:
    endpoint = Endpoint(hostname="PC-01", client_cn="agent-pc01", status="infected")
    session.add(endpoint)
    session.commit()
    return endpoint.id


@pytest.fixture
def noticed(session, pc):
    """A detection that raised an alert."""
    def make(verdict="ransomware", ts=NOW) -> int:
        detection = Detection(
            endpoint_id=pc, model_kind="behaviour", verdict=verdict, score=0.9, ts=ts)
        session.add(detection)
        session.flush()
        session.add(Alert(detection_id=detection.id, created_at=ts))
        session.commit()
        return detection.id

    return make


@pytest.fixture
def incident(session, pc, noticed):
    """An incident with the detection and the alert it comes from."""
    def make(*results: str, files: dict[str, str] | None = None, at=NOW, verdict="ransomware"):
        detection = noticed(verdict, at)
        incident = Incident(endpoint_id=pc, title="x", state="responding", opened_at=at)
        session.add(incident)
        session.flush()
        for result in results or ("pending",):
            audit.append_action(session, incident_id=incident.id, kind="delete", target="C:/x.exe",
                                detection_id=detection, result=result)
        if files:
            job = RecoveryJob(incident_id=incident.id, total_files=len(files))
            session.add(job)
            session.flush()
            session.add_all(
                RecoveryFile(job_id=job.id, path=p, status=s) for p, s in files.items())
        session.commit()
        return incident.id

    return make


def close(client, *ids: int, **more) -> dict:
    answer = client.post("/api/v1/incidents/close", json={"ids": ids, **more})
    assert answer.status_code == 200, answer.text
    return answer.json()


def status(session, pc) -> str:
    session.expire_all()
    return session.get(Endpoint, pc).status


def test_a_closed_incident_is_history_and_its_alert_is_seen(client, session, incident, pc):
    mine, other = incident(at=NOW - timedelta(hours=1)), incident()
    assert close(client, mine) == {"closed": [mine], "left": []}
    assert status(session, pc) == "infected"  # there is another one
    assert session.get(Incident, mine).state == "resolved"
    assert session.get(Incident, mine).resolved_at is not None
    assert session.get(Incident, other).state == "responding"
    assert [a.acknowledged for a in session.scalars(select(Alert).order_by(Alert.id))] == [
        True, False]
    entry = session.scalars(select(Action).order_by(Action.id.desc())).first()
    assert (entry.incident_id, entry.kind, entry.autonomous) == (mine, "close_incident", False)
    assert audit.verify_chain(session)
    assert close(client, mine) == {"closed": [mine], "left": []}  # again changes nothing
    assert session.scalars(select(Action).order_by(Action.id.desc())).first().id == entry.id


def test_what_waits_for_a_person_holds_it_open_until_that_person_says_no(
    client, session, incident
):
    files = {"C:/a.txt": "pending", "C:/b.txt": "restored"}
    held = incident("awaiting_approval", "ok", files=files)
    left = close(client, held)["left"]
    assert left == [{
        "id": held, "reason": "waiting for your decision: 1 steps, 1 files to restore"}]
    session.expire_all()
    assert session.get(Incident, held).state == "responding"

    assert close(client, held, decline_waiting=True)["closed"] == [held]
    session.expire_all()
    results = session.scalars(select(Action.result).where(Action.kind == "delete")).all()
    assert sorted(results) == ["declined", "ok"]
    files = {f.path: f.status for f in session.scalars(select(RecoveryFile))}
    assert files == {"C:/a.txt": "failed", "C:/b.txt": "restored"}  # can still be asked for
    assert session.scalar(select(RecoveryJob.status)) == "completed_with_errors"
    assert "1 waiting steps declined" in session.scalars(
        select(Action.target).order_by(Action.id.desc())).first()
    assert audit.verify_chain(session)
    # Nothing can be released afterwards.
    detail = client.get(f"/api/v1/incidents/{held}").json()
    assert not [a for a in detail["actions"] if a["result"] == "awaiting_approval"]


@pytest.mark.parametrize("state", ["waiting", "restoring"])
def test_it_stays_open_while_files_are_being_restored(client, incident, state):
    busy, fine = incident(files={"C:/a.txt": state}), incident()
    answer = close(client, busy, fine, 999, false_alarm=True)
    assert answer["closed"] == [fine]
    assert answer["left"] == [
        {"id": busy, "reason": "files still being restored: 1"},
        {"id": 999, "reason": "there is no such incident"},
    ]


def test_false_alarms_are_no_attacks_any_more(client, session, incident, noticed, pc):
    """As on 19 December 2026: one incident after another, each with more alerts than steps."""
    start = NOW - timedelta(days=8)
    incidents = []
    for minute in range(0, 6, 2):
        at = start + timedelta(minutes=minute)
        incidents.append(incident("awaiting_approval", at=at, verdict="portscan"))
        noticed("portscan", at + timedelta(seconds=30))
        noticed("portscan", at + timedelta(seconds=60))
    much_later = noticed("portscan", start + timedelta(hours=1))
    other_kind = noticed("ransomware", start + timedelta(minutes=1))

    assert client.get("/api/v1/stats/threats").json()["totals"]["threats"] == 11
    assert close(client, *incidents, false_alarm=True)["closed"] == incidents
    assert status(session, pc) == "healthy"
    counted = client.get("/api/v1/detections?threats=true").json()
    assert {d["id"] for d in counted} == {much_later, other_kind}
    stats = client.get("/api/v1/stats/threats").json()
    assert stats["totals"] == {"detections": 11, "threats": 2, "benign": 9}
    assert {a["detection_id"] for a in client.get("/api/v1/alerts").json()} == {
        much_later, other_kind}
    # What the model said stays in the log.
    log = client.get("/api/v1/detections").json()
    assert len(log) == 11 and sum(d["dismissed"] for d in log) == 9
    metrics = client.get("/api/v1/metrics/operational").json()["detections"]
    assert metrics["by_verdict"] == {"benign": 9, "portscan": 1, "ransomware": 1}
    target = session.scalars(select(Action.target).order_by(Action.id.desc())).first()
    assert target == f"incident {incidents[-1]}, a false alarm, 1 waiting steps declined"
    assert audit.verify_chain(session)


def test_a_real_attack_that_is_closed_still_counts(client, session, incident, pc):
    assert close(client, incident())["closed"]
    assert client.get("/api/v1/stats/threats").json()["totals"]["threats"] == 1
    assert client.get("/api/v1/alerts").json()[0]["acknowledged"] is True


def test_only_the_admin_closes_anything(settings, client):
    settings.operator_token = "s3cret"
    assert client.post("/api/v1/incidents/close", json={"ids": [1]}).status_code == 401


# ------------------------------------------------------------------------------ a PC's status
def test_a_pc_gets_healthy_again(app, client, session, incident, noticed, pc):
    settle = Caretaker(app, jobs=(settle_statuses,)).run_once
    settle()
    assert status(session, pc) == "healthy"  # "infected" was left over from before
    mine = incident()
    settle()
    assert status(session, pc) == "infected"
    close(client, mine)
    assert status(session, pc) == "healthy"
    noticed(ts=datetime.now(UTC) + timedelta(seconds=1))
    settle()
    assert status(session, pc) == "suspicious"
    settle(datetime.now(UTC) + timedelta(hours=25))
    assert status(session, pc) == "healthy"


def test_what_an_operator_restores_makes_no_pc_infected_and_isolation_shows(session, pc):
    for kind, result, expected in (
        (endpoint_status.OPERATOR_RESTORE, "ok", "healthy"), ("isolate", "failed", "healthy"),
        ("isolate", "ok", "quarantined"),
    ):
        state = "responding" if kind == endpoint_status.OPERATOR_RESTORE else "resolved"
        opened = Incident(endpoint_id=pc, title="x", state=state, opened_at=NOW)
        session.add(opened)
        session.flush()
        audit.append_action(session, incident_id=opened.id, kind=kind, result=result)
        assert endpoint_status.of(session, session.get(Endpoint, pc)) == expected
