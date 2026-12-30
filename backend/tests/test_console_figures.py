"""The figures the console draws: incidents in short, a day, the last days, and the log."""

import csv
import io
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from revenant_backend.models import (
    Action,
    Alert,
    Command,
    Detection,
    Endpoint,
    Event,
    FileVersion,
    Incident,
    RecoveryFile,
    RecoveryJob,
)
from revenant_backend.services import audit

MIDNIGHT = datetime(2026, 12, 30, 22, 0, tzinfo=UTC)  # in Cairo


@pytest.fixture
def pcs(session) -> list[int]:
    both = [Endpoint(hostname=f"PC-0{n}", client_cn=f"agent-{n}") for n in (1, 2)]
    session.add_all(both)
    session.commit()
    return [e.id for e in both]


def seen(session, pc, verdict="ransomware", ts=MIDNIGHT, kind="behaviour", **more) -> Detection:
    detection = Detection(endpoint_id=pc, model_kind=kind, verdict=verdict, score=0.94, ts=ts,
                          technique="T1486", **more)
    session.add(detection)
    session.flush()
    return detection


def step(session, incident, kind, target, result="ok", acked=None, detection=None, args=None, **m):
    action = audit.append_action(
        session, incident_id=incident.id, kind=kind, target=target, result=result,
        detection_id=detection and detection.id, **m)
    action.args = args
    if acked is not None:
        session.add(Command(
            endpoint_id=incident.endpoint_id, action_id=action.id, kind=kind, target=target,
            signed_payload="", signature="", status="acked", success=True, acked_at=acked))
    return action


def test_an_incident_in_short(client, session, pcs):
    first, again = seen(session, pcs[0]), seen(session, pcs[0], "malware", MIDNIGHT)
    attack = Incident(endpoint_id=pcs[0], title="ransomware on PC-01", opened_at=MIDNIGHT)
    quiet = Incident(endpoint_id=pcs[1], title="nothing was done")
    session.add_all([attack, quiet])
    session.flush()
    after = MIDNIGHT + timedelta(seconds=3)
    step(session, attack, "terminate", "pid:7312", acked=after, detection=first,
         args={"image": "invoice_viewer.exe"})
    step(session, attack, "quarantine", "C:\\Users\\a\\x.exe", detection=again,
         acked=after + timedelta(seconds=5))
    step(session, attack, "block_ip", "192.168.1.77")
    for n in range(3):
        step(session, attack, "delete", f"C:/{n}.locked", "awaiting_approval", autonomous=False)
    session.add(RecoveryJob(incident_id=attack.id, total_files=38, restored_files=37))
    session.commit()

    newest, it = client.get("/api/v1/incidents").json()
    assert (newest["verdict"], newest["steps"], newest["stopped_seconds"]) == (None, {}, None)
    assert (it["verdict"], it["technique"], it["score"]) == ("ransomware", "T1486", 0.94)
    assert (it["program"], it["source_ip"]) == ("invoice_viewer.exe", "192.168.1.77")
    assert it["steps"] == {"terminate": {"ok": 1}, "quarantine": {"ok": 1}, "block_ip": {"ok": 1},
                           "delete": {"awaiting_approval": 3}}
    assert it["actions_awaiting_approval"] == 3
    assert (it["files_total"], it["files_restored"], it["false_alarm"]) == (38, 37, False)
    assert it["stopped_seconds"] == pytest.approx(3)
    sent = client.get("/api/v1/command-log", params={"incident_id": attack.id}).json()
    assert [c["kind"] for c in sent] == ["quarantine", "terminate"]
    assert client.get("/api/v1/command-log", params={"incident_id": quiet.id}).json() == []
    runs = client.get("/api/v1/recovery-jobs", params={"incident_id": attack.id}).json()
    assert [r["total_files"] for r in runs] == [38]
    assert client.get("/api/v1/recovery-jobs", params={"incident_id": quiet.id}).json() == []
    detail = client.get(f"/api/v1/incidents/{attack.id}").json()
    assert {key: detail[key] for key in it} == it
    assert detail["actions"][0]["program"] == "invoice_viewer.exe"


def test_what_a_person_approved_is_no_measure_of_the_speed(client, session, pcs):
    attack = Incident(endpoint_id=pcs[0], title="x", opened_at=MIDNIGHT)
    session.add(attack)
    session.flush()
    step(session, attack, "block_ip", "1.2.3.4", acked=MIDNIGHT + timedelta(hours=9),
         detection=seen(session, pcs[0]), autonomous=False)
    session.commit()
    assert client.get("/api/v1/incidents").json()[0]["stopped_seconds"] is None


def test_a_false_alarm_is_told_apart(client, session, pcs):
    session.add_all(Incident(endpoint_id=pcs[0], title=t) for t in ("a", "b"))
    session.commit()
    a, b = session.scalars(select(Incident.id).order_by(Incident.id))
    client.post("/api/v1/incidents/close", json={"ids": [a], "false_alarm": True})
    client.post("/api/v1/incidents/close", json={"ids": [b]})
    assert [i["false_alarm"] for i in client.get("/api/v1/incidents").json()] == [False, True]


def test_saying_no_carries_nothing_out_and_leaves_the_incident_open(client, session, pcs):
    attack = Incident(endpoint_id=pcs[0], title="x", state="open")
    session.add(attack)
    session.flush()
    step(session, attack, "isolate", "PC-01", "awaiting_approval", autonomous=False)
    step(session, attack, "block_ip", "1.2.3.4")
    job = RecoveryJob(incident_id=attack.id, total_files=1)
    session.add(job)
    session.flush()
    session.add(RecoveryFile(job_id=job.id, path="C:/a.txt", status="pending"))
    session.commit()
    url = f"/api/v1/incidents/{attack.id}/decline"
    assert client.post(url).json() == {"declined": 2}
    assert client.post(url).json() == {"declined": 0}  # nothing waits any more, nothing is logged
    session.expire_all()
    assert [(a.kind, a.result) for a in session.scalars(select(Action).order_by(Action.id))] == [
        ("isolate", "declined"), ("block_ip", "ok"), ("decline", "ok")]
    assert session.scalar(select(RecoveryFile.status)) == "failed"
    assert session.scalar(select(Incident.state)) == "open"
    assert session.scalars(select(Command)).all() == []
    assert audit.verify_chain(session)
    assert client.post("/api/v1/incidents/999/decline").status_code == 404


def test_a_day_pc_by_pc(client, session, pcs):
    def event(kind, after, pc=pcs[0]):
        session.add(Event(endpoint_id=pc, type=kind, ts=MIDNIGHT + timedelta(minutes=after)))

    for after in (0, 14.99, 15, 24 * 60 - 0.01):
        event("file", after)
    event("file", -0.01), event("file", 24 * 60)  # the day before and the day after
    event("file_version", 1)  # the copy of a change that is counted already
    event("process", 30), event("process", 31, pcs[1])
    seen(session, pcs[1], "benign", MIDNIGHT + timedelta(hours=2), "network")
    seen(session, pcs[1], "benign", MIDNIGHT + timedelta(hours=2), "static")
    session.commit()

    day = client.get("/api/v1/stats/day", params={"since": "2026-12-31T00:00:00+02:00"}).json()
    assert day["bucket_seconds"] == 900
    one, two = day["pcs"]
    assert {i: n for i, n in enumerate(one["files"]) if n} == {0: 2, 1: 1, 95: 1}
    assert len(one["files"]) == len(one["connections"]) == 96
    assert (one["programs"], two["programs"], sum(two["files"])) == (1, 1, 0)
    assert {i: n for i, n in enumerate(two["connections"]) if n} == {8: 1}
    assert one["last"]["network"] is None and two["last"]["file"] is None
    assert datetime.fromisoformat(two["last"]["network"]) == MIDNIGHT + timedelta(hours=2)


def test_alerts_by_day_leave_the_false_ones_out(client, session, pcs):
    for hours, dismissed in ((1, False), (2, True), (25, False), (26, False), (-1, False)):
        detection = seen(session, pcs[0], dismissed=dismissed)
        session.add(Alert(detection_id=detection.id, created_at=MIDNIGHT + timedelta(hours=hours)))
    session.commit()
    days = client.get("/api/v1/stats/days", params={"since": "2026-12-31T00:00+02:00", "days": 3})
    assert days.json()["alerts"] == [1, 2, 0]


def test_what_the_vault_holds_for_each_pc(client, session, pcs):
    session.add_all(
        FileVersion(endpoint_id=pc, path=path, sha256="ab" * 32, size_bytes=size)
        for pc, path, size in (
            (pcs[0], "a", 5), (pcs[0], "a", 7), (pcs[0], "b", 1), (pcs[1], "a", 2))
    )
    session.commit()
    held = client.get("/api/v1/vault/inventory").json()["by_pc"]
    assert [(h["endpoint_id"], h["files"], h["versions"], h["bytes"]) for h in held] == [
        (pcs[0], 2, 3, 13), (pcs[1], 1, 1, 2)]
    on_one = client.get("/api/v1/vault/inventory", params={"endpoint_id": pcs[1]}).json()
    assert (on_one["files"], on_one["matching"], len(on_one["items"])) == (3, 1, 1)


def test_the_log_comes_in_pages_and_can_be_searched(client, session, pcs):
    attack = Incident(endpoint_id=pcs[0], title="x")
    session.add(attack)
    session.flush()
    for n in range(5):
        step(session, attack, "delete", f"C:/{n}%.locked", "awaiting_approval" if n > 2 else "ok")
    step(session, attack, "isolate", "PC-01")
    session.commit()

    def log(**params):
        answer = client.get("/api/v1/actions", params=params)
        return [a["id"] for a in answer.json()], answer.headers.get("x-next-before")

    assert log(limit=4) == ([6, 5, 4, 3], "3")
    assert log(limit=4, before=3) == ([2, 1], None)
    assert log(kind=["isolate"]) == ([6], None)
    assert log(kind=["isolate", "delete"], result="awaiting_approval") == ([5, 4], None)
    assert log(q="3%.LOCK") == ([4], None)
    assert log(q="%") == ([5, 4, 3, 2, 1], None)  # a character like any other


def test_the_log_as_a_table_runs_no_formula(client, session, pcs):
    attack = Incident(endpoint_id=pcs[0], title="x")
    session.add(attack)
    session.flush()
    step(session, attack, "quarantine", "=cmd|calc!A1")
    step(session, attack, "approve", "incident 1", autonomous=False)
    session.commit()
    answer = client.get("/api/v1/actions.csv")
    assert "attachment" in answer.headers["content-disposition"]
    head, one, two = csv.reader(io.StringIO(answer.text))
    assert (one[4], one[6], two[6]) == ("'=cmd|calc!A1", "Revenant", "a person")
    assert two[7] == one[8] != ""  # each entry names the one before it
    assert len(head) == len(one)
