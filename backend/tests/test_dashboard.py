"""Dashboard API: seeded data is returned; operator token gates access; mode switch works."""

from fastapi.testclient import TestClient

from revenant_backend import db
from revenant_backend.config import Settings
from revenant_backend.db import Base
from revenant_backend.main import create_app
from revenant_backend.models import Alert, Detection, Endpoint, Incident


def _seed(session):
    endpoint = Endpoint(hostname="PC-01", client_cn="agent-pc01", status="infected")
    session.add(endpoint)
    session.flush()
    detection = Detection(
        endpoint_id=endpoint.id, model_kind="behaviour", verdict="ransomware",
        score=0.97, technique="T1486",
    )
    session.add(detection)
    session.flush()
    session.add(Alert(detection_id=detection.id, severity="critical"))
    session.add(
        Incident(endpoint_id=endpoint.id, severity="critical", state="open", title="Ransomware")
    )
    session.commit()
    return endpoint


def test_endpoints_alerts_incidents(client, session):
    _seed(session)

    endpoints = client.get("/api/v1/endpoints").json()
    assert len(endpoints) == 1 and endpoints[0]["status"] == "infected"

    alerts = client.get("/api/v1/alerts").json()
    assert len(alerts) == 1
    assert alerts[0]["verdict"] == "ransomware" and alerts[0]["technique"] == "T1486"

    incidents = client.get("/api/v1/incidents").json()
    assert len(incidents) == 1
    incident_id = incidents[0]["id"]

    detail = client.get(f"/api/v1/incidents/{incident_id}").json()
    assert detail["title"] == "Ransomware"
    assert detail["actions"] == [] and detail["recovery_jobs"] == []


def test_incident_not_found(client, session):
    _seed(session)
    assert client.get("/api/v1/incidents/9999").status_code == 404


def test_approve_flips_state(client, session):
    _seed(session)
    incident_id = client.get("/api/v1/incidents").json()[0]["id"]
    approved = client.post(f"/api/v1/incidents/{incident_id}/approve")
    assert approved.status_code == 200 and approved.json()["state"] == "responding"


def test_mode_switch(client):
    assert client.get("/api/v1/mode").json()["mode"] == "autonomous"
    assert client.post("/api/v1/mode", json={"mode": "manual"}).json()["mode"] == "manual"
    assert client.get("/api/v1/mode").json()["mode"] == "manual"


def test_operator_token_required(tmp_path):
    settings = Settings(
        database_url=f"sqlite:///{(tmp_path / 'op.db').as_posix()}",
        operator_token="s3cret",
    )
    db.configure(settings.database_url)
    Base.metadata.drop_all(db.get_engine())
    Base.metadata.create_all(db.get_engine())
    guarded = TestClient(create_app(settings))
    try:
        assert guarded.get("/api/v1/endpoints").status_code == 401
        ok = guarded.get("/api/v1/endpoints", headers={"X-Operator-Token": "s3cret"})
        assert ok.status_code == 200
    finally:
        Base.metadata.drop_all(db.get_engine())


def test_incident_list_reports_actions_awaiting_approval(client, session, settings, signer):
    """A semi_auto incident is "responding" while its deletes wait, so state alone would hide them.

    The dashboard filters its approvals list on this count, so it is the field that decides whether
    a held delete is visible to the operator at all.
    """
    from revenant_backend.models import Endpoint as Ep
    from revenant_backend.services import control_unit
    from revenant_backend.services.runtime import Runtime

    endpoint = Ep(hostname="PC-semi", client_cn="cn-semi", status="healthy")
    session.add(endpoint)
    session.flush()
    detection = Detection(endpoint_id=endpoint.id, model_kind="behaviour", verdict="ransomware",
                          score=0.97, technique="T1486")
    session.add(detection)
    session.flush()
    control_unit.handle_detection(
        session, Runtime(mode="semi_auto"), signer, settings, endpoint, detection,
        target_process={"image": "evil.exe", "pid": 1},
        target_files=["C:/a.txt", "C:/b.txt"],
    )
    session.commit()

    incident = client.get("/api/v1/incidents").json()[0]

    assert incident["state"] == "responding"  # the attack was stopped
    assert incident["actions_awaiting_approval"] == 2  # ...but both deletes are held


def test_incident_list_reports_zero_when_nothing_is_held(client, session):
    _seed(session)
    assert client.get("/api/v1/incidents").json()[0]["actions_awaiting_approval"] == 0
