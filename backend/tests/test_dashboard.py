"""Dashboard API: seeded data is returned; operator token gates access; mode switch works."""

from datetime import datetime, timedelta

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


def test_warnings_are_the_alerts_nothing_was_done_about(client, session):
    endpoint = _seed(session)
    flood = Detection(
        endpoint_id=endpoint.id, model_kind="network_rule", verdict="dos", score=1.0,
        technique="T1498",
    )
    session.add(flood)
    session.flush()
    session.add(Alert(detection_id=flood.id, severity="high"))
    session.commit()

    assert len(client.get("/api/v1/alerts").json()) == 2
    warnings = client.get("/api/v1/alerts", params={"severity": "high"}).json()
    assert [w["verdict"] for w in warnings] == ["dos"]

    flood.dismissed = True
    session.commit()
    assert client.get("/api/v1/alerts", params={"severity": "high"}).json() == []


def test_a_browser_asks_whether_the_console_is_still_the_same(settings, tmp_path):
    (tmp_path / "dist" / "assets").mkdir(parents=True)
    (tmp_path / "dist" / "index.html").write_text("<title>Revenant</title>")
    (tmp_path / "dist" / "assets" / "index-abc.js").write_text("1")
    settings.dashboard_dist = tmp_path / "dist"
    client = TestClient(create_app(settings))

    page = client.get("/")
    assert page.status_code == 200 and page.headers["cache-control"] == "no-cache"
    again = client.get("/", headers={"If-None-Match": page.headers["etag"]})
    assert again.status_code == 304 and again.headers["cache-control"] == "no-cache"
    assert "immutable" in client.get("/assets/index-abc.js").headers["cache-control"]


def test_times_carry_utc_offset(client, session):
    # SQLite returns naive datetimes. Sent without an offset, a browser reads them as local time,
    # and an endpoint that checked in a second ago shows as "3h ago" in UTC+3.
    endpoint = _seed(session)
    endpoint.last_seen = datetime(2026, 10, 16, 13, 39, 46)
    session.commit()

    def offset(value: str) -> timedelta | None:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).utcoffset()

    last_seen = client.get("/api/v1/endpoints").json()[0]["last_seen"]
    assert offset(last_seen) == timedelta(0)
    assert last_seen.startswith("2026-10-16T13:39:46")
    opened_at = client.get("/api/v1/incidents").json()[0]["opened_at"]
    assert offset(opened_at) == timedelta(0)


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


# --------------------------------------------------------------------------- appliance console
def test_actions_list_is_newest_first_and_filterable(client, session, settings, signer):
    """One route serves Logs -> Audit trail (unfiltered) and Firewall -> Blocked sources."""
    from revenant_backend.services import audit

    endpoint = _seed(session)
    incident = session.query(Incident).first()
    for kind, target in [("terminate", "pid:4821"), ("block_ip", "192.168.1.57"),
                         ("quarantine", "enc.exe"), ("block_ip", "10.0.0.9")]:
        audit.append_action(session, incident_id=incident.id, kind=kind, target=target)
    session.commit()

    everything = client.get("/api/v1/actions").json()
    assert [a["kind"] for a in everything] == ["block_ip", "quarantine", "block_ip", "terminate"]
    assert everything[0]["id"] > everything[-1]["id"]          # newest first

    blocked = client.get("/api/v1/actions?kind=block_ip").json()
    assert [a["target"] for a in blocked] == ["10.0.0.9", "192.168.1.57"]
    assert endpoint.id  # the seed is used


def test_actions_list_exposes_the_chain_fields(client, session):
    """The console shows prev_hash/entry_hash so an operator can see the log really is chained."""
    from revenant_backend.services import audit

    _seed(session)
    incident = session.query(Incident).first()
    audit.append_action(session, incident_id=incident.id, kind="terminate", target="pid:1")
    audit.append_action(session, incident_id=incident.id, kind="quarantine", target="x.exe")
    session.commit()

    actions = client.get("/api/v1/actions").json()
    newest, older = actions[0], actions[1]
    assert older["entry_hash"] and newest["prev_hash"] == older["entry_hash"]


def test_actions_limit_is_clamped(client, session):
    _seed(session)
    assert client.get("/api/v1/actions?limit=100000").status_code == 200   # clamped, not refused
    assert client.get("/api/v1/actions?limit=0").status_code == 200        # floor of 1


def test_config_reports_what_is_loaded_and_the_policy(client, session, settings):
    _seed(session)
    body = client.get("/api/v1/config").json()

    system, policy = body["system"], body["policy"]
    # Order is not a contract: the real InferenceHost sorts, the FakeHost does not.
    assert set(system["models_loaded"]) == {"static", "network", "behaviour"}
    assert system["signing_key_loaded"] is True
    assert system["database_ok"] is True
    # The test app runs with dev_trust_cn_header=True, so mTLS is NOT enforced - and the console
    # must say so rather than implying the handshake is the boundary.
    assert system["mtls_enforced"] is False
    assert system["operator_auth_enabled"] is False

    assert policy["respond_threshold"] == settings.respond_threshold
    assert policy["alert_threshold"] == settings.alert_threshold
    assert policy["rate_limit_max_commands"] == settings.rate_limit_max_commands
    assert "lsass.exe" in policy["critical_processes"]
    assert policy["irreversible_actions"] == ["delete"]


def test_config_says_the_policy_is_not_editable_from_the_web(client, session):
    """Editing thresholds needs a settings table and an audit entry per change; until then the
    console must not pretend the values are writable."""
    _seed(session)
    assert client.get("/api/v1/config").json()["policy"]["editable"] is False


def test_config_reports_mtls_enforced_when_the_dev_header_is_off(tmp_path):
    settings = Settings(
        database_url=f"sqlite:///{(tmp_path / 'cfg.db').as_posix()}",
        dev_trust_cn_header=False,
        operator_token="s3cret",
    )
    db.configure(settings.database_url)
    Base.metadata.create_all(db.get_engine())
    with TestClient(create_app(settings)) as client:
        body = client.get("/api/v1/config", headers={"X-Operator-Token": "s3cret"}).json()
    assert body["system"]["mtls_enforced"] is True
    assert body["system"]["operator_auth_enabled"] is True
    Base.metadata.drop_all(db.get_engine())


def test_console_routes_need_the_operator_token(tmp_path):
    settings = Settings(
        database_url=f"sqlite:///{(tmp_path / 'auth.db').as_posix()}", operator_token="s3cret"
    )
    db.configure(settings.database_url)
    Base.metadata.create_all(db.get_engine())
    with TestClient(create_app(settings)) as client:
        assert client.get("/api/v1/actions").status_code == 401
        assert client.get("/api/v1/config").status_code == 401
    Base.metadata.drop_all(db.get_engine())
