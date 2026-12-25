"""Dashboard sign-in: the operator token, endpoint accounts, and who may see what."""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from starlette.websockets import WebSocketDisconnect

from revenant_backend.models import Detection, Endpoint, Incident, RecoveryFile, RecoveryJob
from revenant_backend.security.operator_auth import LoginThrottle, Principal, SessionStore
from revenant_backend.security.passwords import hash_password, verify_password

TOKEN = "s3cret-operator-token"


@pytest.fixture
def secured(app, settings):
    settings.operator_token = TOKEN
    return app


@pytest.fixture
def server(secured) -> TestClient:
    """A browser on the management server itself."""
    return TestClient(secured, client=("127.0.0.1", 50000))


@pytest.fixture
def remote(secured) -> TestClient:
    """A browser on another machine on the network."""
    return TestClient(secured, client=("192.168.1.127", 50000))


@pytest.fixture
def two_endpoints(session):
    mine = Endpoint(hostname="DESKTOP-BF1QSE1", client_cn="agent-pc01", status="suspicious")
    other = Endpoint(hostname="OTHER-PC", client_cn="agent-pc02", status="infected")
    session.add_all([mine, other])
    session.flush()
    session.add_all([
        Detection(endpoint_id=mine.id, model_kind="behaviour", verdict="ransomware", score=0.8),
        Detection(endpoint_id=other.id, model_kind="behaviour", verdict="ransomware", score=0.9),
        Incident(endpoint_id=other.id, severity="critical", state="open", title="on OTHER-PC"),
    ])
    session.commit()
    return mine.id, other.id


def _admin(client: TestClient) -> TestClient:
    assert client.post("/api/v1/session/admin", json={"token": TOKEN}).status_code == 200
    return client


def _create(client, endpoint_id, username="pc01", password="correct horse"):
    return client.post(
        "/api/v1/accounts",
        json={"username": username, "password": password, "endpoint_id": endpoint_id},
    )


# ---- passwords
def test_passwords_are_salted_hashes_that_verify():
    one, two = hash_password("correct horse"), hash_password("correct horse")
    assert one != two and "correct horse" not in one
    assert verify_password("correct horse", one)
    assert not verify_password("wrong", one)
    assert not verify_password("correct horse", "not-a-hash")


# ---- the network admin
def test_signed_out_browser_gets_the_login_page_not_data(remote):
    assert remote.get("/api/v1/session").json()["role"] is None
    assert remote.get("/api/v1/alerts").status_code == 401


def test_admin_signs_in_with_the_operator_token_and_sees_everything(remote, two_endpoints):
    response = remote.post("/api/v1/session/admin", json={"token": TOKEN})
    assert response.status_code == 200 and response.json()["role"] == "admin"
    cookie = response.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert len(remote.get("/api/v1/endpoints").json()) == 2

    assert remote.post("/api/v1/session/logout").status_code == 204
    assert remote.get("/api/v1/endpoints").status_code == 401


def test_a_wrong_token_is_refused_and_repeated_guessing_locks_out(remote):
    for _ in range(5):
        assert remote.post("/api/v1/session/admin", json={"token": "guess"}).status_code == 401
    locked = remote.post("/api/v1/session/admin", json={"token": TOKEN})
    assert locked.status_code == 429 and int(locked.headers["retry-after"]) > 0


def test_scripts_can_still_send_the_token_as_a_header(remote):
    assert remote.get("/api/v1/endpoints", headers={"X-Operator-Token": TOKEN}).status_code == 200


# ---- endpoint accounts
def test_only_the_admin_on_the_server_can_create_accounts(server, remote, two_endpoints):
    mine, _ = two_endpoints
    assert _create(server, mine).status_code == 401  # not signed in
    assert _create(_admin(remote), mine).status_code == 403  # admin, but not on the server
    created = _create(_admin(server), mine)
    assert created.status_code == 201
    assert created.json()["hostname"] == "DESKTOP-BF1QSE1"
    assert created.json()["client_cn"] == "agent-pc01"  # the name given at enrollment
    listed = server.get("/api/v1/endpoints").json()
    assert {e["client_cn"] for e in listed} == {"agent-pc01", "agent-pc02"}
    assert "password" not in created.text
    assert _create(server, mine).status_code == 409  # username taken


def test_account_rules(server, two_endpoints):
    mine, _ = two_endpoints
    _admin(server)
    assert _create(server, mine, password="short").status_code == 422
    assert _create(server, mine, username="a b").status_code == 422
    assert _create(server, 9999).status_code == 404


def test_an_endpoint_account_sees_its_own_endpoint_only(server, remote, two_endpoints):
    mine, _ = two_endpoints
    _create(_admin(server), mine)

    signed_in = remote.post(
        "/api/v1/session/endpoint", json={"username": "pc01", "password": "correct horse"}
    )
    assert signed_in.status_code == 200
    assert signed_in.json()["role"] == "endpoint"
    assert signed_in.json()["hostname"] == "DESKTOP-BF1QSE1"

    page = remote.get("/api/v1/my/endpoint").json()
    assert page["endpoint"]["hostname"] == "DESKTOP-BF1QSE1"
    assert [d["score"] for d in page["detections"]] == [0.8]  # not OTHER-PC's 0.9
    assert page["incidents"] == []  # OTHER-PC's incident is not shown

    for path in ("/api/v1/endpoints", "/api/v1/alerts", "/api/v1/config", "/api/v1/events"):
        assert remote.get(path).status_code == 403, path
    assert remote.post("/api/v1/mode", json={"mode": "manual"}).status_code == 403


def test_its_page_says_what_became_of_each_file(server, remote, session, two_endpoints):
    mine, _ = two_endpoints
    _create(_admin(server), mine)
    incident = Incident(endpoint_id=mine, severity="critical", title="ransomware")
    job = RecoveryJob(total_files=6)
    states = (
        "restored", "waiting", "restoring", "failed", "changed_since", "no_clean_version"
    )
    job.files = [RecoveryFile(path=f"C:/{s}.txt", status=s) for s in states]
    incident.recovery_jobs.append(job)
    session.add(incident)
    session.commit()

    remote.post(
        "/api/v1/session/endpoint", json={"username": "pc01", "password": "correct horse"}
    )
    assert remote.get("/api/v1/my/endpoint").json()["recovery"] == {
        "files_total": 6, "restored": 1, "hash_mismatch": 0, "no_clean_version": 1,
        "failed": 1, "changed_since": 1, "pending": 2,
    }


def test_usernames_are_not_case_sensitive(server, remote, two_endpoints):
    mine, _ = two_endpoints
    made = _create(_admin(server), mine, username="Karim")
    assert made.json()["username"] == "karim"
    assert _create(server, mine, username="KARIM").status_code == 409  # the same name
    for typed in ("karim", "Karim", " KARIM "):
        signed_in = remote.post("/api/v1/session/endpoint",
                                json={"username": typed, "password": "correct horse"})
        assert signed_in.status_code == 200, typed
    # the password still is case-sensitive
    assert remote.post("/api/v1/session/endpoint",
                       json={"username": "karim", "password": "Correct Horse"}).status_code == 401


def test_wrong_password_and_unknown_user_look_the_same(server, remote, two_endpoints):
    mine, _ = two_endpoints
    _create(_admin(server), mine)
    wrong = remote.post("/api/v1/session/endpoint", json={"username": "pc01", "password": "nope"})
    unknown = remote.post("/api/v1/session/endpoint", json={"username": "ghost", "password": "x"})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


def test_deleting_an_account_signs_it_out_everywhere(server, remote, two_endpoints):
    mine, _ = two_endpoints
    account = _create(_admin(server), mine).json()
    remote.post("/api/v1/session/endpoint", json={"username": "pc01", "password": "correct horse"})
    assert remote.get("/api/v1/my/endpoint").status_code == 200

    assert server.delete(f"/api/v1/accounts/{account['id']}").status_code == 204
    assert remote.get("/api/v1/my/endpoint").status_code == 401
    assert server.get("/api/v1/accounts").json() == []


def test_the_admin_has_no_endpoint_page(server):
    assert _admin(server).get("/api/v1/my/endpoint").status_code == 403


# ---- the incident assistant on the endpoint's own page
def test_an_endpoint_account_can_ask_about_its_own_incidents_only(
    server, remote, session, two_endpoints
):
    mine, other = two_endpoints
    own = Incident(endpoint_id=mine, severity="high", state="open", title="on DESKTOP-BF1QSE1")
    session.add(own)
    session.commit()
    theirs = session.scalar(select(Incident).where(Incident.endpoint_id == other))
    _create(_admin(server), mine)
    remote.post("/api/v1/session/endpoint", json={"username": "pc01", "password": "correct horse"})

    for suffix, kwargs in (("explain", {}), ("chat", {"json": {"question": "what happened?"}})):
        ok = remote.post(f"/api/v1/my/assistant/incidents/{own.id}/{suffix}", **kwargs)
        assert ok.status_code == 200, suffix
        assert ok.json()["incident_id"] == own.id
        assert ok.json()["context"]["endpoint"]["hostname"] == "DESKTOP-BF1QSE1"

        # Another endpoint's incident is indistinguishable from one that does not exist.
        hidden = remote.post(f"/api/v1/my/assistant/incidents/{theirs.id}/{suffix}", **kwargs)
        missing = remote.post(f"/api/v1/my/assistant/incidents/9999/{suffix}", **kwargs)
        assert hidden.status_code == missing.status_code == 404
        assert hidden.json() == missing.json()

    # The admin's assistant, which can explain any incident, stays closed to it.
    assert remote.post(f"/api/v1/assistant/incidents/{own.id}/explain").status_code == 403


def test_the_endpoint_assistant_needs_an_endpoint_sign_in(server, remote, session, two_endpoints):
    _, other = two_endpoints
    incident = session.scalar(select(Incident).where(Incident.endpoint_id == other))
    path = f"/api/v1/my/assistant/incidents/{incident.id}/explain"
    assert remote.post(path).status_code == 401
    assert _admin(server).post(path).status_code == 403


# ---- live updates and the open (no token) mode
def test_live_updates_need_the_admin(remote):
    with pytest.raises(WebSocketDisconnect):
        with remote.websocket_connect("/ws/updates") as ws:
            ws.receive_json()
    with _admin(remote).websocket_connect("/ws/updates") as ws:
        assert ws.receive_json()["type"] == "hello"


def test_without_an_operator_token_the_dashboard_stays_open(client):
    session = client.get("/api/v1/session").json()
    assert session["role"] == "admin" and session["auth_required"] is False
    assert client.get("/api/v1/endpoints").status_code == 200


# ---- the stores themselves
def test_sessions_expire_and_lockouts_pass():
    store = SessionStore(ttl_seconds=0)
    assert store.get(store.create(Principal(role="admin"))) is None

    throttle = LoginThrottle(limit=2, lockout_seconds=0)
    throttle.failed("ip")
    throttle.failed("ip")
    assert throttle.retry_after("ip") == 0  # a zero-length lockout has already passed
