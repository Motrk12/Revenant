"""Each PC's key adds versions to its own backups only, and the management server can take it
back."""

import pytest
from fastapi.testclient import TestClient

from revenant_vault.access import vault_key
from revenant_vault.main import create_app
from revenant_vault.store import sha256_hex

AGENT_TOKEN, BACKEND_TOKEN = "agent-token", "backend-token"  # as in conftest.py


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def key(endpoint_id: int, generation: int = 0, secret: str = BACKEND_TOKEN) -> dict[str, str]:
    return bearer(vault_key(secret, endpoint_id, generation))


def push(client, auth, endpoint_id: int = 1, data: bytes = b"text") -> int:
    return client.post("/v1/versions/stream", headers=auth, content=data, params={
        "endpoint_id": endpoint_id, "path": "C:/a.txt", "sha256": sha256_hex(data),
    }).status_code


def allow(client, auth, *, shared_key: bool = False, **generations: int) -> int:
    return client.put("/v1/access", headers=auth, json={
        "shared_key": shared_key,
        "generations": {name.removeprefix("pc"): g for name, g in generations.items()},
    }).status_code


def test_a_key_adds_versions_for_its_own_pc_and_nothing_else(client):
    assert push(client, key(1), 1) == 200
    assert push(client, key(1), 2) == 401
    json_push = {"endpoint_id": 2, "path": "C:/a.txt", "sha256": sha256_hex(b"x"),
                 "content_base64": "eA=="}
    assert client.post("/v1/versions", headers=key(1), json=json_push).status_code == 401
    assert client.post("/v1/versions", headers=key(2), json=json_push).status_code == 200


@pytest.mark.parametrize(("method", "path"), [
    ("GET", "/v1/versions?endpoint_id=1&path=C:/a.txt"), ("GET", "/v1/versions/1/content"),
    ("GET", "/v1/versions/1/check"), ("DELETE", "/v1/versions/1"), ("GET", "/v1/stats"),
    ("PUT", "/v1/access"),
])
def test_a_key_reads_and_changes_nothing(client, method, path):
    push(client, key(1))
    for auth in (key(1), bearer(AGENT_TOKEN), {}):
        assert client.request(method, path, headers=auth).status_code == 403


def test_a_key_cannot_be_made_from_what_a_pc_knows(client):
    mine = vault_key(BACKEND_TOKEN, 1, 0)
    proof = mine.rsplit(".", 1)[1]
    for made_up in (
        vault_key(AGENT_TOKEN, 2, 0),  # with the key all PCs shared
        f"rv1.2.0.{proof}", f"rv1.2.1.{proof}", "rv1.2.0.", "rv1.2.0", "rv1.2.-1.x", "rv1.2.0.x.y",
        f"rv1.2.{'9' * 5000}.x", "rv1.2.\xb2.x", "", ".",
    ):
        auth = {"Authorization": f"Bearer {made_up}".encode("latin-1")}
        assert push(client, auth, 2) == 401, made_up


def test_an_earlier_key_stops_counting_when_the_server_says_so(client, backend_auth):
    assert allow(client, backend_auth, pc1=1) == 204
    assert push(client, key(1, 0)) == 401
    assert push(client, key(1, 1)) == 200
    assert push(client, key(1, 2), data=b"next") == 200  # on its way to a PC being reconnected
    assert push(client, key(2, 0), 2) == 200  # others are not affected


def test_the_shared_key_counts_until_the_server_says_it_does_not(client, backend_auth, agent_auth):
    assert push(client, agent_auth) == 200
    allow(client, backend_auth, shared_key=False)
    assert push(client, agent_auth, data=b"x") == 401
    assert push(client, backend_auth, data=b"x") == 200
    allow(client, backend_auth, shared_key=True)
    assert push(client, agent_auth, data=b"y") == 200


def test_a_restart_does_not_bring_a_key_back(client, settings, backend_auth, agent_auth):
    allow(client, backend_auth, pc1=3)
    after = TestClient(create_app(settings))
    assert push(after, key(1, 2)) == 401
    assert push(after, key(1, 3)) == 200
    assert push(after, agent_auth) == 401


def test_a_vault_without_a_backend_token_accepts_no_such_keys(settings):
    settings.backend_token = ""
    client = TestClient(create_app(settings))
    assert push(client, key(1, secret="")) == 401
    assert client.get("/v1/stats", headers=bearer("")).status_code == 403
