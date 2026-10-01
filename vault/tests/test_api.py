"""The two-role access model: the agent can only push; read/list/delete require the backend role."""

import base64

from revenant_vault.store import sha256_hex


def _push_body(endpoint_id, path, data: bytes) -> dict:
    return {
        "endpoint_id": endpoint_id,
        "path": path,
        "sha256": sha256_hex(data),
        "content_base64": base64.b64encode(data).decode(),
    }


def test_agent_can_push(client, agent_auth):
    r = client.post("/v1/versions", headers=agent_auth, json=_push_body(1, "C:/a.txt", b"v1"))
    assert r.status_code == 200
    assert r.json()["version"] == 1 and r.json()["size"] == 2


def test_push_requires_a_token(client):
    r = client.post("/v1/versions", json=_push_body(1, "C:/a.txt", b"v1"))
    assert r.status_code == 401


def test_push_rejects_bad_sha256(client, agent_auth):
    body = _push_body(1, "C:/a.txt", b"v1")
    body["sha256"] = "0" * 64
    assert client.post("/v1/versions", headers=agent_auth, json=body).status_code == 400


def test_agent_cannot_list_read_or_delete(client, agent_auth):
    client.post("/v1/versions", headers=agent_auth, json=_push_body(1, "C:/a.txt", b"v1"))
    # Every read/list/delete route must refuse the agent token with 403.
    assert client.get("/v1/versions", headers=agent_auth,
                      params={"endpoint_id": 1, "path": "C:/a.txt"}).status_code == 403
    assert client.get("/v1/versions/1/content", headers=agent_auth).status_code == 403
    assert client.delete("/v1/versions/1", headers=agent_auth).status_code == 403


def test_backend_can_list_read_and_delete(client, agent_auth, backend_auth):
    data = b"the original clean bytes"
    pushed = client.post("/v1/versions", headers=agent_auth, json=_push_body(7, "C:/x.txt", data))
    version_id = pushed.json()["id"]

    listed = client.get("/v1/versions", headers=backend_auth,
                        params={"endpoint_id": 7, "path": "C:/x.txt"}).json()
    assert len(listed) == 1 and listed[0]["id"] == version_id

    content = client.get(f"/v1/versions/{version_id}/content", headers=backend_auth)
    assert content.status_code == 200
    assert content.content == data
    assert content.headers["X-Sha256"] == sha256_hex(data)

    deleted = client.delete(f"/v1/versions/{version_id}", headers=backend_auth)
    assert deleted.json() == {"deleted": True}
    assert client.get(f"/v1/versions/{version_id}/content", headers=backend_auth).status_code == 404


def test_health_no_auth(client):
    assert client.get("/health").json() == {"service": "vault", "status": "ok"}
