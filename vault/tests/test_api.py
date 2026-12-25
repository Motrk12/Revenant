"""The two-role access model: the agent can only push; read/list/delete require the backend role."""

import base64
import hashlib
import importlib
import shutil
import sys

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
    assert client.get("/v1/stats", headers=agent_auth).status_code == 403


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


def test_a_full_disk_answers_507_and_the_backend_can_see_why(client, agent_auth, backend_auth):
    client.app.state.store.min_free_bytes = 2**60
    refused = client.post("/v1/versions", headers=agent_auth, json=_push_body(1, "C:/a", b"x"))
    assert refused.status_code == 507 and "MB free" in refused.json()["detail"]
    streamed = client.post("/v1/versions/stream", headers=agent_auth, content=b"x",
                           params={"endpoint_id": 1, "path": "C:/a", "sha256": sha256_hex(b"x")})
    assert streamed.status_code == 507
    stats = client.get("/v1/stats", headers=backend_auth).json()
    assert stats["versions"] == 0 and stats["disk_free_bytes"] < stats["min_free_bytes"]


def test_importing_the_module_creates_no_data_folder(tmp_path, monkeypatch):
    from revenant_vault.config import get_settings

    monkeypatch.setenv("REVENANT_VAULT_DATA_DIR", str(tmp_path / "data"))
    get_settings.cache_clear()
    monkeypatch.delitem(sys.modules, "revenant_vault.main")
    try:
        module = importlib.import_module("revenant_vault.main")
        assert not (tmp_path / "data").exists()
        assert module.app is module.app  # what the server loads, built once
        assert (tmp_path / "data" / "index.db").exists()
    finally:
        get_settings.cache_clear()


def test_a_stored_version_can_be_checked_without_reading_it(client, agent_auth, backend_auth):
    pushed = client.post("/v1/versions", headers=agent_auth, json=_push_body(1, "C:/a", b"x"))
    check = f"/v1/versions/{pushed.json()['id']}/check"
    assert client.get(check, headers=backend_auth).json()["sha256"] == sha256_hex(b"x")
    assert client.get(check, headers=agent_auth).status_code == 403
    assert client.get("/v1/versions/999/check", headers=backend_auth).status_code == 404
    next(client.app.state.store.blobs.rglob("1.bin")).write_bytes(b"rotten")
    assert client.get(check, headers=backend_auth).status_code == 409


def test_health_no_auth(client):
    assert client.get("/health").status_code == 200


def test_the_first_backup_leaves_the_last_room_to_files_that_change(client, agent_auth):
    store = client.app.state.store
    free = shutil.disk_usage(store.data_dir).free
    store.min_free_bytes = free * 2 // 3  # room above the reserve, but not above twice of it
    data = b"content"

    def push(**params):
        return client.post(
            "/v1/versions/stream", headers=agent_auth, content=data,
            params={"endpoint_id": 1, "path": "C:/a.txt",
                    "sha256": hashlib.sha256(data).hexdigest(), **params},
        ).status_code

    assert push(can_wait=True) == 507
    assert push() == 200
