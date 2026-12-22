"""Streamed pushes (what the agent uses) and the rule that the vault never serves plain HTTP to the
network."""

from pathlib import Path

from revenant_vault.config import Settings
from revenant_vault.serve import is_loopback, tls_problem
from revenant_vault.store import IntegrityError, sha256_hex

PATH = "C:/Users/Me/Documents/Q3 report & notes.docx"


def _stream(client, auth, data: bytes, sha: str | None = None, path: str = PATH):
    return client.post(
        "/v1/versions/stream",
        headers={**auth, "Content-Type": "application/octet-stream"},
        params={"endpoint_id": 1, "path": path, "sha256": sha or sha256_hex(data)},
        content=data,
    )


def test_a_streamed_push_becomes_a_version(client, agent_auth, backend_auth):
    data = b"\x00\x01" * 300_000  # larger than one chunk
    r = _stream(client, agent_auth, data)
    assert r.status_code == 200
    assert r.json()["version"] == 1 and r.json()["size"] == len(data)

    listed = client.get("/v1/versions", headers=backend_auth,
                        params={"endpoint_id": 1, "path": PATH}).json()
    assert [v["sha256"] for v in listed] == [sha256_hex(data)]
    content = client.get(f"/v1/versions/{listed[0]['id']}/content", headers=backend_auth)
    assert content.content == data


def test_streamed_and_json_pushes_share_one_version_sequence(client, agent_auth):
    import base64

    client.post("/v1/versions", headers=agent_auth, json={
        "endpoint_id": 1, "path": PATH, "sha256": sha256_hex(b"v1"),
        "content_base64": base64.b64encode(b"v1").decode()})
    assert _stream(client, agent_auth, b"v2").json()["version"] == 2


def test_bytes_that_do_not_match_the_claim_are_refused_and_not_kept(client, agent_auth, settings):
    # The file changed between the agent measuring it and uploading it.
    r = _stream(client, agent_auth, b"what arrived", sha=sha256_hex(b"what was measured"))
    assert r.status_code == 400
    assert not list((settings.data_dir / "incoming").glob("*"))  # the partial file is gone
    assert not list((settings.data_dir / "blobs").rglob("*.bin"))


def test_a_streamed_push_needs_a_token(client):
    assert _stream(client, {}, b"x").status_code == 401


def test_a_discarded_push_leaves_nothing_behind(store):
    incoming = store.begin()
    incoming.write(b"half a file")
    incoming.discard()
    assert not list((store.data_dir / "incoming").glob("*"))


def test_commit_refuses_a_mismatched_hash(store):
    incoming = store.begin()
    incoming.write(b"abc")
    try:
        incoming.commit(1, PATH, "0" * 64)
    except IntegrityError:
        pass
    else:
        raise AssertionError("a mismatched hash must not become a version")
    assert store.list_versions(1, PATH) == []


def test_plain_http_is_only_allowed_on_loopback(tmp_path):
    plain = Settings(data_dir=tmp_path)
    assert tls_problem(plain, "127.0.0.1") is None
    assert tls_problem(plain, "localhost") is None
    assert "plain HTTP" in tls_problem(plain, "0.0.0.0")
    assert "plain HTTP" in tls_problem(plain, "192.168.1.149")


def test_tls_material_must_be_complete_and_present(tmp_path):
    cert, key = tmp_path / "backend.crt", tmp_path / "backend.key"
    both = Settings(data_dir=tmp_path, tls_cert=cert, tls_key=key)
    assert "both" in tls_problem(Settings(data_dir=tmp_path, tls_cert=cert), "0.0.0.0")
    assert "missing" in tls_problem(both, "0.0.0.0")
    cert.write_text("x")
    key.write_text("y")
    assert tls_problem(both, "0.0.0.0") is None


def test_loopback_detection():
    assert is_loopback("127.0.0.1") and is_loopback("::1") and is_loopback("localhost")
    assert not is_loopback("0.0.0.0") and not is_loopback("192.168.1.5")
    assert not is_loopback(str(Path("vault")))
