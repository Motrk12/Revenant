import pytest

from revenant_vault.store import IntegrityError, VersionStore, sha256_hex


def _push(store: VersionStore, endpoint_id, path, data: bytes):
    return store.push(endpoint_id, path, data, sha256_hex(data))


def test_push_assigns_increasing_versions(store):
    v1 = _push(store, 1, "C:/docs/a.txt", b"clean v1")
    v2 = _push(store, 1, "C:/docs/a.txt", b"clean v2")
    assert v1.version == 1 and v2.version == 2
    versions = store.list_versions(1, "C:/docs/a.txt")
    assert [v.version for v in versions] == [1, 2]


def test_push_rejects_wrong_sha256(store):
    with pytest.raises(IntegrityError):
        store.push(1, "C:/docs/a.txt", b"data", "deadbeef")


def test_read_returns_bytes_and_verifies(store):
    v = _push(store, 1, "C:/docs/a.txt", b"important")
    assert store.read(v.id) == b"important"


def test_read_detects_corruption(store, settings):
    v = _push(store, 1, "C:/docs/a.txt", b"important")
    # Corrupt the blob on disk -> read must refuse.
    blob = next((settings.data_dir / "blobs").rglob("*.bin"))
    blob.write_bytes(b"tampered")
    with pytest.raises(IntegrityError):
        store.read(v.id)


def test_versions_are_write_once(store):
    _push(store, 1, "C:/docs/a.txt", b"v1")
    blob = next((store.data_dir / "blobs").rglob("1.bin"))
    assert blob.exists()
    # A second push never overwrites v1's blob; it creates v2.
    v2 = _push(store, 1, "C:/docs/a.txt", b"v2")
    assert v2.version == 2
    assert blob.read_bytes() == b"v1"


def test_delete_removes_version_and_blob(store):
    v = _push(store, 1, "C:/docs/a.txt", b"v1")
    assert store.delete(v.id) is True
    assert store.get(v.id) is None
    assert store.delete(999) is False


def test_same_path_different_endpoints_are_isolated(store):
    a = _push(store, 1, "C:/shared.txt", b"host1")
    b = _push(store, 2, "C:/shared.txt", b"host2")
    assert a.version == 1 and b.version == 1
    assert store.read(a.id) == b"host1" and store.read(b.id) == b"host2"
