import os
import shutil
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from revenant_vault.store import IntegrityError, StorageFull, VersionStore, sha256_hex


def _push(store: VersionStore, endpoint_id, path, data: bytes):
    return store.push(endpoint_id, path, data, sha256_hex(data))


def test_push_assigns_increasing_versions(store):
    v1 = _push(store, 1, "C:/docs/a.txt", b"clean v1")
    v2 = _push(store, 1, "C:/docs/a.txt", b"clean v2")
    assert v1.version == 1 and v2.version == 2
    versions = store.list_versions(1, "C:/docs/a.txt")
    assert [v.version for v in versions] == [1, 2]


def test_a_vault_keeps_its_id_and_a_new_one_gets_another(store, settings, tmp_path):
    assert VersionStore(settings.data_dir).vault_id == store.vault_id
    assert VersionStore(tmp_path / "other").vault_id != store.vault_id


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


def test_a_push_that_fails_at_the_last_step_does_not_block_the_file(store):
    """The blob used to stay behind without an index row, and every later push of that file was
    refused because "version 1" already existed: no more backups of it, ever."""
    with sqlite3.connect(store.data_dir / "index.db") as conn:
        conn.execute("CREATE TRIGGER broken BEFORE INSERT ON versions "
                     "BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END")
    with pytest.raises(sqlite3.Error):
        _push(store, 1, "C:/docs/a.txt", b"v1")
    assert not list((store.data_dir / "blobs").rglob("*.bin"))  # its own copy is taken back
    assert not list((store.data_dir / "incoming").iterdir())

    with sqlite3.connect(store.data_dir / "index.db") as conn:
        conn.execute("DROP TRIGGER broken")
    assert store.read(_push(store, 1, "C:/docs/a.txt", b"v1").id) == b"v1"


def test_a_blob_left_by_a_crash_is_stepped_over_and_kept(store):
    first = _push(store, 1, "C:/docs/a.txt", b"v1")
    blob = next((store.data_dir / "blobs").rglob("1.bin"))
    left = blob.with_name("2.bin")
    left.write_bytes(b"moved into place, never indexed")

    after = _push(store, 1, "C:/docs/a.txt", b"v2")
    assert after.version == 3 and store.read(after.id) == b"v2"
    assert left.read_bytes() == b"moved into place, never indexed"
    assert store.read(first.id) == b"v1"


def test_repeating_a_push_does_not_store_the_file_twice(store):
    """What an agent does when it got no answer: it cannot know its version arrived."""
    first = _push(store, 1, "C:/docs/a.txt", b"v1")
    assert _push(store, 1, "C:/docs/a.txt", b"v1") == first
    # Going back to earlier content is a change like any other.
    _push(store, 1, "C:/docs/a.txt", b"v2")
    assert _push(store, 1, "C:/docs/a.txt", b"v1").version == 3


def test_a_repeated_push_replaces_a_stored_copy_that_went_bad(store):
    _push(store, 1, "C:/docs/a.txt", b"v1")
    next((store.data_dir / "blobs").rglob("1.bin")).write_bytes(b"rotten")
    again = _push(store, 1, "C:/docs/a.txt", b"v1")
    assert again.version == 2 and store.read(again.id) == b"v1"


def test_pushes_at_the_same_moment_each_get_their_own_version(store):
    def push(i: int):
        return _push(store, 1, "C:/docs/a.txt", f"content {i}".encode())

    with ThreadPoolExecutor(8) as pool:
        stored = list(pool.map(push, range(24)))
    assert sorted(v.version for v in stored) == list(range(1, 25))
    for i, version in enumerate(stored):
        assert store.read(version.id) == f"content {i}".encode()


def test_a_full_disk_refuses_new_versions_and_keeps_the_old_ones(store):
    kept = _push(store, 1, "C:/docs/a.txt", b"v1")
    store.min_free_bytes = 2**60
    with pytest.raises(StorageFull):
        _push(store, 1, "C:/docs/a.txt", b"v2")
    assert not list((store.data_dir / "incoming").iterdir())
    assert store.read(kept.id) == b"v1"


def test_a_missing_blob_is_reported_as_damage(store):
    v = _push(store, 1, "C:/docs/a.txt", b"v1")
    next((store.data_dir / "blobs").rglob("1.bin")).unlink()
    with pytest.raises(IntegrityError):
        store.read(v.id)


def test_the_whole_vault_can_be_moved_to_another_disk(store, tmp_path):
    first = _push(store, 1, "C:/a.txt", b"one")
    store.close()
    shutil.move(store.data_dir, tmp_path / "elsewhere")
    moved = VersionStore(tmp_path / "elsewhere")
    assert moved.read(first.id) == b"one"
    second = _push(moved, 1, "C:/a.txt", b"two")
    assert second.version == 2 and moved.read(second.id) == b"two"
    assert moved.delete(first.id)
    assert [v.version for v in moved.list_versions(1, "C:/a.txt")] == [2]
    moved.close()


def test_uploads_abandoned_by_an_earlier_run_are_cleared(store):
    old, arriving = store.incoming / "old.part", store.incoming / "arriving.part"
    old.write_bytes(b"half")
    arriving.write_bytes(b"half")
    two_days_ago = time.time() - 2 * 86400
    os.utime(old, (two_days_ago, two_days_ago))
    VersionStore(store.data_dir)
    assert not old.exists() and arriving.exists()


def test_stats_count_files_versions_and_bytes(store):
    _push(store, 1, "C:/docs/a.txt", b"v1")
    _push(store, 1, "C:/docs/a.txt", b"v2!")
    _push(store, 2, "C:/docs/a.txt", b"other PC")
    stats = store.stats()
    assert (stats["files"], stats["versions"], stats["stored_bytes"]) == (2, 3, 13)
    assert 0 < stats["disk_free_bytes"] <= stats["disk_total_bytes"]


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
