"""Append-only, write-once versioned object store.

Each protected file is identified by ``(endpoint_id, path)`` and has a monotonically increasing
sequence of versions. A push always creates a **new** version; existing blobs are never overwritten
or deleted by the push path, so an attacker who can only push (the agent's role) cannot destroy or
alter earlier versions. Integrity is checked with SHA-256 on push and again on read.

Layout under ``data_dir``:
  index.db                         SQLite index of version metadata, and the vault's id
  blobs/<endpoint_id>/<path_hash>/<version>.bin   the version bytes
  incoming/<random>.part           a push still arriving (removed on commit or failure)

A push is complete only once its index row is saved. The bytes are written to ``incoming`` and
flushed to disk first, then moved into place, then indexed, so a crash or a power cut at any point
leaves the earlier versions as they were. At worst it leaves a blob no row mentions: the next push
of that file takes the number after it (a blob is never overwritten), and the agent, which got no
answer, sends its version again.

The whole folder can be moved to another disk while the vault is stopped: where a version's bytes
are follows from the layout, not from the path in the index, which is only the place it was first
written to.
"""

import hashlib
import json
import os
import secrets
import shutil
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from revenant_vault.access import Access

# A partial upload older than this belongs to a run that ended, not to one still arriving.
STALE_INCOMING_SECONDS = 24 * 3600
READ_CHUNK = 1024 * 1024


@dataclass(frozen=True)
class Version:
    id: int
    endpoint_id: int
    path: str
    version: int
    sha256: str
    size: int
    ts: str


class IntegrityError(RuntimeError):
    """Raised when stored bytes do not match their recorded SHA-256."""


class StorageFull(RuntimeError):
    """Raised when a push would leave less free space than the reserve. Nothing was stored."""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _path_hash(path: str) -> str:
    return hashlib.sha256(path.encode("utf-8")).hexdigest()[:32]


class VersionStore:
    def __init__(self, data_dir: Path, min_free_bytes: int = 0):
        self.data_dir = Path(data_dir)
        self.blobs = self.data_dir / "blobs"
        self.incoming = self.data_dir / "incoming"
        self.min_free_bytes = min_free_bytes
        self.blobs.mkdir(parents=True, exist_ok=True)
        self.incoming.mkdir(parents=True, exist_ok=True)
        self._db_path = self.data_dir / "index.db"
        # One connection does all the writing and stays open: closing the last connection of a
        # write-ahead-logged database merges its log every time, which is slow under many pushes.
        self._lock = threading.Lock()
        self._writer = self._connect()
        self.vault_id = self._init_db()
        self.access = self._load_access()
        self._drop_stale_uploads()

    def close(self) -> None:
        with self._lock:
            self._writer.close()

    def _connect(self) -> sqlite3.Connection:
        # isolation_level=None: transactions are opened explicitly, by _transaction.
        conn = sqlite3.connect(
            self._db_path, timeout=30, isolation_level=None, check_same_thread=False
        )
        conn.row_factory = sqlite3.Row
        return conn

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        """The writer, inside one transaction. Taking the write lock at the start (IMMEDIATE) is
        what makes "read the last number, then use the next one" safe for several pushes at once,
        in this process or another."""
        with self._lock:
            conn = self._writer
            conn.execute("BEGIN IMMEDIATE")
            try:
                yield conn
                conn.execute("COMMIT")
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def _init_db(self) -> str:
        """Create what is missing. Returns the vault's id, made up once and kept with the
        index: a PC that finds a different one knows its backups are not in here."""
        # Readers (a restore listing versions) and the writer (a push) do not wait for each other.
        self._writer.execute("PRAGMA journal_mode=WAL")
        with self._transaction() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS versions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    endpoint_id INTEGER NOT NULL,
                    path TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    sha256 TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    ts TEXT NOT NULL,
                    blob_path TEXT NOT NULL,
                    UNIQUE (endpoint_id, path, version)
                )
                """
            )
            conn.execute("CREATE TABLE IF NOT EXISTS about (key TEXT PRIMARY KEY, value TEXT)")
            conn.execute(
                "INSERT OR IGNORE INTO about VALUES ('vault_id', ?)", (secrets.token_hex(16),)
            )
            return conn.execute(
                "SELECT value FROM about WHERE key='vault_id'"
            ).fetchone()["value"]

    def _load_access(self) -> Access:
        rows = self._query("SELECT value FROM about WHERE key='access'")
        return Access(**json.loads(rows[0]["value"])) if rows else Access()

    def set_access(self, access: Access) -> None:
        """Kept with the index, so that a restart does not bring back a key that was taken away."""
        if access == self.access:
            return
        with self._transaction() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO about VALUES ('access', ?)",
                (json.dumps(asdict(access)),),
            )
        self.access = access

    def _drop_stale_uploads(self) -> None:
        oldest = time.time() - STALE_INCOMING_SECONDS
        for part in self.incoming.glob("*.part"):
            try:
                if part.stat().st_mtime < oldest:
                    part.unlink()
            except OSError:
                pass  # in use, or already gone

    def _blob(self, row: sqlite3.Row) -> Path:
        """Where a version's bytes are."""
        return self._blob_dir(row["endpoint_id"], row["path"]) / f"{row['version']}.bin"

    def _blob_dir(self, endpoint_id: int, path: str) -> Path:
        return self.blobs / str(endpoint_id) / _path_hash(path)

    # ---- write-only path (agent role) ----
    def push(self, endpoint_id: int, path: str, data: bytes, sha256: str) -> Version:
        """Store a new version of a file. Verifies the claimed SHA-256 before writing."""
        actual = sha256_hex(data)
        if actual != sha256:
            raise IntegrityError(f"sha256 mismatch on push: claimed {sha256}, got {actual}")
        incoming = self.begin(len(data))
        try:
            incoming.write(data)
            return incoming.commit(endpoint_id, path, sha256)
        except BaseException:
            incoming.discard()
            raise

    def begin(self, expected_bytes: int = 0, *, can_wait: bool = False) -> "IncomingVersion":
        """Start a streamed push: the bytes go to a temporary file as they arrive, hashed on the
        way, so a large file never has to be held in memory. Finish with ``commit`` or
        ``discard``. One that ``can_wait`` (a PC's first backup) has to leave twice the reserve:
        the last room is for files that are changing now."""
        self.check_space(expected_bytes, self.min_free_bytes * (2 if can_wait else 1))
        return IncomingVersion(self, self.incoming / f"{secrets.token_hex(16)}.part")

    def check_space(self, needed: int, keep: int) -> None:
        """Refuse a push the disk has no room for, rather than fail halfway through it and take
        the rest of the system down with a full disk."""
        free = shutil.disk_usage(self.data_dir).free
        if free - needed < keep:
            raise StorageFull(
                f"the vault's disk has {free // 2**20} MB free and must keep {keep // 2**20} MB"
            )

    def _commit(
        self, endpoint_id: int, path: str, sha256: str, size: int, temp: Path
    ) -> Version:
        """Give the uploaded file ``temp`` the next version number, move it into place and index
        it. Content identical to the newest version is not stored twice: the agent repeats a push
        whose answer it did not get."""
        latest = self._latest(endpoint_id, path)
        if latest is not None and latest["sha256"] == sha256 and self._intact(latest):
            return self._to_version(latest)

        blob_dir = self._blob_dir(endpoint_id, path)
        blob_dir.mkdir(parents=True, exist_ok=True)
        placed: Path | None = None
        try:
            with self._transaction() as conn:
                row = conn.execute(
                    "SELECT COALESCE(MAX(version), 0) AS v FROM versions "
                    "WHERE endpoint_id=? AND path=?",
                    (endpoint_id, path),
                ).fetchone()
                number = int(row["v"]) + 1
                while (blob_dir / f"{number}.bin").exists():
                    number += 1  # left by a push that was cut short; never overwritten
                blob_path = blob_dir / f"{number}.bin"
                os.replace(temp, blob_path)
                placed = blob_path
                ts = datetime.now(UTC).isoformat(timespec="milliseconds")
                cur = conn.execute(
                    "INSERT INTO versions "
                    "(endpoint_id, path, version, sha256, size, ts, blob_path) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (endpoint_id, path, number, sha256, size, ts, str(blob_path)),
                )
                stored = Version(cur.lastrowid, endpoint_id, path, number, sha256, size, ts)
        except BaseException:
            if placed is not None:
                placed.unlink(missing_ok=True)  # this push's own copy: no row mentions it
            raise
        return stored

    # ---- read / restore path (backend role) ----
    def _query(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with closing(self._connect()) as conn:
            return conn.execute(sql, args).fetchall()

    def _latest(self, endpoint_id: int, path: str) -> sqlite3.Row | None:
        rows = self._query(
            "SELECT * FROM versions WHERE endpoint_id=? AND path=? ORDER BY version DESC LIMIT 1",
            (endpoint_id, path),
        )
        return rows[0] if rows else None

    def list_versions(self, endpoint_id: int, path: str) -> list[Version]:
        rows = self._query(
            "SELECT * FROM versions WHERE endpoint_id=? AND path=? ORDER BY version",
            (endpoint_id, path),
        )
        return [self._to_version(r) for r in rows]

    def get(self, version_id: int) -> Version | None:
        rows = self._query("SELECT * FROM versions WHERE id=?", (version_id,))
        return self._to_version(rows[0]) if rows else None

    def open_verified(self, version_id: int) -> tuple[Version, Path]:
        """Where a version's bytes are, after re-verifying the SHA-256 recorded at push time. Read
        in chunks: a stored file may be larger than what fits in memory."""
        rows = self._query("SELECT * FROM versions WHERE id=?", (version_id,))
        if not rows:
            raise KeyError(version_id)
        if not self._intact(rows[0]):
            raise IntegrityError(f"vault corruption: version {version_id} fails its SHA-256")
        return self._to_version(rows[0]), self._blob(rows[0])

    def read(self, version_id: int) -> bytes:
        """Return a version's bytes, verified."""
        return self.open_verified(version_id)[1].read_bytes()

    def delete(self, version_id: int) -> bool:
        """Delete one version (backend role only, enforced at the API layer). The index row goes
        first: a crash in between leaves an unused blob, never a row whose bytes are gone."""
        with self._transaction() as conn:
            row = conn.execute(
                "SELECT * FROM versions WHERE id=?", (version_id,)
            ).fetchone()
            if row is None:
                return False
            conn.execute("DELETE FROM versions WHERE id=?", (version_id,))
        self._blob(row).unlink(missing_ok=True)
        return True

    def stats(self) -> dict[str, int]:
        """How much is stored and how much room is left, for the console."""
        row = self._query(
            "SELECT COUNT(*) AS versions, COALESCE(SUM(size), 0) AS bytes, "
            "(SELECT COUNT(*) FROM (SELECT DISTINCT endpoint_id, path FROM versions)) AS files "
            "FROM versions"
        )[0]
        disk = shutil.disk_usage(self.data_dir)
        return {
            "files": row["files"], "versions": row["versions"], "stored_bytes": row["bytes"],
            "disk_free_bytes": disk.free, "disk_total_bytes": disk.total,
            "min_free_bytes": self.min_free_bytes,
        }

    def _intact(self, row: sqlite3.Row) -> bool:
        """Whether a stored version still has the bytes its row promises."""
        digest = hashlib.sha256()
        try:
            with self._blob(row).open("rb") as blob:
                while chunk := blob.read(READ_CHUNK):
                    digest.update(chunk)
        except OSError:
            return False
        return digest.hexdigest() == row["sha256"]

    @staticmethod
    def _to_version(row: sqlite3.Row) -> Version:
        return Version(
            id=row["id"], endpoint_id=row["endpoint_id"], path=row["path"], version=row["version"],
            sha256=row["sha256"], size=row["size"], ts=row["ts"],
        )


class IncomingVersion:
    """A version being received in chunks. It becomes a version only if the bytes that arrived
    hash to the SHA-256 the pusher claimed; otherwise the partial file is removed and nothing is
    stored."""

    def __init__(self, store: VersionStore, temp_path: Path):
        self._store = store
        self._temp = temp_path
        self._file = temp_path.open("wb")
        self._hash = hashlib.sha256()
        self.size = 0

    def write(self, chunk: bytes) -> None:
        self._hash.update(chunk)
        self._file.write(chunk)
        self.size += len(chunk)

    def commit(self, endpoint_id: int, path: str, sha256: str) -> Version:
        try:
            actual = self._hash.hexdigest()
            if actual != sha256:
                raise IntegrityError(f"sha256 mismatch on push: claimed {sha256}, got {actual}")
            # On disk before the index says it is there: after a power cut, a file that was only
            # in the system's cache comes back at its full size and full of zeros.
            self._file.flush()
            os.fsync(self._file.fileno())
            self._file.close()
            return self._store._commit(endpoint_id, path, sha256, self.size, self._temp)
        finally:
            self.discard()

    def discard(self) -> None:
        self._file.close()
        self._temp.unlink(missing_ok=True)
