"""Append-only, write-once versioned object store.

Each protected file is identified by ``(endpoint_id, path)`` and has a monotonically increasing
sequence of versions. A push always creates a **new** version; existing blobs are never overwritten
or deleted by the push path, so an attacker who can only push (the agent's role) cannot destroy or
alter earlier versions. Integrity is checked with SHA-256 on push and again on read.

Layout under ``data_dir``:
  index.db                         SQLite index of version metadata
  blobs/<endpoint_id>/<path_hash>/<version>.bin   the version bytes
  incoming/<random>.part           a streamed push still arriving (removed on commit or failure)
"""

import hashlib
import os
import secrets
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path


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


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _path_hash(path: str) -> str:
    return hashlib.sha256(path.encode("utf-8")).hexdigest()[:32]


class VersionStore:
    def __init__(self, data_dir: Path):
        self.data_dir = Path(data_dir)
        self.blobs = self.data_dir / "blobs"
        self.blobs.mkdir(parents=True, exist_ok=True)
        self._db_path = self.data_dir / "index.db"
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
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

    # ---- write-only path (agent role) ----
    def push(self, endpoint_id: int, path: str, data: bytes, sha256: str) -> Version:
        """Store a new version of a file. Verifies the claimed SHA-256 before writing."""
        actual = sha256_hex(data)
        if actual != sha256:
            raise IntegrityError(f"sha256 mismatch on push: claimed {sha256}, got {actual}")
        return self._commit(
            endpoint_id, path, sha256, len(data), lambda blob: blob.write_bytes(data)
        )

    def begin(self) -> "IncomingVersion":
        """Start a streamed push: the bytes go to a temporary file as they arrive, hashed on the
        way, so a large file never has to be held in memory. Finish with ``commit`` or
        ``discard``."""
        incoming = self.data_dir / "incoming"
        incoming.mkdir(parents=True, exist_ok=True)
        return IncomingVersion(self, incoming / f"{secrets.token_hex(16)}.part")

    def _commit(
        self, endpoint_id: int, path: str, sha256: str, size: int, place: Callable[[Path], None]
    ) -> Version:
        """Allocate the next version number and put its blob in place with ``place``."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT COALESCE(MAX(version), 0) AS v FROM versions "
                "WHERE endpoint_id=? AND path=?",
                (endpoint_id, path),
            ).fetchone()
            next_version = int(row["v"]) + 1
            blob_dir = self.blobs / str(endpoint_id) / _path_hash(path)
            blob_dir.mkdir(parents=True, exist_ok=True)
            blob_path = blob_dir / f"{next_version}.bin"
            if blob_path.exists():  # never overwrite an existing version blob
                raise IntegrityError(f"version blob already exists: {blob_path}")
            place(blob_path)
            ts = datetime.now(UTC).isoformat(timespec="seconds")
            cur = conn.execute(
                "INSERT INTO versions (endpoint_id, path, version, sha256, size, ts, blob_path) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (endpoint_id, path, next_version, sha256, size, ts, str(blob_path)),
            )
            return Version(cur.lastrowid, endpoint_id, path, next_version, sha256, size, ts)

    # ---- read / restore path (backend role) ----
    def list_versions(self, endpoint_id: int, path: str) -> list[Version]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM versions WHERE endpoint_id=? AND path=? ORDER BY version",
                (endpoint_id, path),
            ).fetchall()
        return [self._to_version(r) for r in rows]

    def get(self, version_id: int) -> Version | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM versions WHERE id=?", (version_id,)).fetchone()
        return self._to_version(row) if row else None

    def read(self, version_id: int) -> bytes:
        """Return a version's bytes, re-verifying the SHA-256 recorded at push time."""
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM versions WHERE id=?", (version_id,)).fetchone()
        if row is None:
            raise KeyError(version_id)
        data = Path(row["blob_path"]).read_bytes()
        if sha256_hex(data) != row["sha256"]:
            raise IntegrityError(f"vault corruption: version {version_id} fails its SHA-256")
        return data

    def delete(self, version_id: int) -> bool:
        """Delete one version (backend role only, enforced at the API layer)."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT blob_path FROM versions WHERE id=?", (version_id,)
            ).fetchone()
            if row is None:
                return False
            Path(row["blob_path"]).unlink(missing_ok=True)
            conn.execute("DELETE FROM versions WHERE id=?", (version_id,))
        return True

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
        self._file.close()
        actual = self._hash.hexdigest()
        try:
            if actual != sha256:
                raise IntegrityError(f"sha256 mismatch on push: claimed {sha256}, got {actual}")
            return self._store._commit(
                endpoint_id, path, sha256, self.size, lambda blob: os.replace(self._temp, blob)
            )
        finally:
            self._temp.unlink(missing_ok=True)

    def discard(self) -> None:
        self._file.close()
        self._temp.unlink(missing_ok=True)
