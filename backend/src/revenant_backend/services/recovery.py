"""Recovery orchestrator: restore damaged files from their last known-clean vault version.

For each damaged file the control unit flagged, pick the newest vault version recorded *before* the
attack window whose hash is not the attacker's (encrypted) hash, read those clean bytes from the
vault (backend role), and issue a signed restore command carrying them to the agent. When the agent
reports back the SHA-256 of what it wrote, the backend verifies it matches the clean version.
"""

import hashlib
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from revenant_backend.models import (
    Command,
    Event,
    FileVersion,
    Incident,
    RecoveryFile,
    RecoveryJob,
)
from revenant_backend.security.signing import CommandSigner
from revenant_backend.services import commands as command_service
from revenant_backend.vault_client import VaultClient

# A pushed version whose 4 KB blocks are mostly high-entropy looks like encrypted output.
HIGH_ENTROPY_VERSION = 0.9
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
# The agent's FileChangeKind names for changes that wrote content.
WRITE_KINDS = ("Created", "Modified")
# File states a recovery job has finished with.
SETTLED = ("restored", "no_clean_version", "hash_mismatch", "failed")
# Restores are committed in slices this large, so the agent starts repairing while the rest of a
# large attack is still being prepared.
COMMIT_EVERY = 16


def looks_encrypted(ratio: float | None, kind: str | None) -> bool:
    """Random-looking content that does not start like any known file format. Photos, archives and
    Office documents are just as random, but recognisable. `kind` is None for an older agent."""
    return (ratio or 0.0) >= HIGH_ENTROPY_VERSION and not kind


class _History:
    """What the vault's records say about a set of paths, read in one go."""

    def __init__(self, session: Session, endpoint_id: int, since: datetime, paths: set[str]):
        self._known: set[str] = set()
        self._before: dict[str, list[str | None]] = {}  # what each version before `since` replaced
        todo = sorted(paths)
        for at in range(0, len(todo), 500):
            for path, replaces, earlier in session.execute(
                select(FileVersion.path, FileVersion.replaces, FileVersion.ts < since)
                .where(
                    FileVersion.endpoint_id == endpoint_id,
                    FileVersion.path.in_(todo[at:at + 500]),
                )
                .order_by(FileVersion.id)
            ):
                self._known.add(path)
                if earlier:
                    self._before.setdefault(path, []).append(replaces)

    def known(self, path: str) -> bool:
        return path in self._known

    def existed(self, path: str) -> bool:
        """Whether the file was already backed up before `since`."""
        return path in self._before

    def copy_of(self, path: str) -> str | None:
        """The file `path` is an encrypted copy of, when it was never anything else: the name an
        earlier attack gave that file, not a file of its own."""
        before = self._before.get(path, [])
        return before[-1] if before and all(o not in (None, path) for o in before) else None


def changed_since(
    session: Session, endpoint_id: int, since: datetime
) -> tuple[list[str], frozenset[str]]:
    """The files whose content was replaced since `since`, oldest first, and the hashes of the
    versions backed up then that were high-entropy writes (likely the attacker's output).

    A write the agent saw but could not back up counts too: ransomware that renames a file right
    after rewriting it is gone before the agent reads it, yet the file's older versions are clean.
    So does a file that another one was renamed over, the way many programs save.
    """
    events = session.scalars(
        select(Event)
        .where(
            Event.endpoint_id == endpoint_id,
            Event.type.in_(("file", "file_version")),
            Event.ts >= since,
        )
        .order_by(Event.id)
    ).all()

    def names(event: Event) -> list[str]:
        payload = event.payload
        came_from = payload.get("previous_path") or payload.get("old_path")
        return [str(p) for p in (payload.get("path"), came_from) if p]

    history = _History(session, endpoint_id, since, {n for e in events for n in names(e)})
    paths: dict[str, None] = {}
    moved: set[str] = set()  # names whose content lives on, unharmed, under another name
    suspect: set[str] = set()
    for event in events:
        if not event.payload.get("path"):
            continue
        path, *came_from = names(event)
        previous = came_from[0] if came_from else None
        random_looking = False
        if event.type == "file_version":
            random_looking = looks_encrypted(
                event.payload.get("high_entropy_ratio"), event.payload.get("format")
            )
            if random_looking:
                suspect.add(str(event.payload.get("sha256")))
            elif previous:
                moved.add(previous)
        elif event.payload.get("kind") == "Renamed":
            if not history.existed(path):
                continue  # only a new name; the version backed up under it says what it holds
            if previous:
                moved.add(previous)  # renamed over an existing file: that file is the one changed
        elif event.payload.get("kind") not in WRITE_KINDS:
            continue
        original = history.copy_of(path)
        if original is not None:
            path = original
        elif previous and random_looking and not history.existed(path) and history.known(previous):
            path = previous  # encrypted and renamed: the file to repair is the one it was
        paths[path] = None
    return [p for p in paths if p not in moved or history.existed(p)], frozenset(suspect)


def origins_since(session: Session, endpoint_id: int, since: datetime) -> dict[str, str]:
    """For each name that appeared since `since`, the file its content came from: what it was
    renamed from, or the original it is an encrypted copy of. Followed back to the first name."""
    came_from: dict[str, str] = {}
    for event in session.scalars(
        select(Event)
        .where(
            Event.endpoint_id == endpoint_id,
            Event.type.in_(("file", "file_version")),
            Event.ts >= since,
        )
        .order_by(Event.id)
    ):
        path = event.payload.get("path")
        before = event.payload.get("old_path") or event.payload.get("previous_path")
        if path and before and path != before:
            came_from[str(path)] = str(before)
    for path, original in session.execute(
        select(FileVersion.path, FileVersion.replaces).where(
            FileVersion.endpoint_id == endpoint_id,
            FileVersion.ts >= since,
            FileVersion.replaces.is_not(None),
        )
    ):
        if path != original:
            came_from[path] = original
    origins = {}
    for path in came_from:
        origin, visited = came_from[path], {path}
        while origin in came_from and origin not in visited:
            visited.add(origin)
            origin = came_from[origin]
        origins[path] = origin
    return origins


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value)


def _not_after(ts: datetime, limit: datetime) -> bool:
    if ts.tzinfo and limit.tzinfo is None:
        ts = ts.replace(tzinfo=None)
    elif ts.tzinfo is None and limit.tzinfo:
        limit = limit.replace(tzinfo=None)
    return ts <= limit


def select_clean_version(
    versions: list[dict],
    attack_started_at: datetime,
    encrypted_sha256: str | None = None,
    *,
    evidence_from: datetime | None = None,
    suspect_hashes: frozenset[str] = frozenset(),
) -> dict | None:
    """Pick the newest version recorded before the attack window and not the encrypted hash.

    `versions` are the vault's version records for one file (each with version, sha256, ts, id).
    The live agent backs up every write, attacker output included, so with `evidence_from` a version
    from before the detection's evidence window is preferred: anything written inside it is
    suspect. A file with no such version is newer than the window; for it, fall back to the newest
    version whose hash is not one of `suspect_hashes` (the high-entropy writes seen in the window).
    A version whose hash is one of them is never clean, even from before the window: the vault dates
    a version when the PC sends it, the server when the PC's report arrives, seconds later, so a
    file encrypted just before the window can be reported inside it.
    Returns the chosen record, or None if no clean version exists.
    """
    candidates = [v for v in versions if _not_after(_parse_ts(v["ts"]), attack_started_at)]
    if encrypted_sha256 is not None:
        candidates = [v for v in candidates if v["sha256"] != encrypted_sha256]
    if evidence_from is not None:
        before = [
            v for v in candidates
            if _not_after(_parse_ts(v["ts"]), evidence_from) and v["sha256"] not in suspect_hashes
        ]
        if before:
            return max(before, key=lambda v: v["version"])
    # An empty version of a file that new is the moment a program created it, before it wrote to it.
    candidates = [v for v in candidates if v["sha256"] not in suspect_hashes | {EMPTY_SHA256}]
    if not candidates:
        return None
    return max(candidates, key=lambda v: v["version"])


def run_recovery(
    session: Session,
    signer: CommandSigner | None,
    incident: Incident,
    vault: VaultClient,
    *,
    damaged_files: list[str],
    attack_started_at: datetime | None = None,
    encrypted_hashes: dict[str, str] | None = None,
    endpoint_id: int | None = None,
    evidence_from: datetime | None = None,
    suspect_hashes: frozenset[str] = frozenset(),
) -> RecoveryJob:
    """Plan and launch recovery for an incident. Returns the recovery job with per-file rows.

    Commits as it goes (see COMMIT_EVERY), so the first files are restored without waiting for the
    last one to be prepared.
    """
    if signer is None:
        raise RuntimeError("no signing key available to issue restore commands")
    attack_started_at = attack_started_at or incident.opened_at
    encrypted_hashes = encrypted_hashes or {}
    endpoint_id = endpoint_id if endpoint_id is not None else incident.endpoint_id

    job = next(iter(incident.recovery_jobs), None)
    if job is None:
        job = RecoveryJob(incident_id=incident.id)
        incident.recovery_jobs.append(job)
    job.status = "running"
    job.restored_files = job.restored_files or 0
    session.flush()

    # A later detection of the same attack can add files to the job; a file is planned only once.
    # One that is still pending was listed while the mode held the restore for a human.
    records = {f.path: f for f in job.files}
    todo = [
        p for p in dict.fromkeys(damaged_files)
        if p not in records or records[p].status == "pending"
    ]
    job.total_files = len(records.keys() | set(todo))
    for done, path in enumerate(todo):
        if done and done % COMMIT_EVERY == 0:
            session.commit()
        record = records.get(path)
        if record is None:
            record = RecoveryFile(path=path, status="pending")
            job.files.append(record)
        versions = vault.list_versions(endpoint_id, path)
        clean = select_clean_version(
            versions, attack_started_at, encrypted_hashes.get(path),
            evidence_from=evidence_from, suspect_hashes=suspect_hashes,
        )
        if clean is None:
            record.status = "no_clean_version"
            continue
        content_b64, sha = vault.read_content_base64(clean["id"])
        if sha != clean["sha256"]:
            record.status = "failed"
            continue
        command = command_service.issue_command(
            session, signer, endpoint_id=endpoint_id, kind="restore", target=path,
            args={"version": clean["version"], "sha256": sha, "content_base64": content_b64},
        )
        record.clean_version = clean["version"]
        record.clean_sha256 = sha
        record.command_id = command.id
        record.status = "restoring"
    session.commit()
    _settle(session, job)
    return job


def _settle(session: Session, job: RecoveryJob) -> None:
    """Close the job once every file it plans is finished. Counted in the database: files are
    acknowledged by other requests while the job is still being planned."""
    statuses = session.scalars(
        select(RecoveryFile.status).where(RecoveryFile.job_id == job.id)
    ).all()
    job.restored_files = statuses.count("restored")
    if len(statuses) >= job.total_files and all(s in SETTLED for s in statuses):
        job.status = "done" if job.restored_files == job.total_files else "completed_with_errors"
    session.flush()


def verify_restore(session: Session, command: Command, restored_sha256: str | None) -> bool:
    """Called on a restore command's ack: verify the agent wrote back the clean bytes."""
    record = session.query(RecoveryFile).filter(RecoveryFile.command_id == command.id).first()
    if record is None:
        return False
    record.restored_sha256 = restored_sha256
    ok = bool(restored_sha256) and restored_sha256 == record.clean_sha256
    record.status = "restored" if ok else "hash_mismatch"

    session.flush()
    job = session.get(RecoveryJob, record.job_id)
    if job is not None:
        _settle(session, job)
    return ok
