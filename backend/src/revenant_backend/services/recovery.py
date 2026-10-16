"""Recovery orchestrator: restore damaged files from their last known-clean vault version.

For each damaged file the control unit flagged, pick the newest vault version recorded *before* the
attack window whose hash is not the attacker's (encrypted) hash, read those clean bytes from the
vault (backend role), and issue a signed restore command carrying them to the agent. When the agent
reports
back the SHA-256 of what it wrote, the backend verifies it matches the clean version.
"""

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from revenant_backend.models import Command, Event, Incident, RecoveryFile, RecoveryJob
from revenant_backend.security.signing import CommandSigner
from revenant_backend.services import commands as command_service
from revenant_backend.vault_client import VaultClient

# A pushed version whose 4 KB blocks are mostly high-entropy looks like encrypted output.
HIGH_ENTROPY_VERSION = 0.9
# The agent's FileChangeKind names for changes that wrote content.
WRITE_KINDS = ("Created", "Modified")


def changed_since(
    session: Session, endpoint_id: int, since: datetime
) -> tuple[list[str], frozenset[str]]:
    """Paths the agent saw written since `since`, oldest first, and the hashes of the versions it
    backed up then that were high-entropy writes (likely the attacker's output).

    A write the agent saw but could not back up counts too: ransomware that renames a file right
    after rewriting it is gone before the agent reads it, yet the file's older versions are clean.
    """
    events = session.scalars(
        select(Event)
        .where(
            Event.endpoint_id == endpoint_id,
            Event.type.in_(("file", "file_version")),
            Event.ts >= since,
        )
        .order_by(Event.id)
    )
    paths: list[str] = []
    suspect: set[str] = set()
    for event in events:
        if event.type == "file" and event.payload.get("kind") not in WRITE_KINDS:
            continue  # a rename or delete names a path whose content was not written
        path = event.payload.get("path")
        if path and str(path) not in paths:
            paths.append(str(path))
        if float(event.payload.get("high_entropy_ratio") or 0.0) >= HIGH_ENTROPY_VERSION:
            suspect.add(str(event.payload.get("sha256")))
    return paths, frozenset(suspect)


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
    Returns the chosen record, or None if no clean version exists.
    """
    candidates = [v for v in versions if _not_after(_parse_ts(v["ts"]), attack_started_at)]
    if encrypted_sha256 is not None:
        candidates = [v for v in candidates if v["sha256"] != encrypted_sha256]
    if evidence_from is not None:
        before = [v for v in candidates if _not_after(_parse_ts(v["ts"]), evidence_from)]
        if before:
            return max(before, key=lambda v: v["version"])
    candidates = [v for v in candidates if v["sha256"] not in suspect_hashes]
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
    """Plan and launch recovery for an incident. Returns the recovery job with per-file rows."""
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
    planned = {f.path for f in job.files}
    for path in damaged_files:
        if path in planned:
            continue
        planned.add(path)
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
    job.total_files = len(job.files)
    session.flush()
    return job


def verify_restore(session: Session, command: Command, restored_sha256: str | None) -> bool:
    """Called on a restore command's ack: verify the agent wrote back the clean bytes."""
    record = session.query(RecoveryFile).filter(RecoveryFile.command_id == command.id).first()
    if record is None:
        return False
    record.restored_sha256 = restored_sha256
    ok = bool(restored_sha256) and restored_sha256 == record.clean_sha256
    record.status = "restored" if ok else "hash_mismatch"

    job = session.get(RecoveryJob, record.job_id)
    if job is not None:
        job.restored_files = sum(1 for f in job.files if f.status == "restored")
        if all(f.status in ("restored", "no_clean_version", "hash_mismatch", "failed")
               for f in job.files):
            job.status = (
                "done" if job.restored_files == job.total_files else "completed_with_errors"
            )
    session.flush()
    return ok
