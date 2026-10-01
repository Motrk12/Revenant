"""Recovery orchestrator: restore damaged files from their last known-clean vault version.

For each damaged file the control unit flagged, pick the newest vault version recorded *before* the
attack window whose hash is not the attacker's (encrypted) hash, read those clean bytes from the
vault (backend role), and issue a signed restore command carrying them to the agent. When the agent
reports
back the SHA-256 of what it wrote, the backend verifies it matches the clean version.
"""

from datetime import datetime

from sqlalchemy.orm import Session

from revenant_backend.models import Command, Incident, RecoveryFile, RecoveryJob
from revenant_backend.security.signing import CommandSigner
from revenant_backend.services import commands as command_service
from revenant_backend.vault_client import VaultClient


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value)


def select_clean_version(
    versions: list[dict], attack_started_at: datetime, encrypted_sha256: str | None = None
) -> dict | None:
    """Pick the newest version recorded before the attack window and not the encrypted hash.

    `versions` are the vault's version records for one file (each with version, sha256, ts, id).
    Returns the chosen record, or None if no clean version exists.
    """
    def before_attack(v: dict) -> bool:
        ts = _parse_ts(v["ts"])
        a = attack_started_at
        if ts.tzinfo and a.tzinfo is None:
            ts = ts.replace(tzinfo=None)
        elif ts.tzinfo is None and a.tzinfo:
            a = a.replace(tzinfo=None)
        return ts <= a

    candidates = [v for v in versions if before_attack(v)]
    if encrypted_sha256 is not None:
        candidates = [v for v in candidates if v["sha256"] != encrypted_sha256]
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
) -> RecoveryJob:
    """Plan and launch recovery for an incident. Returns the recovery job with per-file rows."""
    if signer is None:
        raise RuntimeError("no signing key available to issue restore commands")
    attack_started_at = attack_started_at or incident.opened_at
    encrypted_hashes = encrypted_hashes or {}
    endpoint_id = endpoint_id if endpoint_id is not None else incident.endpoint_id

    job = next(iter(incident.recovery_jobs), None) or RecoveryJob(incident_id=incident.id)
    if job.id is None:
        session.add(job)
    job.status = "running"
    job.total_files = len(damaged_files)
    job.restored_files = 0
    session.flush()

    for path in damaged_files:
        record = RecoveryFile(job_id=job.id, path=path, status="pending")
        session.add(record)
        versions = vault.list_versions(endpoint_id, path)
        clean = select_clean_version(versions, attack_started_at, encrypted_hashes.get(path))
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
