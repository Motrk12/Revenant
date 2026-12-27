"""Recovery orchestrator: restore damaged files from their last known-clean vault version.

For each damaged file the control unit flagged, pick the newest vault version recorded *before* the
attack window whose hash is not the attacker's (encrypted) hash and issue a signed restore command
for it. The command names the version by its SHA-256; the agent fetches the bytes over mutual TLS
(an agent from before that gets them inside the command) and reports back the SHA-256 of what it
wrote, which must be that of the clean version.

One file's trouble is that file's alone, and none of it is final on the first try:

* a copy the vault finds damaged is passed over for the next older clean one;
* when the vault does not answer, the files wait and ``resume`` tries them again;
* when the PC could not write a file (open in a program, disk full), it is tried again, a few
  times and further apart each time.

A late restore must not undo somebody's work. Any order that does not go out right after the
incident was opened tells the agent since when: it leaves a file alone that was saved later and
holds ordinary content (``changed_since``).
"""

import hashlib
import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from revenant_backend.models import (
    Command,
    Endpoint,
    Event,
    FileVersion,
    Incident,
    RecoveryFile,
    RecoveryJob,
)
from revenant_backend.security.signing import CommandSigner
from revenant_backend.services import commands as command_service
from revenant_backend.vault_client import VaultClient, VaultUnavailable, VersionDamaged

logger = logging.getLogger(__name__)

# A pushed version whose 4 KB blocks are mostly high-entropy looks like encrypted output.
HIGH_ENTROPY_VERSION = 0.9
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
# The agent's FileChangeKind names for changes that wrote content.
WRITE_KINDS = ("Created", "Modified")
# File states a recovery job has finished with.
SETTLED = ("restored", "changed_since", "no_clean_version", "hash_mismatch", "failed")
# Of those, the ones that leave nothing to look at.
FINE = ("restored", "changed_since")
# Of the others, the ones an operator can ask for again.
NOT_BACK = ("waiting", "failed", "no_clean_version", "hash_mismatch")
# Restores are committed in slices this large, so the agent starts repairing while the rest of a
# large attack is still being prepared.
COMMIT_EVERY = 16
# How long after each failed try the next one comes. After the last, the file counts as failed.
RETRY_DELAYS = tuple(timedelta(seconds=s) for s in (15, 60, 300, 900, 3600))
# A file nothing was ordered for yet is looked at again after this long: by then the vault may
# answer, and a pass that is still planning has got to it.
VAULT_RETRY = timedelta(seconds=30)
# Trying stops after this long: by then the file belongs to newer work.
RETRY_FOR = timedelta(hours=24)
# An order given this long after the incident was opened makes the agent look for newer saves.
CHECK_SAVES_AFTER = timedelta(minutes=1)
# What the agent answers when it left a file alone because it was saved after the attack.
RESULT_CHANGED_SINCE = "changed_since"
# The first agent that fetches a restore's content itself instead of finding it in the command.
FETCHES_CONTENT = (0, 2)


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
    # Also what turned while the agent was not running: its events are as old as those writes.
    suspect.update(session.scalars(
        select(FileVersion.sha256).where(
            FileVersion.endpoint_id == endpoint_id, FileVersion.ts >= since,
            FileVersion.replaces.is_not(None),
        )
    ))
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
    found = clean_versions(
        versions, attack_started_at, encrypted_sha256,
        evidence_from=evidence_from, suspect_hashes=suspect_hashes,
    )
    return found[0] if found else None


def clean_versions(
    versions: list[dict],
    attack_started_at: datetime,
    encrypted_sha256: str | None = None,
    *,
    evidence_from: datetime | None = None,
    suspect_hashes: frozenset[str] = frozenset(),
    older_content: frozenset[str] = frozenset(),
) -> list[dict]:
    """Every version ``select_clean_version`` would accept, the one it prefers first. The others are
    there for when the vault no longer has the preferred one intact.

    `older_content` are hashes the file is known to have had before the attack, whenever they were
    copied: the vault dates a version by its upload, and a first backup can be running when an
    attack begins."""
    candidates = sorted(
        (
            v for v in versions
            if (_not_after(_parse_ts(v["ts"]), attack_started_at) or v["sha256"] in older_content)
            and v["sha256"] != encrypted_sha256 and v["sha256"] not in suspect_hashes
        ),
        key=lambda v: v["version"], reverse=True,
    )
    before: list[dict] = []
    inside: list[dict] = []
    limit = evidence_from or attack_started_at
    for v in candidates:
        if v["sha256"] in older_content or _not_after(_parse_ts(v["ts"]), limit):
            before.append(v)
        elif v["sha256"] != EMPTY_SHA256:
            # An empty version of a file that new is the moment a program created it, before it
            # wrote to it.
            inside.append(v)
    return before + inside


def run_recovery(
    session: Session,
    signer: CommandSigner | None,
    incident: Incident,
    vault: VaultClient,
    *,
    damaged_files: list[str],
    attack_started_at: datetime | None = None,
    encrypted_hashes: dict[str, str] | None = None,
    evidence_from: datetime | None = None,
    suspect_hashes: frozenset[str] = frozenset(),
) -> RecoveryJob:
    """Plan and launch recovery for an incident. Returns the recovery job with per-file rows.

    Commits as it goes (see COMMIT_EVERY), so the first files are restored without waiting for the
    last one to be prepared. A vault that does not answer raises nothing: the files wait for it.
    """
    if signer is None:
        raise RuntimeError("no signing key available to issue restore commands")
    job = next(iter(incident.recovery_jobs), None)
    if job is None:
        job = RecoveryJob(incident_id=incident.id)
        incident.recovery_jobs.append(job)
    job.status = "running"
    job.restored_files = job.restored_files or 0
    job.attack_started_at = job.attack_started_at or attack_started_at or incident.opened_at
    job.evidence_from = job.evidence_from or evidence_from

    # A later detection of the same attack can add files to the job; a file is planned only once.
    # One that is still pending was listed while the mode held the restore for a human.
    records = {f.path: f for f in job.files}
    todo = [
        p for p in dict.fromkeys(damaged_files)
        if p not in records or records[p].status == "pending"
    ]
    job.total_files = len(records.keys() | set(todo))
    now = datetime.now(UTC)
    give_up_at = now + _retry_for(session.get(Endpoint, incident.endpoint_id))
    for path in todo:
        if path not in records:
            records[path] = RecoveryFile(path=path)
            job.files.append(records[path])
        # Waiting from the start: if this pass is cut short, the caretaker takes over the rest.
        _wait(records[path], None, now + VAULT_RETRY)
        records[path].give_up_at = give_up_at
    _restore_all(
        session, signer, vault, incident, job, [records[p] for p in todo],
        suspect_hashes, encrypted_hashes,
    )
    _settle(session, job)
    return job


def _restore_all(
    session: Session, signer: CommandSigner, vault: VaultClient, incident: Incident,
    job: RecoveryJob, records: list[RecoveryFile], suspect_hashes: frozenset[str],
    encrypted_hashes: dict[str, str] | None = None,
) -> None:
    """Order one restore per file, or note why it has to wait or cannot be done.

    For each slice the vault is asked first and the answers are written afterwards: a vault that is
    slow to answer must not keep every other PC's reports waiting for the database.
    """
    fetches = _fetches_content(session.get(Endpoint, incident.endpoint_id))
    outage: str | None = None
    for at in range(0, len(records), COMMIT_EVERY):
        session.commit()
        part = _still_waiting(session, records[at:at + COMMIT_EVERY])
        older = _older_content(
            session, incident.endpoint_id, [r.path for r in part],
            job.evidence_from or job.attack_started_at,
        )
        session.commit()
        copies: dict[str, tuple[dict | None, int]] = {}
        for record in part:
            if outage is not None:
                break  # not asked again for every file that is left
            try:
                clean = clean_versions(
                    vault.list_versions(incident.endpoint_id, record.path), job.attack_started_at,
                    (encrypted_hashes or {}).get(record.path),
                    evidence_from=job.evidence_from, suspect_hashes=suspect_hashes,
                    older_content=older.get(record.path, frozenset()),
                )
                copies[record.path] = _intact_copy(vault, record.path, clean, fetches)
            except VaultUnavailable as exc:
                outage = str(exc)
                logger.warning("recovery waits for the vault: %s", outage)
        for record in part:
            if record.path in copies:
                _order(session, signer, incident, record, *copies[record.path])
            else:
                _wait(
                    record, f"the vault is not available: {outage}",
                    datetime.now(UTC) + VAULT_RETRY,
                )
    session.commit()


def _older_content(
    session: Session, endpoint_id: int, paths: list[str], before: datetime
) -> dict[str, frozenset[str]]:
    """What each file held before `before` according to its first backup."""
    found: dict[str, frozenset[str]] = {}
    for path, sha256 in session.execute(
        select(FileVersion.path, FileVersion.sha256).where(
            FileVersion.endpoint_id == endpoint_id, FileVersion.path.in_(paths),
            FileVersion.first_backup.is_(True), FileVersion.ts <= before,
        )
    ):
        found[path] = found.get(path, frozenset()) | {sha256}
    return found


def _still_waiting(session: Session, records: list[RecoveryFile]) -> list[RecoveryFile]:
    """Without those another pass has taken care of: an operator's request runs in the console's
    process, the caretaker in the agent API's."""
    waiting = set(session.scalars(
        select(RecoveryFile.id).where(
            RecoveryFile.id.in_([r.id for r in records]), RecoveryFile.status == "waiting"
        )
    ))
    return [r for r in records if r.id in waiting]


def _intact_copy(
    vault: VaultClient, path: str, clean: list[dict], fetches: bool
) -> tuple[dict | None, int]:
    """What the order has to say to restore the best version the vault still has intact, and how
    many better ones were passed over because they are damaged."""
    for damaged, version in enumerate(clean):
        args = {"version": version["version"], "sha256": version["sha256"]}
        try:
            if fetches:
                vault.check(version["id"])
                return args | {"version_id": version["id"], "size": version["size"]}, damaged
            content, sha = vault.read_content_base64(version["id"])
            if sha == version["sha256"]:
                return args | {"content_base64": content}, damaged
        except VersionDamaged:
            pass
        logger.error("version %s of %s is damaged in the vault", version["version"], path)
    return None, len(clean)


def _order(
    session: Session, signer: CommandSigner, incident: Incident, record: RecoveryFile,
    args: dict | None, damaged: int,
) -> None:
    if args is None:
        if damaged:
            _finish(record, "failed", "every clean version of it is damaged in the vault")
        else:
            _finish(record, "no_clean_version", None)
        return
    opened_at = _utc(incident.opened_at)
    if record.attempts or datetime.now(UTC) - opened_at > CHECK_SAVES_AFTER:
        args = args | {"not_if_saved_after": opened_at.isoformat(timespec="seconds")}
    command = command_service.issue_command(
        session, signer, endpoint_id=incident.endpoint_id, kind="restore", target=record.path,
        args=args,
    )
    record.clean_version = args["version"]
    record.clean_sha256 = args["sha256"]
    record.command_id = command.id
    record.attempts = (record.attempts or 0) + 1
    _finish(
        record, "restoring",
        f"{damaged} newer version(s) of it are damaged in the vault" if damaged else None,
    )


def _fetches_content(endpoint: Endpoint | None) -> bool:
    """Whether this PC's agent downloads what it restores. The bytes then never pass through the
    database, which used to keep a second copy of every file ever restored."""
    parts = (endpoint.agent_version if endpoint else "").split(".")
    return all(p.isdigit() for p in parts) and tuple(map(int, parts)) >= FETCHES_CONTENT


def _retry_for(endpoint: Endpoint | None) -> timedelta:
    return RETRY_FOR if _fetches_content(endpoint) else command_service.RESTORE_UNCHECKED_WITHIN


def _wait(record: RecoveryFile, reason: str | None, until: datetime) -> None:
    record.status = "waiting"
    record.detail = reason[:255] if reason else None
    record.next_try_at = until


def _finish(record: RecoveryFile, status: str, detail: str | None) -> None:
    record.status = status
    record.detail = detail[:255] if detail else None
    record.next_try_at = None


def resume(
    session: Session, signer: CommandSigner, vault: VaultClient, now: datetime | None = None
) -> None:
    """Try the files again that are waiting: for the vault to answer, or because the PC could not
    write them. Called regularly by the caretaker."""
    now = now or datetime.now(UTC)
    due: dict[int, list[RecoveryFile]] = {}
    for record in session.scalars(
        select(RecoveryFile)
        .where(
            RecoveryFile.status == "waiting",
            or_(RecoveryFile.next_try_at.is_(None), RecoveryFile.next_try_at <= now),
        )
        .order_by(RecoveryFile.id)
    ):
        due.setdefault(record.job_id, []).append(record)
    vault_answers: bool | None = None  # asked once, and only if there is something to do
    for job_id, records in due.items():
        job = session.get(RecoveryJob, job_id)
        left = []
        for record in records:
            if record.give_up_at is None or now > _utc(record.give_up_at):
                _finish(record, "failed", f"given up; the last reason was: {record.detail}")
            else:
                left.append(record)
        if left and vault_answers is None:
            vault_answers = vault.available()
        if left and vault_answers:
            _try_again(session, signer, vault, job, left)
        session.flush()
        _settle(session, job)
        session.commit()


def _try_again(
    session: Session, signer: CommandSigner, vault: VaultClient, job: RecoveryJob,
    records: list[RecoveryFile],
) -> None:
    incident = session.get(Incident, job.incident_id)
    since = _utc(job.evidence_from or job.attack_started_at)
    _, suspect = changed_since(session, incident.endpoint_id, since)
    _restore_all(session, signer, vault, incident, job, records, suspect)


def retry(
    session: Session, signer: CommandSigner, vault: VaultClient, job: RecoveryJob
) -> int:
    """An operator asks for another try of every file that is not back. Returns how many."""
    if job.attack_started_at is None:
        raise ValueError(
            "This recovery was planned by an older version of the server and cannot be repeated. "
            "Use Restore files on its detection instead."
        )
    records = [f for f in job.files if f.status in NOT_BACK]
    now = datetime.now(UTC)
    incident = session.get(Incident, job.incident_id)
    give_up_at = now + _retry_for(session.get(Endpoint, incident.endpoint_id))
    for record in records:
        record.attempts = 0
        record.give_up_at = give_up_at
        _wait(record, record.detail, now + VAULT_RETRY)
    if records:
        _try_again(session, signer, vault, job, records)
        _settle(session, job)
    return len(records)


def _utc(ts: datetime) -> datetime:
    """SQLite hands back naive datetimes; everything is stored in UTC."""
    return ts if ts.tzinfo else ts.replace(tzinfo=UTC)


def _settle(session: Session, job: RecoveryJob) -> None:
    """Close the job once every file it plans is finished. Counted in the database: files are
    acknowledged by other requests while the job is still being planned."""
    statuses = session.scalars(
        select(RecoveryFile.status).where(RecoveryFile.job_id == job.id)
    ).all()
    job.restored_files = statuses.count("restored")
    if len(statuses) >= job.total_files and all(s in SETTLED for s in statuses):
        fine = all(s in FINE for s in statuses)
        job.status = "done" if fine else "completed_with_errors"
    else:
        job.status = "running"
    session.flush()


def give_up(session: Session, job: RecoveryJob, reason: str) -> None:
    """A person decided not to restore the files that were held for that decision. They can still be
    asked for one by one, like every file that is not back."""
    held = [f for f in job.files if f.status == "pending"]
    for record in held:
        _finish(record, "failed", reason)
    session.flush()
    if held:
        _settle(session, job)


def _file_of(session: Session, command: Command) -> RecoveryFile | None:
    return session.scalar(select(RecoveryFile).where(RecoveryFile.command_id == command.id))


def verify_restore(session: Session, command: Command, restored_sha256: str | None) -> bool:
    """Called on a restore command's ack: verify the agent wrote back the clean bytes."""
    record = _file_of(session, command)
    if record is None:
        return False
    record.restored_sha256 = restored_sha256
    ok = bool(restored_sha256) and restored_sha256 == record.clean_sha256
    # What the order was noted down with stays: that a newer version of the file was damaged.
    _finish(record, "restored" if ok else "hash_mismatch", record.detail)
    session.flush()
    _settle(session, session.get(RecoveryJob, record.job_id))
    return ok


def restore_failed(session: Session, command: Command, reason: str | None) -> None:
    """Called when the PC could not carry a restore out, or never answered: wait and try again, a
    limited number of times."""
    record = _file_of(session, command)
    if record is None or record.status != "restoring":
        return
    attempts = record.attempts or 1
    if reason == RESULT_CHANGED_SINCE:
        _finish(record, "changed_since", "saved again after the attack, so it was left as it is")
    elif attempts > len(RETRY_DELAYS):
        _finish(record, "failed", f"on the PC: {reason or 'no reason given'}")
    else:
        _wait(
            record, f"on the PC: {reason or 'no reason given'}",
            datetime.now(UTC) + RETRY_DELAYS[attempts - 1],
        )
    session.flush()
    _settle(session, session.get(RecoveryJob, record.job_id))
