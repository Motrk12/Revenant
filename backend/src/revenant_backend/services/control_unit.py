"""The control unit: turns a detection into alerts, incidents and signed responses.

Decision by threat score (settings.alert_threshold / respond_threshold):
  below alert            -> log only (a detection row already exists)
  alert .. respond       -> raise an alert; mark the endpoint suspicious; no destructive action
  at/above respond       -> open an incident and respond

A model's score alone does not open an incident: the caller says how far the detection may go
(`at_most`), by what else is known about it (services/corroboration.py).

Responding, in order: terminate + quarantine the offending process, isolate the PC for a network
intrusion, start recovery for damaged files, then delete what the attack left behind. Every step
is appended to the hash-chained audit log. The containment commands are committed before recovery
begins, so the order to stop an attacker never waits for a large restore to be prepared.

Whether each step is issued now or held for a human is **not** decided here: the control unit asks
services/policy.py per action, which holds the one mode/action table. In ``autonomous`` nothing
waits; in ``manual`` everything does; in ``semi_auto`` only irreversible deletion waits, so an
attack is stopped and the damage repaired with nobody present. Held actions are recorded as
``awaiting_approval`` and issue no command until the incident is approved from the dashboard.

Deleting must never lose data, in any mode. A file recovery has put back is not deleted
(``not_needed_restored``), and neither is the only copy of something: a damaged file with no clean
version, or a file under a new name whose original has not been restored (``kept_only_copy``).

Guardrails: critical Windows processes are never auto-terminated (alerted instead); an interpreter
such as python.exe is never quarantined, because a script attacker's program file is the interpreter
every other script needs (the process is still stopped); a rate limit caps commands per endpoint per
window; the alert band is a "suspicious but not confirmed" state that raises monitoring instead of
acting.
"""

import ntpath
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from revenant_backend.config import Settings
from revenant_backend.models import (
    Action,
    Alert,
    Command,
    Detection,
    Endpoint,
    FileVersion,
    Incident,
    RecoveryFile,
    RecoveryJob,
)
from revenant_backend.security.signing import CommandSigner
from revenant_backend.services import audit, encryption_rule, network_rule, policy
from revenant_backend.services import commands as command_service
from revenant_backend.services.runtime import Runtime

# Audit-only step kinds (not agent commands).
STEP_ALERT_CRITICAL = "skip_terminate_critical"
STEP_KEEP_SCRIPT_HOST = "skip_quarantine_interpreter"
STEP_START_RECOVERY = "start_recovery"
STEP_OPERATOR_RESTORE = "operator_restore"
STEP_RETRY_RECOVERY = "retry_recovery"

# Result of a held delete whose file recovery put back: there is nothing left to approve.
RESULT_NOT_NEEDED = "not_needed_restored"
# Result of a delete that would have destroyed the only copy of a file's content.
RESULT_ONLY_COPY = "kept_only_copy"
# Deletes that were decided against: nothing was issued and nothing waits for a human.
RESULTS_WITHDRAWN = frozenset({RESULT_NOT_NEEDED, RESULT_ONLY_COPY})

LEVELS = ("log", "alert", "respond")
# The agent reports the same half minute of writes again every few seconds. One alert says it.
ALERT_AGAIN_AFTER = timedelta(minutes=5)


@dataclass
class ControlOutcome:
    level: str  # "log" | "alert" | "respond"
    incident_id: int | None = None
    steps: list[str] = field(default_factory=list)  # action kinds recorded, in order
    commands_issued: int = 0
    approval_required: bool = False


def decide(score: float, settings: Settings) -> str:
    if score >= settings.respond_threshold:
        return "respond"
    if score >= settings.alert_threshold:
        return "alert"
    return "log"


def _severity(score: float, settings: Settings) -> str:
    if score >= settings.respond_threshold:
        return "critical"
    if score >= settings.alert_threshold:
        return "high"
    return "low"


def _alerted_lately(session: Session, detection: Detection) -> bool:
    return session.scalar(
        select(Alert.id)
        .join(Detection, Detection.id == Alert.detection_id)
        .where(
            Detection.endpoint_id == detection.endpoint_id,
            Detection.model_kind == detection.model_kind,
            Detection.verdict == detection.verdict,
            Alert.created_at >= datetime.now(UTC) - ALERT_AGAIN_AFTER,
        )
        .limit(1)
    ) is not None


def _is_script_host(program: str, image: str, settings: Settings) -> bool:
    """Whether the offending process runs an interpreter (python.exe, powershell.exe, ...), by
    the program file's name or the image name. The path is a Windows one, whatever the server's OS.
    """
    return (
        ntpath.basename(program).lower() in settings.script_hosts
        or image.lower() in settings.script_hosts
    )


def _rate_budget(session: Session, settings: Settings, endpoint_id: int) -> int:
    """How many more commands may be issued to this endpoint within the rolling window.

    Restores are not limited and do not count: repairing a large attack must not use up the budget
    that stopping a second one needs.
    """
    since = datetime.now(UTC) - timedelta(seconds=settings.rate_limit_window_seconds)
    used = session.scalar(
        select(func.count(Command.id)).where(
            Command.endpoint_id == endpoint_id, Command.issued_at >= since,
            Command.kind != "restore",
        )
    )
    return max(0, settings.rate_limit_max_commands - int(used or 0))


def _recent_incident(session: Session, endpoint_id: int, *, since: datetime) -> Incident | None:
    """The endpoint's newest unresolved incident opened at or after `since`, if any."""
    return session.scalar(
        select(Incident)
        .where(
            Incident.endpoint_id == endpoint_id,
            Incident.opened_at >= since,
            Incident.state != "resolved",
        )
        .order_by(Incident.opened_at.desc())
        .limit(1)
    )


def _put_back(session: Session, incident: Incident) -> set[str]:
    """Files a restore was issued for on this PC since the incident opened, lower-cased because
    Windows paths ignore case. Any incident's restore counts: an operator's opens its own."""
    session.flush()  # sessions here do not autoflush
    paths = session.scalars(
        select(RecoveryFile.path)
        .join(Command, Command.id == RecoveryFile.command_id)
        .where(
            Command.endpoint_id == incident.endpoint_id,
            Command.issued_at >= incident.opened_at,
        )
    )
    return {path.lower() for path in paths}


class _Deletions:
    """Decides, per file, whether deleting it could lose data. Built after recovery was planned.

    While a human still has to approve the recovery itself (`recovery_held`), what can be restored
    is not known yet: the deletes are held as well and decided when the incident is approved.
    """

    def __init__(
        self, session: Session, incident: Incident, origins: dict[str, str],
        *, recovery_held: bool = False,
    ):
        self._recovery_held = recovery_held
        self.put_back = _put_back(session, incident)
        self._origins = {new.lower(): old.lower() for new, old in origins.items()}
        self._lost = {
            path.lower()
            for path in session.scalars(
                select(RecoveryFile.path)
                .join(RecoveryJob, RecoveryJob.id == RecoveryFile.job_id)
                .where(
                    RecoveryJob.incident_id == incident.id,
                    # Waiting: nobody knows yet whether the vault has a clean version.
                    RecoveryFile.status.in_(("no_clean_version", "failed", "waiting")),
                )
            )
        }

    def was_renamed(self, path: str) -> bool:
        return path.lower() in self._origins

    def reason_to_keep(self, path: str) -> str | None:
        path = path.lower()
        if path in self.put_back:
            return RESULT_NOT_NEEDED
        if self._recovery_held:
            return None
        origin = self._origins.get(path)
        if origin is None and encryption_rule.origin_by_name(path) in self.put_back:
            return None  # an agent that does not report renames: "a.docx.locked" beside "a.docx"
        if origin is not None:
            return None if origin in self.put_back else RESULT_ONLY_COPY
        return RESULT_ONLY_COPY if path in self._lost else None


def _origins(session: Session, incident: Incident, window: timedelta) -> dict[str, str]:
    from revenant_backend.services import recovery  # local import avoids an import cycle

    return recovery.origins_since(session, incident.endpoint_id, incident.opened_at - window)


def _attackers_output(
    session: Session, endpoint_id: int, paths: list[str], deletions: _Deletions
) -> list[str]:
    """The paths that may be something the attacker left behind. A file whose newest backed-up
    content looks ordinary or is of a known format is not, whatever raised the alarm; and neither is
    one that was only given this name, as long as nobody has seen what it holds."""
    from revenant_backend.services.recovery import looks_encrypted  # avoids an import cycle

    suspicious: dict[str, bool] = {}
    for at in range(0, len(paths), 500):
        for path, ratio, kind in session.execute(
            select(FileVersion.path, FileVersion.high_entropy_ratio, FileVersion.format)
            .where(
                FileVersion.endpoint_id == endpoint_id,
                FileVersion.path.in_(paths[at:at + 500]),
            )
            .order_by(FileVersion.id)
        ):
            suspicious[path] = ratio is None or looks_encrypted(ratio, kind)
    return [
        p for p in paths
        if (suspicious[p] if p in suspicious else not deletions.was_renamed(p))
    ]


def _withdraw_needless_deletes(
    session: Session, incident: Incident, deletions: _Deletions
) -> None:
    """Withdraw the incident's held deletes that would lose data. The agent runs commands in order,
    so a delete released after a restore would destroy the repaired file."""
    held = session.scalars(
        select(Action).where(
            Action.incident_id == incident.id,
            Action.kind == "delete",
            Action.result == "awaiting_approval",
        )
    )
    for action in held:
        action.result = deletions.reason_to_keep(action.target) or action.result
    session.flush()  # sessions here do not autoflush, and the caller queries what is still held


def handle_detection(
    session: Session,
    runtime: Runtime,
    signer: CommandSigner | None,
    settings: Settings,
    endpoint: Endpoint,
    detection: Detection,
    *,
    target_process: dict | None = None,
    target_files: list[str] | None = None,
    source_ip: str | None = None,
    vault=None,
    notify=None,
    damaged_files: list[str] | None = None,
    suspect_hashes: frozenset[str] = frozenset(),
    quarantine_files: list[str] | None = None,
    recover: bool = True,
    at_most: str = "respond",
) -> ControlOutcome:
    """Apply the control-unit policy to one detection. `notify` is an optional callback(dict).

    `damaged_files` are the files to restore when they differ from `target_files` (the batch's own
    files, which are also what `delete` acts on); a behaviour detection judges 30 s of writes.
    `suspect_hashes` are vault versions the agent reported as high-entropy writes in that span.
    `quarantine_files` are files to move aside (a static verdict names the file itself), and
    `recover=False` skips recovery for a detection that damaged nothing. `at_most` is the level that
    what else is known about the detection allows, however sure the model is.
    """
    level = min(decide(detection.score, settings), at_most, key=LEVELS.index)
    if level == "log" or (level == "alert" and _alerted_lately(session, detection)):
        return ControlOutcome(level=level)

    severity = "high" if level == "alert" else _severity(detection.score, settings)
    session.add(Alert(detection_id=detection.id, severity=severity))
    session.flush()

    if level == "alert":
        # Suspicious but not confirmed: raise monitoring, do not act.
        if endpoint.status not in ("infected", "quarantined"):
            endpoint.status = "suspicious"
        _notify(notify, {"type": "alert", "endpoint_id": endpoint.id,
                         "verdict": detection.verdict, "score": detection.score})
        return ControlOutcome(level="alert")

    # ---- respond ----
    endpoint.status = "infected"
    mode = runtime.load_mode(session)
    window = timedelta(seconds=settings.evidence_window_seconds)
    # One attack, one incident. The agent re-sends the last 30 s every batch, so an attack is
    # detected several times in a row. Containment still runs for each detection; only the first
    # incident's window decides which vault versions are clean, so later ones join it.
    incident = _recent_incident(session, endpoint.id, since=datetime.now(UTC) - window)
    joined = incident is not None
    if incident is None:
        incident = Incident(
            endpoint_id=endpoint.id,
            severity=_severity(detection.score, settings),
            state="open",  # settled below, once we know what was issued and what is waiting
            title=f"{detection.verdict} on {endpoint.hostname}",
        )
        session.add(incident)
        session.flush()

    outcome = ControlOutcome(level="respond", incident_id=incident.id)
    budget = [_rate_budget(session, settings, endpoint.id)]
    # The same attack is detected several times, by the rule and the model in one batch and again in
    # later ones. An order still under way, or already waiting for a human, is not given twice.
    # "The same" includes the process's name and start time: Windows reuses PIDs, and an order for
    # the program that has the number now must not be mistaken for one already carried out.
    under_way: set[tuple] = set()
    moved_aside: set[str] = set()  # programs the agent has already quarantined
    for kind, target, result, args in session.execute(
        select(Action.kind, Action.target, Action.result, Action.args)
        .where(Action.incident_id == incident.id)
    ):
        if result in ("pending", "awaiting_approval") or (kind == "terminate" and result == "ok"):
            under_way.add((kind, target.lower(), *sorted((args or {}).items())))
        elif kind == "quarantine" and result == "ok":
            moved_aside.add(target.lower())

    def act(
        action_kind: str, command_kind: str | None, target: str, args: dict | None = None
    ) -> bool:
        """Record an audit action and, unless this mode holds it for a human, issue its command.
        False when this very order was already given."""
        order = (action_kind, target.lower(), *sorted((args or {}).items()))
        if command_kind is not None and order in under_way:
            return False
        needs_approval = policy.requires_approval(mode, action_kind)
        entry = audit.append_action(
            session, incident_id=incident.id, kind=action_kind, target=target,
            autonomous=not needs_approval, detection_id=detection.id,
        )
        entry.args = args  # a person may release the order later; it must still name the program
        outcome.steps.append(action_kind)
        if command_kind is None:
            entry.result = "recorded"
            return True
        if needs_approval:
            entry.result = "awaiting_approval"
            return True
        if signer is None:
            entry.result = "no_signing_key"
            return True
        # Cleaning up must not use the last commands: the order to stop the attacker may follow.
        reserved = settings.rate_limit_max_commands // 5 if action_kind == "delete" else 0
        if budget[0] <= reserved:
            entry.result = "rate_limited"
            return True
        command_service.issue_command(
            session, signer, endpoint_id=endpoint.id, kind=command_kind, target=target, args=args,
            action=entry,
        )
        budget[0] -= 1
        outcome.commands_issued += 1
        return True

    # 1) offending process: terminate + quarantine, unless it is a critical system process.
    if target_process:
        image = str(target_process.get("image", ""))
        pid = target_process.get("pid")
        if image.lower() in settings.critical_processes:
            act(STEP_ALERT_CRITICAL, None, image)  # never auto-kill a critical process
        else:
            # Signed with the command, so the agent can refuse to kill a PID that now belongs to
            # another program (Windows reuses PIDs).
            guard = {k: target_process[k] for k in ("image", "started_at") if target_process.get(k)}
            program = str(target_process.get("path") or image)
            first = act(
                "terminate", "terminate", f"pid:{pid}" if pid is not None else image, guard or None
            )
            if _is_script_host(program, image, settings):
                # The attacker is a script: stopping it is enough. Its "program" is the shared
                # interpreter, which every other script on the PC needs.
                if first:
                    act(STEP_KEEP_SCRIPT_HOST, None, program)
            elif first or program.lower() not in moved_aside:
                act("quarantine", "quarantine", program)

    # 1b) a file judged malicious in itself (static model): move it aside. Reversible, so it is not
    #     held in semi_auto the way deleting it would be.
    for path in quarantine_files or []:
        act("quarantine", "quarantine", path)

    # 2) network intrusion, from the network model or the rule that tells a DoS from a port scan:
    #    block the offending source IP, then isolate the PC.
    if detection.model_kind in ("network", network_rule.MODEL_KIND):
        if source_ip:
            act("block_ip", "block_ip", source_ip)
        act("isolate", "isolate", endpoint.hostname)

    # 3) start recovery for damaged files, and (mode permitting, vault available) drive restores.
    #    The agent backs up every write, so the attacker's output is in the vault too, and newest:
    #    versions from before the incident's evidence window are preferred as clean.
    if recover:
        if outcome.commands_issued:
            session.commit()  # the stop order goes out now, not after the last restore is prepared
        _start_recovery(
            session, signer, incident, vault, act, mode, joined=joined,
            damaged=damaged_files if damaged_files is not None else (target_files or []),
            evidence_from=incident.opened_at - window, suspect_hashes=suspect_hashes,
        )

    # 4) delete what the attack left behind (the encrypted copies, a dropped file), now that it is
    #    known which files are back. A repeat detection names the same files again, and the agent
    #    reports its own restores as changes: what is already settled is not recorded twice.
    if target_files:
        deletions = _Deletions(
            session, incident, _origins(session, incident, window),
            recovery_held=policy.requires_approval(mode, "restore"),
        )
        decided = {
            target.lower()
            for target in session.scalars(
                select(Action.target).where(
                    Action.incident_id == incident.id, Action.kind == "delete"
                )
            )
        }
        for path in _attackers_output(session, endpoint.id, target_files, deletions):
            reason = deletions.reason_to_keep(path)
            if reason is None:
                act("delete", "delete", path)
            elif path.lower() not in decided:
                audit.append_action(
                    session, incident_id=incident.id, kind="delete", target=path,
                    autonomous=not policy.requires_approval(mode, "delete"),
                    detection_id=detection.id, result=reason,
                )
                outcome.steps.append("delete")
        _withdraw_needless_deletes(session, incident, deletions)

    # Responding once anything was actually issued; still open while a human is the blocker.
    session.flush()
    outcome.approval_required = session.scalar(
        select(Action.id)
        .where(Action.incident_id == incident.id, Action.result == "awaiting_approval")
        .limit(1)
    ) is not None
    if outcome.commands_issued > 0 or not outcome.approval_required:
        incident.state = "responding"

    _notify(notify, {"type": "incident", "incident_id": incident.id, "endpoint_id": endpoint.id,
                     "state": incident.state, "steps": outcome.steps,
                     "commands_issued": outcome.commands_issued})
    return outcome


def _start_recovery(
    session: Session, signer, incident: Incident, vault, act, mode, *, joined: bool,
    damaged: list[str], evidence_from: datetime, suspect_hashes: frozenset[str],
) -> None:
    """Step 4 of a response: plan recovery for damaged files and, when the mode allows restoring
    and a vault is configured, drive the restores now."""
    job = next(iter(incident.recovery_jobs), None)
    if job is None and not damaged:
        return  # a port scan damages nothing: there is no recovery to show
    if job is None:
        job = RecoveryJob(status="pending", total_files=len(damaged))
        incident.recovery_jobs.append(job)
        session.flush()
        pending = damaged
    else:  # joined: only what this detection newly found damaged
        planned = {f.path for f in job.files}
        pending = [p for p in damaged if p not in planned]
    if pending or not joined:
        act(STEP_START_RECOVERY, None, f"{len(pending)} file(s)")
    if policy.requires_approval(mode, "restore"):
        # Listed, so approving the incident knows which files to put back.
        job.files.extend(RecoveryFile(path=path, status="pending") for path in pending)
        job.total_files = len(job.files)
        session.flush()
    elif vault is not None and signer is not None and pending:
        from revenant_backend.services import recovery  # local import avoids an import cycle

        recovery.run_recovery(
            session, signer, incident, vault, damaged_files=pending,
            evidence_from=evidence_from, suspect_hashes=suspect_hashes,
        )


def approve_incident(
    session: Session,
    signer: CommandSigner | None,
    incident: Incident,
    *,
    vault=None,
    window_seconds: float = 35.0,
) -> int:
    """Issue the signed commands for the actions an incident still holds for a human, in the order
    an automatic response uses: contain, put the files back, then delete.

    A held delete is withdrawn instead of issued when it would lose data (see ``_Deletions``).
    Returns how many held actions were issued; the restores are counted by the recovery job.
    """
    if signer is None:
        raise RuntimeError("no signing key available to approve destructive actions")
    window = timedelta(seconds=window_seconds)
    issued = 0

    def release(*, deletes: bool) -> None:
        nonlocal issued
        held = session.scalars(
            select(Action)
            .where(Action.incident_id == incident.id, Action.result == "awaiting_approval")
            .order_by(Action.id)
        ).all()
        for action in held:
            if (action.kind == "delete") != deletes:
                continue
            action.autonomous = False
            command_service.issue_command(
                session, signer, endpoint_id=incident.endpoint_id, kind=action.kind,
                target=action.target, args=action.args, action=action,
            )
            action.result = "pending"
            issued += 1

    # The decision itself is part of the record: the released orders keep their own entries.
    audit.append_action(
        session, incident_id=incident.id, kind="approve", target=f"incident {incident.id}",
        autonomous=False, result="ok",
    )
    release(deletes=False)
    if vault is not None:
        _release_recovery(session, signer, incident, vault, window)
    _withdraw_needless_deletes(
        session, incident, _Deletions(session, incident, _origins(session, incident, window))
    )
    release(deletes=True)
    incident.state = "responding"
    return issued


def _release_recovery(
    session: Session, signer: CommandSigner, incident: Incident, vault, window: timedelta
) -> None:
    """Start the recovery a mode held for approval. Files an operator already put back are left as
    they are: they may have been edited since."""
    job = next(iter(incident.recovery_jobs), None)
    listed = [f for f in job.files if f.status == "pending"] if job is not None else []
    if not listed:
        return
    from revenant_backend.services import recovery  # local import avoids an import cycle

    put_back = _put_back(session, incident)
    for record in listed:
        if record.path.lower() in put_back:
            job.files.remove(record)
            session.delete(record)
    since = incident.opened_at - window
    _, suspect = recovery.changed_since(session, incident.endpoint_id, since)
    recovery.run_recovery(
        session, signer, incident, vault,
        damaged_files=[f.path for f in job.files if f.status == "pending"],
        evidence_from=since, suspect_hashes=suspect,
    )


def _notify(notify, message: dict) -> None:
    if notify is not None:
        notify(message)


def restore_from_detection(
    session: Session,
    signer: CommandSigner | None,
    settings: Settings,
    vault,
    detection: Detection,
) -> tuple[Incident, RecoveryJob]:
    """An operator rolls back what the endpoint wrote from this detection's evidence window on.

    Every file the agent backed up since then is restored to its newest version from before the
    window; a file created inside it has no such version and is left alone. The operator's request
    is the approval, and restoring a verified clean version is reversible, so this runs in every
    mode. It opens its own incident, so the restore is audited and verified like any other.
    """
    if signer is None:
        raise RuntimeError("no signing key available to issue restore commands")
    from revenant_backend.services import recovery  # local import avoids an import cycle

    endpoint = session.get(Endpoint, detection.endpoint_id)
    since = detection.ts - timedelta(seconds=settings.evidence_window_seconds)
    paths, suspect = recovery.changed_since(session, detection.endpoint_id, since)
    incident = Incident(
        endpoint_id=detection.endpoint_id,
        severity=_severity(detection.score, settings),
        state="responding",
        title=f"operator restore on {endpoint.hostname if endpoint else detection.endpoint_id}",
    )
    session.add(incident)
    session.flush()
    audit.append_action(
        session, incident_id=incident.id, kind=STEP_OPERATOR_RESTORE,
        target=f"{len(paths)} file(s) written since {since:%Y-%m-%d %H:%M:%S} UTC",
        autonomous=False, detection_id=detection.id, result="recorded",
    )
    job = recovery.run_recovery(
        session, signer, incident, vault,
        damaged_files=paths, attack_started_at=since, suspect_hashes=suspect,
    )
    return incident, job


def retry_recovery(
    session: Session, signer: CommandSigner | None, vault, job: RecoveryJob
) -> int:
    """An operator asks for another try of the files of a recovery that are not back. Returns how
    many there were. Raises ValueError when this recovery cannot be repeated."""
    if signer is None:
        raise RuntimeError("no signing key available to issue restore commands")
    from revenant_backend.services import recovery  # local import avoids an import cycle

    count = recovery.retry(session, signer, vault, job)
    if count:
        audit.append_action(
            session, incident_id=job.incident_id, kind=STEP_RETRY_RECOVERY,
            target=f"{count} file(s)", autonomous=False, result="recorded",
        )
    return count
