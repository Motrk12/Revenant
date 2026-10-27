"""The control unit: turns a detection into alerts, incidents and signed responses.

Decision by threat score (settings.alert_threshold / respond_threshold):
  below alert            -> log only (a detection row already exists)
  alert .. respond       -> raise an alert; mark the endpoint suspicious; no destructive action
  at/above respond       -> open an incident and respond

Responding, in order: terminate + quarantine the offending process, isolate the PC for a network
intrusion, delete identified malicious files, then start recovery for damaged files. Every step
is appended to the hash-chained audit log.

Whether each step is issued now or held for a human is **not** decided here: the control unit asks
services/policy.py per action, which holds the one mode/action table. In ``autonomous`` nothing
waits; in ``manual`` everything does; in ``semi_auto`` only irreversible deletion waits, so an
attack is stopped and the damage repaired with nobody present. Held actions are recorded as
``awaiting_approval`` and issue no command until the incident is approved from the dashboard.

Guardrails: critical Windows processes are never auto-terminated (quarantined/alerted instead); a
rate limit caps commands per endpoint per window; the alert band is a "suspicious but not confirmed"
state that raises monitoring instead of acting.
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from revenant_backend.config import Settings
from revenant_backend.models import Alert, Command, Detection, Endpoint, Incident, RecoveryJob
from revenant_backend.security.signing import CommandSigner
from revenant_backend.services import audit, policy
from revenant_backend.services import commands as command_service
from revenant_backend.services.runtime import Runtime

# Audit-only step kinds (not agent commands).
STEP_ALERT_CRITICAL = "skip_terminate_critical"
STEP_START_RECOVERY = "start_recovery"
STEP_OPERATOR_RESTORE = "operator_restore"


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


def _rate_budget(session: Session, settings: Settings, endpoint_id: int) -> int:
    """How many more commands may be issued to this endpoint within the rolling window."""
    since = datetime.now(UTC) - timedelta(seconds=settings.rate_limit_window_seconds)
    used = session.scalar(
        select(func.count(Command.id)).where(
            Command.endpoint_id == endpoint_id, Command.issued_at >= since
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
) -> ControlOutcome:
    """Apply the control-unit policy to one detection. `notify` is an optional callback(dict).

    `damaged_files` are the files to restore when they differ from `target_files` (the batch's own
    files, which are also what `delete` acts on); a behaviour detection judges 30 s of writes.
    `suspect_hashes` are vault versions the agent reported as high-entropy writes in that span.
    """
    level = decide(detection.score, settings)
    if level == "log":
        return ControlOutcome(level="log")

    session.add(Alert(detection_id=detection.id, severity=_severity(detection.score, settings)))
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
    mode = runtime.mode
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
    awaiting = [0]  # how many actions are held for a human

    def act(action_kind: str, command_kind: str | None, target: str, args: dict | None = None) -> None:
        """Record an audit action and, unless this mode holds it for a human, issue its command."""
        needs_approval = policy.requires_approval(mode, action_kind)
        entry = audit.append_action(
            session, incident_id=incident.id, kind=action_kind, target=target,
            autonomous=not needs_approval, detection_id=detection.id,
        )
        outcome.steps.append(action_kind)
        if command_kind is None:
            entry.result = "recorded"
            return
        if needs_approval:
            entry.result = "awaiting_approval"
            awaiting[0] += 1
            return
        if signer is None:
            entry.result = "no_signing_key"
            return
        if budget[0] <= 0:
            entry.result = "rate_limited"
            return
        command_service.issue_command(
            session, signer, endpoint_id=endpoint.id, kind=command_kind, target=target, args=args,
            action=entry,
        )
        budget[0] -= 1
        outcome.commands_issued += 1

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
            act("terminate", "terminate", f"pid:{pid}" if pid is not None else image, guard or None)
            act("quarantine", "quarantine", str(target_process.get("path") or image))

    # 2) network intrusion: block the offending source IP, then isolate the PC.
    if detection.model_kind == "network":
        if source_ip:
            act("block_ip", "block_ip", source_ip)
        act("isolate", "isolate", endpoint.hostname)

    # 3) delete identified malicious files (the dropper), if any.
    for path in target_files or []:
        act("delete", "delete", path)

    # 4) start recovery for damaged files, and (autonomous, vault available) drive the restores.
    #    The agent backs up every write, so the attacker's output is in the vault too, and newest:
    #    versions from before the incident's evidence window are preferred as clean.
    damaged = damaged_files if damaged_files is not None else (target_files or [])
    job = next(iter(incident.recovery_jobs), None)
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
    if not policy.requires_approval(mode, "restore") and vault is not None and pending:
        from revenant_backend.services import recovery  # local import avoids an import cycle

        recovery.run_recovery(
            session, signer, incident, vault,
            damaged_files=pending, endpoint_id=endpoint.id,
            evidence_from=incident.opened_at - window, suspect_hashes=suspect_hashes,
        )

    # Responding once anything was actually issued; still open while a human is the blocker.
    outcome.approval_required = awaiting[0] > 0
    if outcome.commands_issued > 0 or awaiting[0] == 0:
        incident.state = "responding"

    _notify(notify, {"type": "incident", "incident_id": incident.id, "endpoint_id": endpoint.id,
                     "state": incident.state, "steps": outcome.steps,
                     "commands_issued": outcome.commands_issued})
    return outcome


def approve_incident(
    session: Session,
    signer: CommandSigner | None,
    incident: Incident,
) -> int:
    """Issue the signed commands for an incident's pending destructive actions (manual mode)."""
    if signer is None:
        raise RuntimeError("no signing key available to approve destructive actions")
    endpoint_id = incident.endpoint_id
    issued = 0
    command_kinds = set(command_service.COMMAND_KINDS)
    for action in incident.actions:
        if action.result != "awaiting_approval" or action.kind not in command_kinds:
            continue
        action.autonomous = False
        command_service.issue_command(
            session, signer, endpoint_id=endpoint_id, kind=action.kind, target=action.target,
            action=action,
        )
        action.result = "pending"
        issued += 1
    incident.state = "responding"
    return issued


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
    paths, _ = recovery.changed_since(session, detection.endpoint_id, since)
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
        damaged_files=paths, attack_started_at=since, endpoint_id=detection.endpoint_id,
    )
    return incident, job
