"""Operational metrics for the evaluation chapter (P9).

``ml/evaluate.py`` answers "how good are the models?" from held-out test sets. This module answers
the other half — "how well does the *system* behave?" — from what the backend actually recorded:
how fast it contained a threat, how much it did without a human, whether recovery really restored
the files, and whether the audit log is still intact.

Everything here is derived from rows the control unit and recovery orchestrator wrote during real
runs, so the numbers are measurements rather than claims. Timestamps are normalised to UTC first:
PostgreSQL returns timezone-aware values and SQLite (used in tests) returns naive ones, and
subtracting one from the other would otherwise raise.
"""

from datetime import UTC, datetime

from sqlalchemy import case, func, literal_column, null, select
from sqlalchemy.orm import Session, load_only

from revenant_backend.models import (
    Action,
    Alert,
    Command,
    Detection,
    Endpoint,
    Incident,
    RecoveryFile,
    RecoveryJob,
)
from revenant_backend.services import audit
from revenant_backend.services.commands import COMMAND_KINDS
from revenant_backend.services.control_unit import RESULTS_WITHDRAWN


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _seconds(start: datetime | None, end: datetime | None) -> float | None:
    start, end = _as_utc(start), _as_utc(end)
    if start is None or end is None:
        return None
    delta = (end - start).total_seconds()
    return delta if delta >= 0 else None  # clock skew or out-of-order rows: report nothing


def _summarise(samples: list[float]) -> dict:
    """count/mean/min/median/p95/max for a latency series, in seconds."""
    if not samples:
        return {"count": 0, "mean": None, "min": None, "median": None, "p95": None, "max": None}
    ordered = sorted(samples)

    def quantile(q: float) -> float:
        if len(ordered) == 1:
            return ordered[0]
        pos = q * (len(ordered) - 1)
        low = int(pos)
        high = min(low + 1, len(ordered) - 1)
        return ordered[low] + (ordered[high] - ordered[low]) * (pos - low)

    return {
        "count": len(ordered),
        "mean": sum(ordered) / len(ordered),
        "min": ordered[0],
        "median": quantile(0.5),
        "p95": quantile(0.95),
        "max": ordered[-1],
    }


# Written into the statement: to PostgreSQL two parameters with the same value are not the same.
BENIGN = literal_column("'benign'")


def _counts(session: Session, column) -> dict[str, int]:
    rows = session.execute(select(column, func.count()).group_by(column)).all()
    return {str(value): int(count) for value, count in rows}


def detection_metrics(session: Session) -> dict:
    """What was detected, and which ATT&CK techniques were actually exercised."""
    scores = [row[0] for row in session.execute(select(Detection.score)).all()]
    # What a detection came to in the end: a dismissed one was no attack.
    dismissed = Detection.dismissed.is_(True)
    return {
        "total": len(scores),
        "by_verdict": _counts(session, case((dismissed, BENIGN), else_=Detection.verdict)),
        "by_model_kind": _counts(session, Detection.model_kind),
        "by_technique": _counts(session, case((dismissed, null()), else_=Detection.technique)),
        "score": _summarise(scores),
        "alerts_raised": int(session.scalar(select(func.count(Alert.id))) or 0),
    }


def response_metrics(session: Session) -> dict:
    """What the control unit did, and how much of it needed a human.

    ``autonomy_rate`` is the share of command-bearing actions that were issued without approval. It
    is the number to quote for "autonomous response", so it deliberately ignores audit-only steps
    (``start_recovery``, ``skip_terminate_critical``), which are records rather than actions, and
    deletes withdrawn because they would have lost data: no command was issued or waited for.
    """
    command_kinds = set(COMMAND_KINDS)
    actions = list(session.scalars(select(Action)))
    acting = [a for a in actions if a.kind in command_kinds and a.result not in RESULTS_WITHDRAWN]
    issued_without_approval = [a for a in acting if a.autonomous]

    return {
        "actions_total": len(actions),
        "actions_with_a_command": len(acting),
        "by_kind": _counts(session, Action.kind),
        "by_result": _counts(session, Action.result),
        "issued_without_approval": len(issued_without_approval),
        "awaiting_approval": sum(1 for a in acting if a.result == "awaiting_approval"),
        "autonomy_rate": (len(issued_without_approval) / len(acting)) if acting else None,
        "guardrail_blocks": {
            "critical_process_skipped": sum(
                1 for a in actions if a.kind == "skip_terminate_critical"
            ),
            "rate_limited": sum(1 for a in actions if a.result == "rate_limited"),
        },
    }


def latency_metrics(session: Session) -> dict:
    """The timing numbers the report needs, each measured between two recorded timestamps.

    - ``detection_to_command``: how long the management server took to decide and sign a response.
    - ``command_to_delivery``: how long until the agent collected it (includes its poll interval).
    - ``command_to_ack``: the full round trip, decision to the endpoint confirming it acted.
    - ``incident_to_last_restore_ack``: how long until the last damaged file was back.
    """
    # Only the times: a restore's signed payload holds a whole file.
    commands = list(session.scalars(select(Command).options(load_only(
        Command.id, Command.action_id, Command.issued_at, Command.delivered_at, Command.acked_at
    ))))
    actions = {a.id: a for a in session.scalars(select(Action))}
    detections = {d.id: d for d in session.scalars(select(Detection))}

    decide: list[float] = []
    deliver: list[float] = []
    ack: list[float] = []
    for command in commands:
        action = actions.get(command.action_id) if command.action_id else None
        detection = detections.get(action.detection_id) if action and action.detection_id else None
        if detection is not None:
            value = _seconds(detection.ts, command.issued_at)
            if value is not None:
                decide.append(value)
        for series, end in ((deliver, command.delivered_at), (ack, command.acked_at)):
            value = _seconds(command.issued_at, end)
            if value is not None:
                series.append(value)

    commands_by_id = {c.id: c for c in commands}
    restore_by_incident: dict[int, list[datetime]] = {}
    for record in session.scalars(select(RecoveryFile)):
        command = commands_by_id.get(record.command_id) if record.command_id else None
        job = session.get(RecoveryJob, record.job_id)
        if command is not None and command.acked_at is not None and job is not None:
            restore_by_incident.setdefault(job.incident_id, []).append(command.acked_at)

    restore: list[float] = []
    for incident_id, acked in restore_by_incident.items():
        incident = session.get(Incident, incident_id)
        if incident is None:
            continue
        value = _seconds(incident.opened_at, max(acked))
        if value is not None:
            restore.append(value)

    return {
        "detection_to_command_seconds": _summarise(decide),
        "command_to_delivery_seconds": _summarise(deliver),
        "command_to_ack_seconds": _summarise(ack),
        "incident_to_last_restore_ack_seconds": _summarise(restore),
    }


def recovery_metrics(session: Session) -> dict:
    """Did self-healing actually heal? ``files_restored`` only counts hash-verified restores."""
    files = list(session.scalars(select(RecoveryFile)))
    restored = sum(1 for f in files if f.status == "restored")
    verified = sum(
        1 for f in files
        if f.status == "restored" and f.restored_sha256 and f.restored_sha256 == f.clean_sha256
    )
    return {
        "jobs_total": int(session.scalar(select(func.count(RecoveryJob.id))) or 0),
        "jobs_by_status": _counts(session, RecoveryJob.status),
        "files_total": len(files),
        "files_restored": restored,
        "files_hash_verified": verified,
        "files_by_status": _counts(session, RecoveryFile.status),
        "restore_success_rate": (restored / len(files)) if files else None,
        "no_clean_version": sum(1 for f in files if f.status == "no_clean_version"),
        "hash_mismatch": sum(1 for f in files if f.status == "hash_mismatch"),
    }


def integrity_metrics(session: Session) -> dict:
    """The audit log's own guarantee: the hash chain either verifies or it does not."""
    actions = int(session.scalar(select(func.count(Action.id))) or 0)
    return {
        "audit_chain_verified": audit.verify_chain(session),
        "audit_entries": actions,
        "chained_entries": int(
            session.scalar(select(func.count(Action.id)).where(Action.entry_hash.is_not(None))) or 0
        ),
    }


def operational_report(session: Session) -> dict:
    """Every operational number in one document, for the report and the dashboard."""
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "endpoints": {
            "total": int(session.scalar(select(func.count(Endpoint.id))) or 0),
            "by_status": _counts(session, case(
                (Endpoint.disconnected_at.is_not(None), "disconnected"), else_=Endpoint.status
            )),
        },
        "incidents": {
            "total": int(session.scalar(select(func.count(Incident.id))) or 0),
            "by_state": _counts(session, Incident.state),
            "by_severity": _counts(session, Incident.severity),
        },
        "detections": detection_metrics(session),
        "response": response_metrics(session),
        "latency": latency_metrics(session),
        "recovery": recovery_metrics(session),
        "integrity": integrity_metrics(session),
    }
