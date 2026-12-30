"""Closing incidents that are dealt with.

An incident stays open until a person says it is over; the server cannot know that. The person can
also say that it was a false alarm. Then what was noticed is no longer counted as an attack.
"""

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from revenant_backend.models import (
    Action,
    Alert,
    Detection,
    Endpoint,
    Incident,
    RecoveryFile,
    RecoveryJob,
)
from revenant_backend.services import audit, endpoint_status, recovery

# A step that waited for a person who decided against it.
DECLINED = "declined"
# Stands in the log entry of an incident that was closed as one.
FALSE_ALARM = "a false alarm"
# The same finding again within this time still belongs to the incident.
PAUSE = timedelta(minutes=5)


def close_incident(
    session: Session, incident: Incident, now: datetime, *, decline_waiting: bool = False,
    false_alarm: bool = False,
) -> str | None:
    """Close it and return None, or leave it as it is and say why it cannot be closed yet.

    What still waits for a person's decision holds it open, unless that decision is no
    (`decline_waiting`, and always for a false alarm). Files that are being put back hold it open in
    any case.
    """
    if incident.state == "resolved":
        return None
    if restoring := _files(session, incident, "waiting", "restoring"):
        return f"files still being restored: {restoring}"
    held = session.scalars(
        select(Action).where(
            Action.incident_id == incident.id, Action.result == "awaiting_approval")
    ).all()
    files = _files(session, incident, "pending")
    if held or files:
        if not (decline_waiting or false_alarm):
            return f"waiting for your decision: {len(held)} steps, {files} files to restore"
        _decline(session, incident, held, "the incident was closed without restoring it")
    noticed = _noticed(session, incident)
    said = f", {FALSE_ALARM}" if false_alarm else ""
    declined = f", {len(held)} waiting steps declined" if held else ""
    audit.append_action(
        session, incident_id=incident.id, kind="close_incident",
        target=f"incident {incident.id}{said}{declined}", autonomous=False, result="ok",
    )
    incident.state = "resolved"
    incident.resolved_at = now
    for at in range(0, len(noticed), 500):
        some = noticed[at:at + 500]
        session.execute(
            update(Alert).where(Alert.detection_id.in_(some)).values(acknowledged=True)
            .execution_options(synchronize_session=False))
        if false_alarm:
            session.execute(
                update(Detection).where(Detection.id.in_(some)).values(dismissed=True)
                .execution_options(synchronize_session=False))
    endpoint = session.get(Endpoint, incident.endpoint_id)
    if endpoint is not None:
        endpoint_status.refresh(session, endpoint, now)
    return None


def decline_waiting(session: Session, incident: Incident) -> int:
    """A person decided against what the incident is waiting with. Nothing of it is carried out, and
    the incident stays as it is. Returns how many steps and files that were."""
    held = session.scalars(
        select(Action).where(
            Action.incident_id == incident.id, Action.result == "awaiting_approval")
    ).all()
    files = _files(session, incident, "pending")
    if not held and not files:
        return 0
    _decline(session, incident, held, "a person decided not to restore it")
    audit.append_action(
        session, incident_id=incident.id, kind="decline",
        target=f"incident {incident.id}, {len(held)} waiting steps", autonomous=False, result="ok",
    )
    return len(held) + files


def _decline(session: Session, incident: Incident, held: list[Action], reason: str) -> None:
    for action in held:
        action.result = DECLINED
    for job in incident.recovery_jobs:
        recovery.give_up(session, job, reason)


def _files(session: Session, incident: Incident, *states: str) -> int:
    return session.scalar(
        select(func.count(RecoveryFile.id))
        .join(RecoveryJob, RecoveryJob.id == RecoveryFile.job_id)
        .where(RecoveryJob.incident_id == incident.id, RecoveryFile.status.in_(states))
    ) or 0


def _noticed(session: Session, incident: Incident) -> list[int]:
    """The detections this incident is about: those a step was taken for, and the same finding on
    the same PC that followed, without a pause, until the next incident. A step is recorded only
    when it is a new one, so most repetitions are linked to nothing."""
    linked = select(Action.detection_id).where(Action.detection_id.is_not(None))
    mine = dict(session.execute(
        select(Detection.id, Detection.verdict)
        .where(Detection.id.in_(linked.where(Action.incident_id == incident.id)))
    ).all())
    following = (
        select(Detection.id, Detection.ts)
        .where(
            Detection.endpoint_id == incident.endpoint_id, Detection.ts >= incident.opened_at,
            Detection.verdict.in_(set(mine.values())),
            Detection.id.not_in(linked.where(Action.incident_id != incident.id)),
        )
        .order_by(Detection.ts, Detection.id)
    )
    until = session.scalar(
        select(func.min(Incident.opened_at))
        .where(Incident.endpoint_id == incident.endpoint_id, Incident.id > incident.id)
    )
    if until is not None:
        following = following.where(Detection.ts < until)
    ids, last = set(mine), _utc(incident.opened_at)
    for detection_id, ts in session.execute(following):
        if _utc(ts) - last > PAUSE:
            break
        ids.add(detection_id)
        last = _utc(ts)
    return sorted(ids)


def _utc(ts: datetime) -> datetime:
    """SQLite hands back naive datetimes; everything is stored in UTC."""
    return ts if ts.tzinfo is not None else ts.replace(tzinfo=UTC)
