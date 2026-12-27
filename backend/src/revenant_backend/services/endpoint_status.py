"""A PC's status, worked out in one place from what is known about it.

An open incident makes it infected. Without one, a PC that was cut off from the network is
quarantined, and one that raised an alert lately is suspicious. Otherwise it is healthy. So it
returns to healthy by itself once its last incident is closed.
"""

from datetime import UTC, datetime, timedelta

from sqlalchemy import exists, func, select
from sqlalchemy.orm import Session

from revenant_backend.models import Action, Alert, Detection, Endpoint, Incident

# An alert that nothing followed for this long says nothing about the PC any more.
SUSPICIOUS_FOR = timedelta(hours=24)
# Opened by an operator to restore files, which says nothing about the PC either
# (control_unit.STEP_OPERATOR_RESTORE).
OPERATOR_RESTORE = "operator_restore"


def of(session: Session, endpoint: Endpoint, now: datetime | None = None) -> str:
    session.flush()  # sessions here do not autoflush
    by_operator = exists().where(
        Action.incident_id == Incident.id, Action.kind == OPERATOR_RESTORE
    )
    if session.scalar(
        select(Incident.id)
        .where(Incident.endpoint_id == endpoint.id, Incident.state != "resolved", ~by_operator)
        .limit(1)
    ) is not None:
        return "infected"
    # Nothing in the console ends an isolation yet, so one that was carried out still holds.
    if session.scalar(
        select(Action.id).join(Incident, Incident.id == Action.incident_id)
        .where(
            Incident.endpoint_id == endpoint.id, Action.kind == "isolate", Action.result == "ok")
        .limit(1)
    ) is not None:
        return "quarantined"
    # What was looked at when the last incident was closed does not count any more.
    since = (now or datetime.now(UTC)) - SUSPICIOUS_FOR
    closed = session.scalar(
        select(func.max(Incident.resolved_at)).where(Incident.endpoint_id == endpoint.id)
    )
    alerts = select(Alert.id).join(Detection, Detection.id == Alert.detection_id).where(
        Detection.endpoint_id == endpoint.id, Detection.dismissed.is_(False),
        Alert.created_at >= since,
    )
    if closed is not None:
        alerts = alerts.where(Alert.created_at > closed)
    return "healthy" if session.scalar(alerts.limit(1)) is None else "suspicious"


def refresh(session: Session, endpoint: Endpoint, now: datetime | None = None) -> None:
    endpoint.status = of(session, endpoint, now)


def refresh_all(session: Session, now: datetime | None = None) -> None:
    """Called regularly: time alone ends a suspicion."""
    for endpoint in session.scalars(select(Endpoint)):
        refresh(session, endpoint, now)
