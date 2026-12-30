"""Closing incidents from the console."""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from revenant_backend.deps import get_session
from revenant_backend.models import Incident
from revenant_backend.security.operator_auth import require_operator
from revenant_backend.services import closing

router = APIRouter(prefix="/api/v1", tags=["closing"], dependencies=[Depends(require_operator)])


class CloseIn(BaseModel):
    ids: list[int] = Field(min_length=1, max_length=1000)
    # What still waits for a decision is not carried out.
    decline_waiting: bool = False
    # Nothing happened: the same, and what was noticed does not count as an attack any more.
    false_alarm: bool = False


@router.post("/incidents/{incident_id}/decline")
def decline_incident(incident_id: int, session: Session = Depends(get_session)) -> dict:
    """Say no to what an incident is waiting with. It stays open: only closing it ends it."""
    incident = session.get(Incident, incident_id)
    if incident is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "there is no such incident")
    return {"declined": closing.decline_waiting(session, incident)}


@router.post("/incidents/close")
def close_incidents(body: CloseIn, session: Session = Depends(get_session)) -> dict:
    """Close incidents that are dealt with. Each that cannot be closed yet stays open, with the
    reason."""
    now, closed, left = datetime.now(UTC), [], []
    for incident_id in dict.fromkeys(body.ids):
        incident = session.get(Incident, incident_id)
        reason = "there is no such incident" if incident is None else closing.close_incident(
            session, incident, now, decline_waiting=body.decline_waiting,
            false_alarm=body.false_alarm)
        if reason is None:
            closed.append(incident_id)
        else:
            left.append({"id": incident_id, "reason": reason})
    return {"closed": closed, "left": left}
