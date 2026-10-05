"""Dashboard-facing API (operator session, not mTLS)."""

from fastapi import APIRouter, Depends, Header, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from revenant_backend.config import Settings
from revenant_backend.deps import get_runtime, get_session, get_settings, get_signer
from revenant_backend.models import Alert, Detection, Endpoint, Incident
from revenant_backend.schemas import (
    AlertOut,
    EndpointOut,
    IncidentDetail,
    IncidentOut,
    ModeOut,
)
from revenant_backend.security.signing import CommandSigner
from revenant_backend.services import control_unit, evaluation
from revenant_backend.services.runtime import Runtime

router = APIRouter(prefix="/api/v1", tags=["dashboard"])


def require_operator(
    settings: Settings = Depends(get_settings),
    x_operator_token: str | None = Header(default=None),
) -> None:
    if settings.operator_token and x_operator_token != settings.operator_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="operator token required"
        )


@router.get(
    "/endpoints", response_model=list[EndpointOut], dependencies=[Depends(require_operator)]
)
def list_endpoints(session: Session = Depends(get_session)) -> list[Endpoint]:
    return list(session.scalars(select(Endpoint).order_by(Endpoint.id)))


@router.get("/alerts", response_model=list[AlertOut], dependencies=[Depends(require_operator)])
def list_alerts(session: Session = Depends(get_session), limit: int = 100) -> list[AlertOut]:
    rows = session.execute(
        select(Alert, Detection)
        .join(Detection, Alert.detection_id == Detection.id)
        .order_by(Alert.id.desc())
        .limit(limit)
    ).all()
    return [
        AlertOut(
            id=alert.id,
            severity=alert.severity,
            acknowledged=alert.acknowledged,
            created_at=alert.created_at,
            detection_id=detection.id,
            verdict=detection.verdict,
            score=detection.score,
            technique=detection.technique,
            endpoint_id=detection.endpoint_id,
        )
        for alert, detection in rows
    ]


@router.get(
    "/incidents", response_model=list[IncidentOut], dependencies=[Depends(require_operator)]
)
def list_incidents(session: Session = Depends(get_session)) -> list[Incident]:
    return list(session.scalars(select(Incident).order_by(Incident.id.desc())))


@router.get(
    "/incidents/{incident_id}",
    response_model=IncidentDetail,
    dependencies=[Depends(require_operator)],
)
def get_incident(incident_id: int, session: Session = Depends(get_session)) -> Incident:
    incident = session.scalar(
        select(Incident)
        .where(Incident.id == incident_id)
        .options(selectinload(Incident.actions), selectinload(Incident.recovery_jobs))
    )
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="incident not found")
    return incident


@router.post(
    "/incidents/{incident_id}/approve",
    response_model=IncidentDetail,
    dependencies=[Depends(require_operator)],
)
def approve_incident(
    incident_id: int,
    session: Session = Depends(get_session),
    signer: CommandSigner | None = Depends(get_signer),
) -> Incident:
    """Approve an incident's pending destructive actions (manual mode).

    Releases the queued signed commands for every action awaiting approval and flips the incident to
    ``responding``.
    """
    incident = session.scalar(
        select(Incident)
        .where(Incident.id == incident_id)
        .options(selectinload(Incident.actions), selectinload(Incident.recovery_jobs))
    )
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="incident not found")
    control_unit.approve_incident(session, signer, incident)
    return incident


@router.get("/metrics/operational", dependencies=[Depends(require_operator)])
def operational_metrics(session: Session = Depends(get_session)) -> dict:
    """Operational metrics for the evaluation chapter: latency, autonomy, recovery, integrity.

    Derived entirely from what the control unit and recovery orchestrator recorded, so these are
    measurements of real runs rather than configured values. The model-quality half of the
    evaluation comes from `ml/reports/metrics.json` instead.
    """
    return evaluation.operational_report(session)


@router.get("/mode", response_model=ModeOut, dependencies=[Depends(require_operator)])
def get_mode(runtime: Runtime = Depends(get_runtime)) -> ModeOut:
    return ModeOut(mode=runtime.mode)


@router.post("/mode", response_model=ModeOut, dependencies=[Depends(require_operator)])
def set_mode(payload: ModeOut, runtime: Runtime = Depends(get_runtime)) -> ModeOut:
    runtime.set_mode(payload.mode)
    return ModeOut(mode=runtime.mode)
