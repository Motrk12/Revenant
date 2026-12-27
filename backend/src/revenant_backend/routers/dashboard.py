"""Dashboard-facing API (operator session, not mTLS)."""

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from revenant_backend.config import Settings
from revenant_backend.deps import get_runtime, get_session, get_settings, get_signer, get_vault
from revenant_backend.models import Action, Alert, Detection, Endpoint, Incident, RecoveryJob
from revenant_backend.schemas import (
    ActionOutWithIncident,
    AlertOut,
    AssistantAskIn,
    AssistantOut,
    ConfigOut,
    EndpointOut,
    IncidentDetail,
    IncidentOut,
    ModeOut,
    PolicyOut,
    RestoreOut,
    SystemOut,
)
from revenant_backend.security.operator_auth import require_operator
from revenant_backend.security.signing import CommandSigner
from revenant_backend.services import assistant, control_unit, evaluation
from revenant_backend.services import policy as policy_svc
from revenant_backend.services.runtime import Runtime

router = APIRouter(prefix="/api/v1", tags=["dashboard"])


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
        .where(Detection.dismissed.is_(False))  # a false alarm is no alert any more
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


@router.post(
    "/detections/{detection_id}/restore",
    response_model=RestoreOut,
    dependencies=[Depends(require_operator)],
)
def restore_from_detection(
    detection_id: int,
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings),
    signer: CommandSigner | None = Depends(get_signer),
    vault=Depends(get_vault),
) -> RestoreOut:
    """Restore the files the endpoint wrote from this detection's evidence window on."""
    detection = session.get(Detection, detection_id)
    if detection is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="detection not found")
    _can_restore(vault, signer)
    incident, job = control_unit.restore_from_detection(session, signer, settings, vault, detection)
    return _restore_out(job)


@router.post(
    "/recovery-jobs/{job_id}/retry",
    response_model=RestoreOut,
    dependencies=[Depends(require_operator)],
)
def retry_recovery(
    job_id: int,
    session: Session = Depends(get_session),
    signer: CommandSigner | None = Depends(get_signer),
    vault=Depends(get_vault),
) -> RestoreOut:
    """Try the files of a recovery again that are not back: waiting, failed or without a clean
    version. A file that was saved since the attack is still left as it is."""
    job = session.get(RecoveryJob, job_id)
    if job is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "recovery not found")
    _can_restore(vault, signer)
    try:
        control_unit.retry_recovery(session, signer, vault, job)
    except ValueError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    return _restore_out(job)


def _can_restore(vault, signer: CommandSigner | None) -> None:
    if vault is None or signer is None:
        missing = "vault (REVENANT_VAULT_URL)" if vault is None else "command-signing key"
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=f"no {missing} configured"
        )


def _restore_out(job: RecoveryJob) -> RestoreOut:
    statuses = [f.status for f in job.files]
    return RestoreOut(
        incident_id=job.incident_id,
        files=len(statuses),
        restoring=statuses.count("restoring"),
        waiting=statuses.count("waiting"),
        no_clean_version=statuses.count("no_clean_version"),
        failed=statuses.count("failed"),
    )


@router.get(
    "/incidents", response_model=list[IncidentOut], dependencies=[Depends(require_operator)]
)
def list_incidents(session: Session = Depends(get_session)) -> list[IncidentOut]:
    """Incidents, newest first, each carrying how many of its actions await approval.

    The count is what the dashboard filters its approvals list on. Filtering on state would miss a
    semi_auto incident, which is "responding" (the attack was stopped) while its delete actions are
    still held.
    """
    held = dict(
        session.execute(
            select(Action.incident_id, func.count(Action.id))
            .where(Action.result == "awaiting_approval")
            .group_by(Action.incident_id)
        ).all()
    )
    return [
        IncidentOut(
            **{c.name: getattr(incident, c.name) for c in Incident.__table__.columns},
            actions_awaiting_approval=int(held.get(incident.id, 0)),
        )
        for incident in session.scalars(select(Incident).order_by(Incident.id.desc()))
    ]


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
    settings: Settings = Depends(get_settings),
    vault=Depends(get_vault),
) -> Incident:
    """Approve what an incident is holding for a human.

    Releases the queued signed commands for every action awaiting approval, restores the damaged
    files first if the mode held that too, and flips the incident to ``responding``.
    """
    incident = session.scalar(
        select(Incident)
        .where(Incident.id == incident_id)
        .options(selectinload(Incident.actions), selectinload(Incident.recovery_jobs))
    )
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="incident not found")
    control_unit.approve_incident(
        session, signer, incident, vault=vault, window_seconds=settings.evidence_window_seconds
    )
    return incident


def _incident_or_404(session: Session, incident_id: int) -> Incident:
    incident = session.scalar(
        select(Incident)
        .where(Incident.id == incident_id)
        .options(selectinload(Incident.actions), selectinload(Incident.recovery_jobs))
    )
    if incident is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="incident not found")
    return incident


@router.post(
    "/assistant/incidents/{incident_id}/explain",
    response_model=AssistantOut,
    dependencies=[Depends(require_operator)],
)
def explain_incident(
    incident_id: int,
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings),
) -> dict:
    """Explain an incident in plain English, via the local model.

    Read-only and text-only: the assistant has no tools and its answer never gates a decision. If
    the model is unavailable the call still succeeds, returning the sanitised context so the
    incident view keeps working with the audit log as its source of truth.
    """
    return assistant.respond(session, settings, _incident_or_404(session, incident_id))


@router.post(
    "/assistant/incidents/{incident_id}/chat",
    response_model=AssistantOut,
    dependencies=[Depends(require_operator)],
)
def chat_about_incident(
    incident_id: int,
    payload: AssistantAskIn,
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings),
) -> dict:
    """Answer a follow-up question about an incident. Same guarantees as explain: text only."""
    return assistant.respond(
        session,
        settings,
        _incident_or_404(session, incident_id),
        question=payload.question,
        history=[turn.model_dump() for turn in payload.history],
    )


@router.get("/metrics/operational", dependencies=[Depends(require_operator)])
def operational_metrics(session: Session = Depends(get_session)) -> dict:
    """Operational metrics for the evaluation chapter: latency, autonomy, recovery, integrity.

    Derived entirely from what the control unit and recovery orchestrator recorded, so these are
    measurements of real runs rather than configured values. The model-quality half of the
    evaluation comes from `ml/reports/metrics.json` instead.
    """
    return evaluation.operational_report(session)


@router.get(
    "/actions", response_model=list[ActionOutWithIncident],
    dependencies=[Depends(require_operator)],
)
def list_actions(
    session: Session = Depends(get_session),
    kind: str | None = None,
    limit: int = 200,
) -> list[Action]:
    """The audit log, newest first, optionally filtered by action kind.

    Serves two console pages from one route: Logs -> Audit trail (unfiltered) and
    Firewall -> Blocked sources (`kind=block_ip`). Read-only — the log is append-only and nothing
    here can edit or delete an entry.
    """
    query = select(Action).order_by(Action.id.desc()).limit(max(1, min(limit, 1000)))
    if kind:
        query = query.where(Action.kind == kind)
    return list(session.scalars(query))


@router.get("/config", response_model=ConfigOut, dependencies=[Depends(require_operator)])
def get_config(
    request: Request,
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings),
    runtime: Runtime = Depends(get_runtime),
    signer: CommandSigner | None = Depends(get_signer),
) -> ConfigOut:
    """What this server is running and the policy it is enforcing, for the console's Status and
    Protection pages.

    Read-only by design. Making thresholds editable from the web needs a settings table and an audit
    entry per change, because an operator who can lower respond_threshold or extend the
    critical-process allow-list can disable the product — see docs/planned-features.md, feature 3.
    """
    host = request.app.state.inference_host
    from revenant_backend.main import database_ok

    return ConfigOut(
        system=SystemOut(
            version=request.app.version,
            models_loaded=list(getattr(host, "available", []) or []),
            signing_key_loaded=signer is not None,
            vault_configured=request.app.state.vault is not None,
            # The dev header is the only way an agent identity is accepted without a client
            # certificate, so "mTLS enforced" is exactly "that escape hatch is off".
            mtls_enforced=not settings.dev_trust_cn_header,
            operator_auth_enabled=bool(settings.operator_token),
            database_ok=database_ok(),
        ),
        policy=PolicyOut(
            mode=runtime.load_mode(session),
            alert_threshold=settings.alert_threshold,
            respond_threshold=settings.respond_threshold,
            rate_limit_max_commands=settings.rate_limit_max_commands,
            rate_limit_window_seconds=settings.rate_limit_window_seconds,
            critical_processes=sorted(settings.critical_processes),
            irreversible_actions=sorted(policy_svc.IRREVERSIBLE),
        ),
    )


@router.get("/mode", response_model=ModeOut, dependencies=[Depends(require_operator)])
def get_mode(
    session: Session = Depends(get_session), runtime: Runtime = Depends(get_runtime)
) -> ModeOut:
    return ModeOut(mode=runtime.load_mode(session))


@router.post("/mode", response_model=ModeOut, dependencies=[Depends(require_operator)])
def set_mode(
    payload: ModeOut,
    session: Session = Depends(get_session),
    runtime: Runtime = Depends(get_runtime),
) -> ModeOut:
    """Saved in the database, so the agent API (another process) applies it to its next decision."""
    runtime.save_mode(session, payload.mode)
    session.commit()
    return ModeOut(mode=runtime.mode)
