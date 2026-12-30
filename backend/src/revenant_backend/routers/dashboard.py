"""Dashboard-facing API (operator session, not mTLS)."""

import csv
import io
from collections.abc import Iterator

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import StreamingResponse
from sqlalchemy import or_, select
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
from revenant_backend.services import assistant, control_unit, evaluation, incident_summary
from revenant_backend.services import policy as policy_svc
from revenant_backend.services.runtime import Runtime

router = APIRouter(prefix="/api/v1", tags=["dashboard"])

# The log comes newest first and in pages. When there is more, this header of the answer holds what
# to pass as `before` for the next page.
NEXT_PAGE = "X-Next-Before"


@router.get(
    "/endpoints", response_model=list[EndpointOut], dependencies=[Depends(require_operator)]
)
def list_endpoints(session: Session = Depends(get_session)) -> list[Endpoint]:
    return list(session.scalars(select(Endpoint).order_by(Endpoint.id)))


@router.get("/alerts", response_model=list[AlertOut], dependencies=[Depends(require_operator)])
def list_alerts(
    session: Session = Depends(get_session), limit: int = 100, severity: str | None = None
) -> list[AlertOut]:
    """The latest alerts. "critical" ones opened or joined an incident; a "high" one is a warning,
    about something the control unit did not act on."""
    query = (
        select(Alert, Detection)
        .join(Detection, Alert.detection_id == Detection.id)
        .where(Detection.dismissed.is_(False))  # a false alarm is no alert any more
    )
    if severity is not None:
        query = query.where(Alert.severity == severity)
    rows = session.execute(
        query.order_by(Alert.id.desc()).limit(max(1, min(limit, 1000)))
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
    known = incident_summary.summaries(session)
    return [
        IncidentOut(**_in_short(incident, known.get(incident.id)))
        for incident in session.scalars(select(Incident).order_by(Incident.id.desc()))
    ]


def _in_short(incident: Incident, known: incident_summary.Summary | None) -> dict:
    known = known or incident_summary.Summary()
    return {
        **{c.name: getattr(incident, c.name) for c in Incident.__table__.columns},
        "actions_awaiting_approval": sum(
            results.get("awaiting_approval", 0) for results in known.steps.values()),
        **{name: getattr(known, name) for name in (
            "verdict", "technique", "score", "source_ip", "program", "steps", "files_total",
            "files_restored", "stopped_seconds", "false_alarm")},
    }


def _in_full(session: Session, incident: Incident) -> dict:
    session.flush()  # sessions here do not autoflush
    known = incident_summary.summaries(session, incident.id).get(incident.id)
    return {
        **_in_short(incident, known), "actions": incident.actions,
        "recovery_jobs": incident.recovery_jobs,
    }


@router.get(
    "/incidents/{incident_id}",
    response_model=IncidentDetail,
    dependencies=[Depends(require_operator)],
)
def get_incident(incident_id: int, session: Session = Depends(get_session)) -> dict:
    return _in_full(session, _incident_or_404(session, incident_id))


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
) -> dict:
    """Approve what an incident is holding for a human.

    Releases the queued signed commands for every action awaiting approval, restores the damaged
    files first if the mode held that too, and flips the incident to ``responding``.
    """
    incident = _incident_or_404(session, incident_id)
    control_unit.approve_incident(
        session, signer, incident, vault=vault, window_seconds=settings.evidence_window_seconds
    )
    return _in_full(session, incident)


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
    response: Response,
    session: Session = Depends(get_session),
    kind: list[str] | None = Query(None),
    result: str | None = None,
    q: str = Query("", max_length=200),
    limit: int = 200,
    before: int | None = None,
) -> list[Action]:
    """The audit log, newest first and in pages: all of it, or the steps of some kinds, with one
    result, or whose kind, target or result contains `q`. Read-only: the log is append-only and
    nothing here can edit or delete an entry.
    """
    limit = max(1, min(limit, 1000))
    query = select(Action).order_by(Action.id.desc()).limit(limit + 1)
    if kind:
        query = query.where(Action.kind.in_(kind))
    if result:
        query = query.where(Action.result == result)
    if needle := q.strip():
        query = query.where(or_(*(
            column.icontains(needle, autoescape=True)
            for column in (Action.kind, Action.target, Action.result))))
    if before is not None:
        query = query.where(Action.id < before)
    rows = list(session.scalars(query))
    if len(rows) > limit:
        rows = rows[:limit]
        response.headers[NEXT_PAGE] = str(rows[-1].id)
    return rows


@router.get("/actions.csv", dependencies=[Depends(require_operator)])
def export_actions(session: Session = Depends(get_session)) -> StreamingResponse:
    """The whole audit log as a table for a spreadsheet, oldest first, with its hash chain."""
    def lines() -> Iterator[str]:
        text = io.StringIO()
        writer = csv.writer(text)
        writer.writerow(("entry", "time (UTC)", "incident", "step", "target", "result", "by",
                         "previous hash", "hash"))
        last = 0
        while True:
            rows = session.scalars(
                select(Action).where(Action.id > last).order_by(Action.id).limit(1000)).all()
            for a in rows:
                writer.writerow((
                    a.id, f"{a.ts:%Y-%m-%d %H:%M:%S.%f}", a.incident_id, a.kind,
                    _as_text(a.target), a.result, "Revenant" if a.autonomous else "a person",
                    a.prev_hash or "", a.entry_hash or "",
                ))
            yield text.getvalue()
            text.seek(0)
            text.truncate()
            if not rows:
                return
            last = rows[-1].id
            session.expunge_all()

    return StreamingResponse(
        lines(), media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="revenant-log.csv"'},
    )


def _as_text(value: str) -> str:
    """An attacker chooses file names, and a spreadsheet runs a cell that begins like a formula."""
    return f"'{value}" if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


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
            script_hosts=sorted(settings.script_hosts),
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
