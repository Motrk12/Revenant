"""Signing in to the dashboard, the admin's endpoint accounts, and an endpoint's own status page.

The network admin signs in with the operator token and sees everything. An endpoint account signs
in with its username and password and sees one endpoint. Accounts are created and removed by the
admin, and only from the management server itself (security/operator_auth.py).
"""

import math
from functools import cache

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from revenant_backend.config import Settings
from revenant_backend.deps import get_session, get_settings
from revenant_backend.models import (
    Detection,
    Endpoint,
    EndpointAccount,
    Incident,
    RecoveryFile,
    RecoveryJob,
)
from revenant_backend.schemas import (
    AccountIn,
    AccountOut,
    AdminLoginIn,
    AssistantAskIn,
    AssistantOut,
    EndpointLoginIn,
    EndpointOut,
    MyDetectionOut,
    MyEndpointOut,
    MyIncidentOut,
    MyRecoveryOut,
    SessionOut,
)
from revenant_backend.security.operator_auth import (
    ADMIN,
    SESSION_COOKIE,
    Principal,
    auth_required,
    from_host,
    require_endpoint_user,
    require_host_admin,
    require_operator,
    resolve_principal,
    token_matches,
)
from revenant_backend.security.passwords import hash_password, verify_password
from revenant_backend.services import assistant

router = APIRouter(prefix="/api/v1", tags=["auth"])


@cache
def _dummy_hash() -> str:
    """Checked against when the username does not exist, so both failures take as long."""
    return hash_password("not a real account")


def _client_key(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _refuse_if_locked_out(request: Request) -> None:
    wait = request.app.state.login_throttle.retry_after(_client_key(request))
    if wait:
        seconds = math.ceil(wait)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"too many failed sign-ins; try again in {seconds} s",
            headers={"Retry-After": str(seconds)},
        )


def _failed(request: Request, detail: str) -> HTTPException:
    request.app.state.login_throttle.failed(_client_key(request))
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=detail)


def _start_session(request: Request, response: Response, principal: Principal) -> None:
    request.app.state.login_throttle.succeeded(_client_key(request))
    session_id = request.app.state.sessions.create(principal)
    response.set_cookie(
        SESSION_COOKIE, session_id,
        max_age=int(request.app.state.settings.session_hours * 3600),
        httponly=True, samesite="strict", secure=request.url.scheme == "https", path="/",
    )


def _session_out(request: Request, session: Session, principal: Principal | None) -> SessionOut:
    hostname = None
    if principal is not None and principal.endpoint_id is not None:
        endpoint = session.get(Endpoint, principal.endpoint_id)
        hostname = endpoint.hostname if endpoint else None
    return SessionOut(
        role=principal.role if principal else None,
        username=principal.username if principal else None,
        endpoint_id=principal.endpoint_id if principal else None,
        hostname=hostname,
        auth_required=auth_required(request),
        from_host=from_host(request),
    )


@router.get("/session", response_model=SessionOut)
def current_session(request: Request, session: Session = Depends(get_session)) -> SessionOut:
    return _session_out(request, session, resolve_principal(request))


@router.post("/session/admin", response_model=SessionOut)
def sign_in_admin(
    body: AdminLoginIn, request: Request, response: Response,
    session: Session = Depends(get_session),
) -> SessionOut:
    if auth_required(request):
        _refuse_if_locked_out(request)
        if not token_matches(body.token, request.app.state.settings.operator_token):
            raise _failed(request, "that is not the operator token")
        _start_session(request, response, ADMIN)
    return _session_out(request, session, ADMIN)


@router.post("/session/endpoint", response_model=SessionOut)
def sign_in_endpoint(
    body: EndpointLoginIn, request: Request, response: Response,
    session: Session = Depends(get_session),
) -> SessionOut:
    if not auth_required(request):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="sign-in is off: no operator token is configured",
        )
    _refuse_if_locked_out(request)
    # Usernames are not case-sensitive: "Karim" typed on the PC is the account made as "karim".
    account = session.scalar(
        select(EndpointAccount).where(
            func.lower(EndpointAccount.username) == body.username.strip().lower()
        )
    )
    stored = account.password_hash if account else _dummy_hash()
    if not verify_password(body.password, stored) or account is None:
        raise _failed(request, "wrong username or password")
    principal = Principal(
        role="endpoint", username=account.username,
        endpoint_id=account.endpoint_id, account_id=account.id,
    )
    _start_session(request, response, principal)
    return _session_out(request, session, principal)


@router.post("/session/logout", status_code=status.HTTP_204_NO_CONTENT)
def sign_out(request: Request) -> Response:
    request.app.state.sessions.revoke(request.cookies.get(SESSION_COOKIE))
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    response.delete_cookie(SESSION_COOKIE, path="/")
    return response


# --------------------------------------------------------------------------- endpoint accounts
def _account_out(account: EndpointAccount, endpoint: Endpoint) -> AccountOut:
    return AccountOut(
        id=account.id, username=account.username, endpoint_id=account.endpoint_id,
        hostname=endpoint.hostname, client_cn=endpoint.client_cn, created_at=account.created_at,
    )


@router.get("/accounts", response_model=list[AccountOut], dependencies=[Depends(require_operator)])
def list_accounts(session: Session = Depends(get_session)) -> list[AccountOut]:
    rows = session.execute(
        select(EndpointAccount, Endpoint)
        .join(Endpoint, Endpoint.id == EndpointAccount.endpoint_id)
        .order_by(EndpointAccount.username)
    ).all()
    return [_account_out(account, endpoint) for account, endpoint in rows]


@router.post(
    "/accounts", response_model=AccountOut, status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_host_admin)],
)
def create_account(body: AccountIn, session: Session = Depends(get_session)) -> AccountOut:
    endpoint = session.get(Endpoint, body.endpoint_id)
    if endpoint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no such endpoint")
    username = body.username.lower()  # stored lowercase; sign-in ignores case
    taken = session.scalar(
        select(func.count(EndpointAccount.id)).where(
            func.lower(EndpointAccount.username) == username
        )
    )
    if taken:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="that username is taken")
    account = EndpointAccount(
        username=username, password_hash=hash_password(body.password),
        endpoint_id=endpoint.id,
    )
    session.add(account)
    session.flush()
    return _account_out(account, endpoint)


@router.delete(
    "/accounts/{account_id}", status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(require_host_admin)],
)
def delete_account(
    account_id: int, request: Request, session: Session = Depends(get_session)
) -> Response:
    account = session.get(EndpointAccount, account_id)
    if account is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no such account")
    session.delete(account)
    request.app.state.sessions.revoke_account(account_id)  # signed in elsewhere: out now
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --------------------------------------------------------------------------- an endpoint's own page
@router.get("/my/endpoint", response_model=MyEndpointOut)
def my_endpoint(
    principal: Principal = Depends(require_endpoint_user),
    session: Session = Depends(get_session),
) -> MyEndpointOut:
    endpoint = session.get(Endpoint, principal.endpoint_id)
    if endpoint is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="endpoint not found")
    detections = session.scalars(
        select(Detection).where(Detection.endpoint_id == endpoint.id)
        .order_by(Detection.id.desc()).limit(50)
    ).all()
    incidents = session.scalars(
        select(Incident).where(Incident.endpoint_id == endpoint.id)
        .order_by(Incident.id.desc()).limit(50)
    ).all()
    statuses = dict(
        session.execute(
            select(RecoveryFile.status, func.count(RecoveryFile.id))
            .join(RecoveryJob, RecoveryJob.id == RecoveryFile.job_id)
            .join(Incident, Incident.id == RecoveryJob.incident_id)
            .where(Incident.endpoint_id == endpoint.id)
            .group_by(RecoveryFile.status)
        ).all()
    )
    return MyEndpointOut(
        endpoint=EndpointOut.model_validate(endpoint),
        detections=[MyDetectionOut.model_validate(d) for d in detections],
        incidents=[MyIncidentOut.model_validate(i) for i in incidents],
        recovery=MyRecoveryOut(
            files_total=sum(statuses.values()),
            restored=statuses.get("restored", 0),
            hash_mismatch=statuses.get("hash_mismatch", 0),
            no_clean_version=statuses.get("no_clean_version", 0),
            failed=statuses.get("failed", 0),
            changed_since=statuses.get("changed_since", 0),
            pending=sum(statuses.get(s, 0) for s in ("pending", "waiting", "restoring")),
        ),
    )


# --------------------------------------------------------------------------- incident assistant
def _my_incident(session: Session, principal: Principal, incident_id: int) -> Incident:
    incident = session.scalar(
        select(Incident)
        .where(Incident.id == incident_id)
        .options(selectinload(Incident.actions), selectinload(Incident.recovery_jobs))
    )
    # Another endpoint's incident answers exactly like a missing one, so nobody can probe for it.
    if incident is None or incident.endpoint_id != principal.endpoint_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="incident not found")
    return incident


@router.post("/my/assistant/incidents/{incident_id}/explain", response_model=AssistantOut)
def explain_my_incident(
    incident_id: int,
    principal: Principal = Depends(require_endpoint_user),
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings),
) -> dict:
    """The incident assistant for the protected PC's own user: a plain-English explanation.

    The same assistant as the admin's, with the same guarantees: read-only, text-only, no tools, and
    its answer never gates a decision. Scoped to this account's endpoint.
    """
    return assistant.respond(session, settings, _my_incident(session, principal, incident_id))


@router.post("/my/assistant/incidents/{incident_id}/chat", response_model=AssistantOut)
def chat_about_my_incident(
    incident_id: int,
    payload: AssistantAskIn,
    principal: Principal = Depends(require_endpoint_user),
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings),
) -> dict:
    """A follow-up question about one of this endpoint's incidents. Text only, like explain."""
    return assistant.respond(
        session,
        settings,
        _my_incident(session, principal, incident_id),
        question=payload.question,
        history=[turn.model_dump() for turn in payload.history],
    )
