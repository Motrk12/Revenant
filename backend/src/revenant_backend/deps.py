"""FastAPI dependencies: settings, DB session, runtime singletons and agent authentication."""

from datetime import UTC, datetime

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from revenant_backend.config import Settings
from revenant_backend.db import get_session
from revenant_backend.inference_host import InferenceHost
from revenant_backend.models import Endpoint
from revenant_backend.security.signing import CommandSigner
from revenant_backend.services import identity
from revenant_backend.services.runtime import Runtime


def get_settings(request: Request) -> Settings:
    """The settings the app was created with (per-app, not the process-wide cache)."""
    return request.app.state.settings


def get_signer(request: Request) -> CommandSigner:
    return request.app.state.signer


def get_inference_host(request: Request) -> InferenceHost:
    return request.app.state.inference_host


def get_vault(request: Request):
    """The backend vault client (restore role), or None when no vault is configured."""
    return request.app.state.vault


def get_runtime(request: Request) -> Runtime:
    return request.app.state.runtime


def require_agent(
    request: Request,
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings),
) -> Endpoint:
    """Resolve the calling agent from its verified client-cert CN to an Endpoint row.

    The TLS layer has already proven the peer holds a CA-signed client certificate; here we map that
    identity to an endpoint, auto-registering it on first contact and stamping last_seen. A PC that
    was disconnected, or a certificate that has been replaced since, is turned away with the reason,
    which the agent shows.
    """
    agent_cn = getattr(request.state, "agent_cn", None)
    if not agent_cn:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="no client certificate identity (mutual TLS required)",
        )
    endpoint = session.scalar(select(Endpoint).where(Endpoint.client_cn == agent_cn))
    if endpoint is None:
        endpoint = Endpoint(hostname=agent_cn, client_cn=agent_cn, status="healthy")
        session.add(endpoint)
        session.flush()
    why_not = identity.refusal(endpoint, getattr(request.state, "agent_serial", None))
    if why_not is not None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=why_not)
    endpoint.last_seen = datetime.now(UTC)
    return endpoint


__all__ = [
    "get_inference_host",
    "get_runtime",
    "get_session",
    "get_settings",
    "get_signer",
    "get_vault",
    "require_agent",
]
