"""Endpoint enrollment: grant a new PC its own certificate without carrying files on a USB stick.

Flow:
1. The admin, on the server, creates a one-time code (``POST /enroll/codes``). Host-only, like
   account management: the CA key lives here and must not be reachable from the network.
2. The endpoint downloads the agent program (no secrets) from the sign-in page, then runs it with
   the code. The agent generates its own key pair and a CSR and posts it to ``POST /enroll`` over
   the dashboard's plain-HTTP port. The code is the only credential; the private key never leaves
   the endpoint.
3. The server signs the CSR with the CA key and returns the certificate, the CA certificate, the
   command-signing public key and the write-only vault token, with the addresses to dial back on.

The vault token still crosses the network once here, as it does on a USB stick; it is write-only,
and the one-time, short-lived code is what gates the exchange.
"""

import secrets
import socket
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from revenant_backend.config import Settings
from revenant_backend.deps import get_session, get_settings
from revenant_backend.models import Endpoint
from revenant_backend.schemas import (
    EnrollCodeIn,
    EnrollCodeOut,
    EnrollCodeRow,
    EnrollInfoOut,
    EnrollRequestIn,
    EnrollResultOut,
)
from revenant_backend.security import ca
from revenant_backend.security.enrollment import EnrollmentCode
from revenant_backend.security.operator_auth import require_host_admin, require_operator

router = APIRouter(prefix="/api/v1", tags=["enroll"])

DOWNLOAD_PATH = "/download/revenant-agent.zip"


def _lan_address() -> str:
    """This server's address on the interface that reaches the network, for the shown command.

    A UDP socket to a public address picks the outbound interface without sending anything; the
    endpoint reaches the server on its own address, so the response uses the agent Host for that.
    """
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.168.1.1", 1))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def _command(code: str, server_url: str) -> str:
    return f".\\Revenant.Agent.exe --enroll {code} --server {server_url}"


@router.get("/enroll/info", response_model=EnrollInfoOut)
def enroll_info(request: Request, settings: Settings = Depends(get_settings)) -> EnrollInfoOut:
    """Public: whether the agent program can be downloaded here, for the sign-in page."""
    available = settings.agent_download_path is not None and settings.agent_download_path.exists()
    return EnrollInfoOut(
        download_available=available,
        download_url=DOWNLOAD_PATH if available else None,
        enroll_url=str(request.base_url).rstrip("/") + "/api/v1/enroll",
    )


@router.post(
    "/enroll/codes", response_model=EnrollCodeOut, status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(require_host_admin)],
)
def create_code(body: EnrollCodeIn, request: Request) -> EnrollCodeOut:
    common_name = body.name or f"agent-{secrets.token_hex(3)}"
    entry = request.app.state.enrollment_codes.create(common_name, body.label)
    server_url = f"http://{_lan_address()}:{request.url.port or 8000}"
    return _code_out(entry, server_url)


@router.get("/enroll/codes", response_model=list[EnrollCodeRow],
            dependencies=[Depends(require_operator)])
def list_codes(request: Request) -> list[EnrollCodeRow]:
    now = time.monotonic()
    return [
        EnrollCodeRow(
            id=c.id, common_name=c.common_name, label=c.label,
            expires_in_seconds=max(0, int(c.expires_at - now)), state=c.state(now),
        )
        for c in request.app.state.enrollment_codes.list()
    ]


@router.delete("/enroll/codes/{code_id}", status_code=status.HTTP_204_NO_CONTENT,
               dependencies=[Depends(require_host_admin)])
def revoke_code(code_id: str, request: Request):
    if not request.app.state.enrollment_codes.revoke(code_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no such code")
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/enroll", response_model=EnrollResultOut)
def enroll(
    body: EnrollRequestIn, request: Request,
    settings: Settings = Depends(get_settings),
    session: Session = Depends(get_session),
) -> EnrollResultOut:
    """Public but code-gated: sign the agent's CSR and return everything it needs to connect."""
    entry = request.app.state.enrollment_codes.redeem(body.code)
    if entry is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="that enrollment code is wrong, already used, or expired",
        )
    if not settings.vault_agent_token:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="enrollment is not configured (no vault agent token)",
        )
    try:
        certificate_pem = ca.sign_csr(
            body.csr, entry.common_name, settings.ca_cert_path, settings.ca_key_path
        )
        command_signing_pub = ca.public_key_pem(settings.signing_key_path)
    except ca.EnrollmentError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    # The address the agent dialled. It may change later; the agent then re-finds the server on the
    # LAN (discovery.py) and authenticates it by CA and server usage, not by address, so the backend
    # certificate does not need to list every address the management server is ever given.
    host = request.url.hostname or _lan_address()
    _register(session, entry)
    return EnrollResultOut(
        common_name=entry.common_name,
        certificate_pem=certificate_pem,
        ca_pem=settings.ca_cert_path.read_text(encoding="utf-8"),
        command_signing_pub_pem=command_signing_pub,
        vault_token=settings.vault_agent_token,
        backend_url=f"https://{host}:{settings.agent_api_port}",
        vault_url=f"{_vault_scheme(settings)}://{host}:{settings.vault_port}",
    )


def _vault_scheme(settings: Settings) -> str:
    """The agent dials the vault the way the backend does: HTTPS whenever the vault serves TLS,
    which it must whenever another machine can reach it (revenant_vault.serve)."""
    return "https" if settings.vault_url.startswith("https://") else "http"


def _register(session: Session, entry: EnrollmentCode) -> None:
    """Pre-create the endpoint row so it shows up before the agent's first batch, idempotently."""
    existing = session.scalar(select(Endpoint).where(Endpoint.client_cn == entry.common_name))
    if existing is None:
        session.add(Endpoint(hostname=entry.common_name, client_cn=entry.common_name,
                             status="healthy"))


def _code_out(entry: EnrollmentCode, server_url: str) -> EnrollCodeOut:
    return EnrollCodeOut(
        id=entry.id, code=entry.code, common_name=entry.common_name, label=entry.label,
        expires_in_seconds=max(0, int(entry.expires_at - time.monotonic())),
        server_url=server_url, command=_command(entry.code, server_url),
    )
