"""Connecting and disconnecting PCs, without carrying files on a USB stick.

Flow:
1. The admin, on the server, creates a one-time code (``POST /enroll/codes``). Host-only, like
   account management: the CA key lives here and must not be reachable from the network.
2. The endpoint downloads the agent program (no secrets) from the sign-in page, then runs it with
   the code. The agent generates its own key pair and a CSR and posts it to ``POST /enroll`` over
   the dashboard's plain-HTTP port. The code is the only credential; the private key never leaves
   the endpoint.
3. The server signs the CSR with the CA key and returns the certificate, the CA certificate, the
   command-signing public key and this PC's write-only vault key, with the addresses to dial back.

A PC that was connected before keeps its place, with its history and its backups. It shows that it
is the same one by signing the request with its old key, whatever name the code had; when that key
is gone (Windows was installed anew), the admin makes the code for that PC instead. A computer name
proves nothing: anyone can report the same one.

The vault key still crosses the network once here, as it does on a USB stick; it is write-only, and
the one-time, short-lived code is what gates the exchange.
"""

import secrets
import socket
import time

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from revenant_backend.config import Settings
from revenant_backend.deps import get_session, get_settings, get_vault
from revenant_backend.models import Endpoint
from revenant_backend.schemas import (
    EndpointOut,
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
from revenant_backend.services import identity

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
def create_code(
    body: EnrollCodeIn, request: Request, session: Session = Depends(get_session)
) -> EnrollCodeOut:
    if body.endpoint_id is not None:
        common_name = _known(session, body.endpoint_id).client_cn
    else:
        common_name = body.name or f"agent-{secrets.token_hex(3)}"
        _refuse_taken(session, common_name)
    entry = request.app.state.enrollment_codes.create(common_name, body.label, body.endpoint_id)
    server_url = f"http://{_lan_address()}:{request.url.port or 8000}"
    return _code_out(entry, server_url)


@router.get("/enroll/codes", response_model=list[EnrollCodeRow],
            dependencies=[Depends(require_operator)])
def list_codes(request: Request) -> list[EnrollCodeRow]:
    now = time.monotonic()
    return [
        EnrollCodeRow(
            id=c.id, common_name=c.common_name, label=c.label, endpoint_id=c.endpoint_id,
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
    if not settings.vault_backend_token:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="enrollment is not configured (no vault token)",
        )
    endpoint = _the_same_pc(session, settings, entry, body)
    if endpoint is None:
        _refuse_taken(session, entry.common_name)
    common_name = endpoint.client_cn if endpoint else entry.common_name
    try:
        certificate_pem, serial = ca.sign_csr(
            body.csr, common_name, settings.ca_cert_path, settings.ca_key_path
        )
        command_signing_pub = ca.public_key_pem(settings.signing_key_path)
    except ca.EnrollmentError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    # The address the agent dialled. It may change later; the agent then re-finds the server on the
    # LAN (discovery.py) and authenticates it by CA and server usage, not by address, so the backend
    # certificate does not need to list every address the management server is ever given.
    host = request.url.hostname or _lan_address()
    reconnected = endpoint is not None
    if endpoint is not None:
        generation = identity.expect(endpoint, serial)
    else:
        # The row is there before the agent's first report, so the console shows the PC right away.
        endpoint = Endpoint(hostname=common_name, client_cn=common_name, status="healthy",
                            cert_serial=serial, own_vault_key=True)
        session.add(endpoint)
        session.flush()
        generation = endpoint.vault_generation
    return EnrollResultOut(
        common_name=common_name,
        certificate_pem=certificate_pem,
        ca_pem=settings.ca_cert_path.read_text(encoding="utf-8"),
        command_signing_pub_pem=command_signing_pub,
        vault_token=identity.vault_key(settings.vault_backend_token, endpoint.id, generation),
        backend_url=f"https://{host}:{settings.agent_api_port}",
        vault_url=f"{_vault_scheme(settings)}://{host}:{settings.vault_port}",
        reconnected=reconnected,
    )


@router.post("/endpoints/{endpoint_id}/disconnect", response_model=EndpointOut,
             dependencies=[Depends(require_host_admin)])
def disconnect(
    endpoint_id: int, session: Session = Depends(get_session), vault=Depends(get_vault)
) -> Endpoint:
    """Stop accepting a PC: its reports, and new versions of its files. What it sent stays, and a
    new code connects it again."""
    endpoint = _known(session, endpoint_id)
    identity.disconnect(endpoint)
    session.commit()
    # A vault that is off right now is told by the caretaker as soon as it is back.
    identity.tell_vault(session, vault)
    return endpoint


def _vault_scheme(settings: Settings) -> str:
    """The agent dials the vault the way the backend does: HTTPS whenever the vault serves TLS,
    which it must whenever another machine can reach it (revenant_vault.serve)."""
    return "https" if settings.vault_url.startswith("https://") else "http"


def _known(session: Session, endpoint_id: int) -> Endpoint:
    endpoint = session.get(Endpoint, endpoint_id)
    if endpoint is None or endpoint.client_cn is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="no such PC")
    return endpoint


def _named(session: Session, common_name: str) -> Endpoint | None:
    return session.scalar(select(Endpoint).where(Endpoint.client_cn == common_name))


def _refuse_taken(session: Session, common_name: str) -> None:
    """A second PC under a name in use would be taken for the first one, backups and all."""
    if _named(session, common_name) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"there is already a PC called {common_name}; to connect that one again, "
                   "make the code for it",
        )


def _the_same_pc(
    session: Session, settings: Settings, entry: EnrollmentCode, body: EnrollRequestIn
) -> Endpoint | None:
    """The PC this one was before, when the admin says so or it proves it; None for a new one."""
    if entry.endpoint_id is not None:
        return _known(session, entry.endpoint_id)
    if body.previous is None:
        return None
    proven = ca.previous_connection(
        body.previous.certificate, body.previous.signature, body.csr, settings.ca_cert_path
    )
    if proven is None:
        return None
    common_name, serial = proven
    endpoint = _named(session, common_name)
    if endpoint is None:
        return None
    # A certificate that was replaced since proves nothing any more: it may be an old copy.
    current = endpoint.cert_serial is None or serial in (
        endpoint.cert_serial, endpoint.new_cert_serial
    )
    return endpoint if current else None


def _code_out(entry: EnrollmentCode, server_url: str) -> EnrollCodeOut:
    return EnrollCodeOut(
        id=entry.id, code=entry.code, common_name=entry.common_name, label=entry.label,
        endpoint_id=entry.endpoint_id,
        expires_in_seconds=max(0, int(entry.expires_at - time.monotonic())),
        server_url=server_url, command=_command(entry.code, server_url),
    )
