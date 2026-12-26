"""Agent-facing API (mutual TLS). Every route resolves the caller from its client certificate."""

import asyncio
from contextlib import closing

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import StreamingResponse
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from revenant_backend.config import Settings
from revenant_backend.deps import (
    get_inference_host,
    get_runtime,
    get_session,
    get_settings,
    get_signer,
    get_vault,
    require_agent,
)
from revenant_backend.inference_host import InferenceHost
from revenant_backend.models import Command, Endpoint
from revenant_backend.schemas import (
    AckResult,
    CommandAckIn,
    CommandList,
    CommandOut,
    EventBatchIn,
    EventBatchResult,
)
from revenant_backend.security.operator_auth import from_host
from revenant_backend.security.signing import CommandSigner
from revenant_backend.services import commands as command_service
from revenant_backend.services import recovery
from revenant_backend.services.ingest import ingest_batch
from revenant_backend.services.runtime import Runtime
from revenant_backend.vault_client import VaultUnavailable, VersionDamaged

router = APIRouter(prefix="/api/v1", tags=["agent"])


@router.post("/events", response_model=EventBatchResult)
async def post_events(
    request: Request,
    batch: EventBatchIn,
    endpoint: Endpoint = Depends(require_agent),
    session: Session = Depends(get_session),
    host: InferenceHost = Depends(get_inference_host),
    settings: Settings = Depends(get_settings),
    runtime: Runtime = Depends(get_runtime),
    signer: CommandSigner | None = Depends(get_signer),
    vault=Depends(get_vault),
) -> EventBatchResult:
    # Ingest runs on a worker thread: classifying, and above all parsing a backed-up executable for
    # the static model (up to a few seconds for a large DLL), must not stall the event loop that
    # serves every other agent's requests and the commands long-poll.
    result, notifications = await run_in_threadpool(
        ingest_batch, session, host, settings, runtime, signer, endpoint, batch, vault=vault,
        scanner=request.app.state.static_scanner,
    )
    for message in notifications:
        await runtime.hub.publish(message)
    if settings.data_dir and from_host(request):
        result.server_data = str(settings.data_dir)
    return result


def _serialise(commands) -> CommandList:
    return CommandList(
        commands=[
            CommandOut(
                id=c.id,
                kind=c.kind,
                target=c.target,
                args=c.args,
                signed_payload=c.signed_payload,
                signature=c.signature,
            )
            for c in commands
        ]
    )


@router.get("/commands", response_model=CommandList)
async def get_commands(
    request: Request,
    wait: bool = Query(default=False, description="long-poll until a command is available"),
    working: str = Query(
        default="", pattern=r"^[0-9,]*$", max_length=4000,
        description="ids of the orders the PC was given and is still carrying out",
    ),
    endpoint: Endpoint = Depends(require_agent),
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings),
    signer: CommandSigner | None = Depends(get_signer),
) -> CommandList:
    endpoint_id = endpoint.id
    busy_with = frozenset(int(i) for i in working.split(",") if i)

    def check(last: bool) -> CommandList | None:
        """One look at the queue: takes a database connection and gives it back."""
        session.commit()  # saves last_seen, and ends the old snapshot so new commands are seen
        due, expired = command_service.collect(session, signer, endpoint_id, working=busy_with)
        for command in expired:
            if command.kind == "restore":
                recovery.restore_failed(session, command, command.result)
        reply = _serialise(due) if due or last else None
        session.commit()
        return reply

    # All of it on a worker thread. The first commit writes last_seen, which waits while an ingest
    # holds SQLite's write lock, and that ingest needs this event loop to finish; a connection held
    # across an await would likewise leave the loop waiting for one only it can release.
    deadline = asyncio.get_event_loop().time() + settings.command_poll_seconds
    while True:
        if await request.is_disconnected():
            return CommandList(commands=[])  # an order handed over now would reach nobody
        last = not wait or asyncio.get_event_loop().time() >= deadline
        reply = await run_in_threadpool(check, last)
        if reply is not None:
            return reply
        await asyncio.sleep(0.5)


@router.post("/commands/ack", response_model=AckResult)
def ack_command(
    ack: CommandAckIn,
    endpoint: Endpoint = Depends(require_agent),
    session: Session = Depends(get_session),
) -> AckResult:
    command = command_service.acknowledge(
        session, endpoint.id, ack.command_id, ack.success, ack.result
    )
    if command is None:
        return AckResult(command_id=ack.command_id, status="unknown")
    # For a restore, the agent reports the SHA-256 it wrote back in `result`; verify it here.
    if command.kind == "restore" and ack.success:
        recovery.verify_restore(session, command, ack.result)
    elif command.kind == "restore":
        recovery.restore_failed(session, command, ack.result)
    return AckResult(command_id=command.id, status=command.status)


@router.get("/commands/{command_id}/content")
def restore_content(
    command_id: int,
    endpoint: Endpoint = Depends(require_agent),
    session: Session = Depends(get_session),
    vault=Depends(get_vault),
) -> StreamingResponse:
    """The bytes a restore order tells this PC to write back.

    Not a way to read the vault: it answers only for a restore this server signed for this very PC,
    and only until the PC reports that order done. The agent checks what arrives against the
    SHA-256 inside the signed order.
    """
    command = session.get(Command, command_id)
    if (
        command is None or command.endpoint_id != endpoint.id
        or command.kind != "restore" or command.status != "sent"
        or "version_id" not in command.args
    ):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "no such restore is open for this PC")
    version_id, size = int(command.args["version_id"]), int(command.args["size"])
    session.commit()  # saves last_seen; no connection is held while a large file is sent
    try:
        content = vault.open_content(version_id)
    except VersionDamaged as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except VaultUnavailable as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc

    def body():
        with closing(content):
            yield from content.iter_bytes()

    return StreamingResponse(
        body(), media_type="application/octet-stream",
        headers={"Content-Length": str(size)},  # so the agent notices one that was cut short
    )
