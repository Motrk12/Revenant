"""Agent-facing API (mutual TLS). Every route resolves the caller from its client certificate."""

import asyncio

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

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
from revenant_backend.models import Endpoint
from revenant_backend.schemas import (
    AckResult,
    CommandAckIn,
    CommandList,
    CommandOut,
    EventBatchIn,
    EventBatchResult,
)
from revenant_backend.security.signing import CommandSigner
from revenant_backend.services import commands as command_service
from revenant_backend.services import recovery
from revenant_backend.services.ingest import ingest_batch
from revenant_backend.services.runtime import Runtime

router = APIRouter(prefix="/api/v1", tags=["agent"])


@router.post("/events", response_model=EventBatchResult)
async def post_events(
    batch: EventBatchIn,
    endpoint: Endpoint = Depends(require_agent),
    session: Session = Depends(get_session),
    host: InferenceHost = Depends(get_inference_host),
    settings: Settings = Depends(get_settings),
    runtime: Runtime = Depends(get_runtime),
    signer: CommandSigner | None = Depends(get_signer),
    vault=Depends(get_vault),
) -> EventBatchResult:
    result, notifications = ingest_batch(
        session, host, settings, runtime, signer, endpoint, batch, vault=vault
    )
    for message in notifications:
        await runtime.hub.publish(message)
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
    wait: bool = Query(default=False, description="long-poll until a command is available"),
    endpoint: Endpoint = Depends(require_agent),
    session: Session = Depends(get_session),
    settings: Settings = Depends(get_settings),
) -> CommandList:
    deadline = asyncio.get_event_loop().time() + settings.command_poll_seconds
    while True:
        pending = command_service.pending_for_endpoint(session, endpoint.id)
        if pending or not wait or asyncio.get_event_loop().time() >= deadline:
            command_service.mark_delivered(session, pending)
            return _serialise(pending)
        session.commit()  # release the row snapshot before sleeping so new commands become visible
        await asyncio.sleep(0.5)
        session.expire_all()


@router.post("/commands/ack", response_model=AckResult)
def ack_command(
    ack: CommandAckIn,
    endpoint: Endpoint = Depends(require_agent),
    session: Session = Depends(get_session),
) -> AckResult:
    command = command_service.acknowledge(session, ack.command_id, ack.success, ack.result)
    if command is None or command.endpoint_id != endpoint.id:
        return AckResult(command_id=ack.command_id, status="unknown")
    # For a restore, the agent reports the SHA-256 it wrote back in `result`; verify it here.
    if command.kind == "restore" and ack.success:
        recovery.verify_restore(session, command, ack.result)
    return AckResult(command_id=command.id, status=command.status)
