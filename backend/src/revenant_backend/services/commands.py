"""Issuing, delivering and acknowledging signed agent commands."""

import secrets
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from revenant_backend.models import Action, Command
from revenant_backend.security.signing import CommandSigner, build_command_body

# Commands the agent knows how to execute (kept in sync with the agent's command handler).
COMMAND_KINDS = ("terminate", "quarantine", "isolate", "delete", "restore", "block_ip")


def issue_command(
    session: Session,
    signer: CommandSigner,
    *,
    endpoint_id: int,
    kind: str,
    target: str = "",
    args: dict | None = None,
    action: Action | None = None,
) -> Command:
    """Build, sign and persist a command for an endpoint to fetch. Returns the pending Command."""
    if kind not in COMMAND_KINDS:
        raise ValueError(f"unknown command kind: {kind}")
    args = args or {}
    body = build_command_body(
        endpoint_id=endpoint_id, kind=kind, target=target, args=args, nonce=secrets.token_hex(16)
    )
    signed_payload, signature = signer.sign(body)
    command = Command(
        endpoint_id=endpoint_id,
        action_id=action.id if action else None,
        kind=kind,
        target=target,
        args=args,
        signed_payload=signed_payload,
        signature=signature,
        status="pending",
    )
    session.add(command)
    session.flush()
    return command


def pending_for_endpoint(session: Session, endpoint_id: int) -> list[Command]:
    return list(
        session.scalars(
            select(Command)
            .where(Command.endpoint_id == endpoint_id, Command.status == "pending")
            .order_by(Command.id)
        )
    )


def mark_delivered(session: Session, commands: list[Command]) -> None:
    now = datetime.now(UTC)
    for command in commands:
        command.status = "sent"
        command.delivered_at = now


def acknowledge(
    session: Session, command_id: int, success: bool, result: str | None
) -> Command | None:
    command = session.get(Command, command_id)
    if command is None:
        return None
    command.status = "acked"
    command.success = success
    command.result = result
    command.acked_at = datetime.now(UTC)
    if command.action_id is not None:
        action = session.get(Action, command.action_id)
        if action is not None:
            action.result = "ok" if success else "failed"
    return command
