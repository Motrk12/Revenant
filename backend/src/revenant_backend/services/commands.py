"""Issuing, delivering and acknowledging signed agent commands.

An order is `pending` until the PC asks for it, `sent` until the PC says what came of it, then
`acked`. The network may lose either half of that exchange, so an order the PC never answered is
sent again when it next asks. Every hand-over after the first carries a new signature: the agent
refuses one it has already seen, and one made more than 15 minutes ago, which is also why an order
that waited for a PC to be switched on is signed again on its way out. The order keeps its id, and
an agent that already carried it out answers with what it did then instead of doing it twice.

Waiting has limits: what an order was decided on does not stay true while a PC is switched off. One
that is too old is closed as `expired`, and a delete goes back to waiting for a human.
"""

import base64
import json
import secrets
from collections.abc import Collection
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session, defer

from revenant_backend.models import Action, Command, Incident
from revenant_backend.security.signing import CommandSigner, build_command_body

# Commands the agent knows how to execute (kept in sync with the agent's command handler).
COMMAND_KINDS = ("terminate", "quarantine", "isolate", "delete", "restore", "block_ip")

# Sign again when the signature is older than this at hand-over. The agent's own limit is 15 minutes
# (CommandGuard), counted on its clock, so there is room for the two clocks to disagree.
SIGNATURE_LIFETIME = timedelta(minutes=5)
# How long the PC gets to answer before its next request for orders means the answer was lost. An
# agent from before 0.2 asks again only once it has dealt with everything it was given; a newer one
# asks at once, so that a stop order never waits behind a long restore, and names the orders it is
# still working on.
ANSWER_GRACE = timedelta(seconds=10)
# Restores a PC has at the same time. The others stay pending until some of these are done.
RESTORES_AT_ONCE = 200
MAX_DELIVERIES = 5
REPEAT_WITHIN = timedelta(hours=1)

# How long an order stays valid. A process has ended by then, or its number belongs to another.
TERMINATE_WITHIN = timedelta(minutes=10)
# What this server decided by itself, and what a person did.
AUTOMATIC_WITHIN = timedelta(hours=1)
APPROVED_WITHIN = timedelta(hours=24)
# A restore: the agent leaves a file alone that was saved since. One from before 0.2, which gets
# the content inside the order, does not look.
RESTORE_WITHIN = timedelta(hours=24)
RESTORE_UNCHECKED_WITHIN = timedelta(minutes=15)

RESULT_EXPIRED = "expired"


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
        args=stored_args(args),
        signed_payload=signed_payload,
        signature=signature,
        signed_at=datetime.now(UTC),
        status="pending",
    )
    session.add(command)
    session.flush()
    return command


def stored_args(args: dict) -> dict:
    """The arguments as kept beside the signed command. A restore's file content is only in the
    signed payload, which is what the agent executes: a second copy here doubled the database and
    every delivery, and the rows grew so large that finding the pending commands slowed down."""
    if "content_base64" not in args:
        return args
    kept = {k: v for k, v in args.items() if k != "content_base64"}
    return kept | {"content_bytes": len(base64.b64decode(args["content_base64"]))}


def _utc(ts: datetime | None) -> datetime | None:
    """SQLite hands back naive datetimes; everything is stored in UTC."""
    return ts if ts is None or ts.tzinfo else ts.replace(tzinfo=UTC)


def _sign_again(signer: CommandSigner, command: Command, now: datetime) -> None:
    """The same order under a new signature: only the nonce and the time of signing change."""
    args = json.loads(base64.b64decode(command.signed_payload))["args"]
    if command.kind == "restore" and now - _utc(command.issued_at) > SIGNATURE_LIFETIME:
        # The PC may have been in use without a connection to this server: see services/recovery.py.
        since = _utc(command.issued_at).isoformat(timespec="seconds")
        args = {"not_if_saved_after": since} | args
    body = build_command_body(
        endpoint_id=command.endpoint_id, kind=command.kind, target=command.target, args=args,
        nonce=secrets.token_hex(16),
    )
    command.signed_payload, command.signature = signer.sign(body)
    command.signed_at = now


def _action(session: Session, command: Command) -> Action | None:
    return session.get(Action, command.action_id) if command.action_id is not None else None


def _valid_for(session: Session, command: Command) -> timedelta:
    if command.kind == "terminate":
        return TERMINATE_WITHIN
    if command.kind == "restore":
        return RESTORE_WITHIN if "version_id" in command.args else RESTORE_UNCHECKED_WITHIN
    action = _action(session, command)
    return AUTOMATIC_WITHIN if action is None or action.autonomous else APPROVED_WITHIN


def _too_old(session: Session, command: Command, now: datetime) -> bool:
    """Whether an order the PC has not answered must not be handed over any more."""
    age = now - _utc(command.issued_at)
    if command.status == "sent" and (
        command.deliveries >= MAX_DELIVERIES or age > REPEAT_WITHIN
    ):
        return True
    return age > _valid_for(session, command)


def _expire(session: Session, command: Command) -> None:
    received = command.status == "sent"
    command.status = "expired"
    command.success = False
    command.result = "the PC did not answer" if received else "too old to carry out safely"
    action = _action(session, command)
    if action is not None and action.result == "pending":
        incident = session.get(Incident, action.incident_id)
        ask_again = command.kind == "delete" and incident.state != "resolved"
        action.result = "awaiting_approval" if ask_again else RESULT_EXPIRED


def collect(
    session: Session, signer: CommandSigner | None, endpoint_id: int, now: datetime | None = None,
    *, working: Collection[int] = (),
) -> tuple[list[Command], list[Command]]:
    """What the PC should carry out now, and the orders given up on: ``(due, expired)``.

    Due are its new orders, and those it was given before whose answer never arrived, except the
    ones it says it is still `working` on. They are marked as handed over, so call this only with a
    reply about to be sent.
    """
    now = now or datetime.now(UTC)
    due: list[Command] = []
    expired: list[Command] = []
    unanswered = session.scalars(
        select(Command)
        .options(defer(Command.signed_payload))  # an old agent's restore holds a whole file
        .where(Command.endpoint_id == endpoint_id, Command.status.in_(("pending", "sent")))
        .execution_options(populate_existing=True)  # a long poll looks again and again
    )
    # Sorted here: asked to, SQLite would walk all of the PC's orders by id, large rows included.
    commands = sorted(unanswered, key=lambda c: c.id)
    # Counted anew on every look of a long poll: some may have been answered since it began.
    restores = sum(1 for c in commands if c.id in working)
    for command in commands:
        signed_at = _utc(command.signed_at) or _utc(command.issued_at)
        repeat = command.status == "sent"
        if repeat and command.id in working:
            continue
        if repeat and now - max(signed_at, _utc(command.delivered_at) or signed_at) < ANSWER_GRACE:
            continue  # it may still be working on it
        if _too_old(session, command, now):
            _expire(session, command)
            expired.append(command)
            continue
        if command.kind == "restore":
            if restores >= RESTORES_AT_ONCE:
                continue
            restores += 1
        if repeat or now - signed_at > SIGNATURE_LIFETIME:
            if signer is None:
                continue  # the agent would refuse the old signature
            _sign_again(signer, command, now)
        command.status = "sent"
        command.delivered_at = command.delivered_at or now
        command.deliveries += 1
        due.append(command)
    return due, expired


def acknowledge(
    session: Session, endpoint_id: int, command_id: int, success: bool, result: str | None
) -> Command | None:
    """Record what the agent did. None when the command is unknown or belongs to another PC, which
    must not be able to mark an order as carried out that it was never given."""
    command = session.get(Command, command_id)
    if command is None or command.endpoint_id != endpoint_id:
        return None
    command.status = "acked"
    command.success = success
    command.result = result
    command.acked_at = datetime.now(UTC)
    action = _action(session, command)
    if action is not None:
        action.result = "ok" if success else "failed"
    return command
