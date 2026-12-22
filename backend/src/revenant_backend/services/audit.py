"""Append-only, hash-chained audit log over the ``actions`` table.

Every action the control unit records is linked to the previous one by a SHA-256 hash chain:
``entry_hash = sha256(prev_hash + canonical(action))``. Any later edit or deletion of an action
breaks the chain, so the log is tamper-evident. Actions are only ever appended, never updated
in place —
except a command result, which is recorded on the linked command, not by rewriting the action's
chained fields.
"""

import hashlib
from datetime import UTC, datetime

from sqlalchemy import false, func, select, update
from sqlalchemy.orm import Session

from revenant_backend.models import Action

GENESIS = ""  # prev_hash of the very first action
CHAIN_LOCK = 0x5265_7641  # any fixed number: names this lock within the database


def _ts_str(ts: datetime) -> str:
    # Format without a timezone suffix so the value hashes identically whether the DB round-trips it
    # as aware (PostgreSQL) or naive (SQLite). Timestamps are always UTC wall-clock.
    return ts.strftime("%Y-%m-%dT%H:%M:%S.%f")


def _canonical(incident_id: int, kind: str, target: str, autonomous: bool, ts: datetime,
               detection_id: int | None) -> str:
    # The immutable fields that the chain protects (result is not chained; it lands on the command).
    return f"{incident_id}|{kind}|{target}|{int(autonomous)}|{_ts_str(ts)}|{detection_id or ''}"


def _entry_hash(prev_hash: str, content: str) -> str:
    return hashlib.sha256((prev_hash + content).encode("utf-8")).hexdigest()


def last_entry_hash(session: Session) -> str:
    row = session.scalars(select(Action).order_by(Action.id.desc()).limit(1)).first()
    return row.entry_hash or GENESIS if row else GENESIS


def _lock_chain(session: Session) -> None:
    """Let one transaction at a time extend the chain, until it commits.

    The new entry's hash covers the one before it. Two transactions that read the same last entry
    would each link to it, and the log would look tampered with.
    """
    if session.get_bind().dialect.name == "postgresql":
        session.execute(select(func.pg_advisory_xact_lock(CHAIN_LOCK)))
    else:  # SQLite has one writer at a time: an update takes that role even if it matches no row
        session.execute(update(Action).where(false()).values(kind=Action.kind))


def append_action(
    session: Session,
    *,
    incident_id: int,
    kind: str,
    target: str = "",
    autonomous: bool = True,
    detection_id: int | None = None,
    result: str = "pending",
) -> Action:
    """Append a hash-chained action row and return it."""
    _lock_chain(session)
    ts = datetime.now(UTC)
    prev = last_entry_hash(session)
    content = _canonical(incident_id, kind, target, autonomous, ts, detection_id)
    action = Action(
        incident_id=incident_id,
        kind=kind,
        target=target,
        autonomous=autonomous,
        detection_id=detection_id,
        result=result,
        ts=ts,
        prev_hash=prev,
        entry_hash=_entry_hash(prev, content),
    )
    session.add(action)
    session.flush()
    return action


def verify_chain(session: Session) -> bool:
    """Recompute the chain over all actions in order; True if intact."""
    prev = GENESIS
    for action in session.scalars(select(Action).order_by(Action.id)):
        content = _canonical(
            action.incident_id, action.kind, action.target, action.autonomous, action.ts,
            action.detection_id,
        )
        if action.prev_hash != prev or action.entry_hash != _entry_hash(prev, content):
            return False
        prev = action.entry_hash
    return True
