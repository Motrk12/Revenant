"""ORM models for the schema in CLAUDE.md, plus a ``commands`` table for the agent command channel.

Portable column types (String/JSON/DateTime) so the same models run on PostgreSQL in production and
on SQLite in unit tests.
"""

from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    false,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from revenant_backend.db import Base


def _now() -> datetime:
    return datetime.now(UTC)


class Endpoint(Base):
    __tablename__ = "endpoints"

    id: Mapped[int] = mapped_column(primary_key=True)
    # A label, not an identity (that is client_cn): a re-enrolled PC reports the same name again.
    hostname: Mapped[str] = mapped_column(String(255), index=True)
    os_version: Mapped[str] = mapped_column(String(255), default="")
    # healthy | suspicious | infected | quarantined | restoring | recovered
    status: Mapped[str] = mapped_column(String(32), default="healthy")
    agent_version: Mapped[str] = mapped_column(String(64), default="")
    # Common name of the agent's mTLS client certificate; how a connection maps to this endpoint.
    client_cn: Mapped[str | None] = mapped_column(
        String(255), unique=True, index=True, default=None
    )
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    # Which certificate speaks for this PC (services/identity.py), as the serial number in hex.
    # Null: any that our CA signed for its name, as for a PC that was set up by hand.
    cert_serial: Mapped[str | None] = mapped_column(String(64), default=None)
    # Issued when the PC was connected again, and not seen yet: the old one counts until then.
    new_cert_serial: Mapped[str | None] = mapped_column(String(64), default=None)
    # Set while the admin has this PC disconnected. Its history and its backups stay.
    disconnected_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), default=None
    )
    # Which of this PC's vault keys counts: the vault refuses those with a lower number.
    vault_generation: Mapped[int] = mapped_column(default=0, server_default="0")
    # Whether its agent stores backups with that key, or still with the one all PCs used to share.
    own_vault_key: Mapped[bool] = mapped_column(default=False, server_default=false())
    # How far the copy of the files it already had has come, as its agent last said
    # (schemas.BackupStatus); null for an agent that makes none.
    backup: Mapped[dict | None] = mapped_column(JSON, default=None)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    events: Mapped[list["Event"]] = relationship(back_populates="endpoint")


class Event(Base):
    __tablename__ = "events"

    id: Mapped[int] = mapped_column(primary_key=True)
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("endpoints.id"), index=True)
    type: Mapped[str] = mapped_column(String(64), index=True)  # file | process | flow | ...
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, default=_now)
    payload: Mapped[dict] = mapped_column(JSON, default=dict)

    endpoint: Mapped[Endpoint] = relationship(back_populates="events")
    detections: Mapped[list["Detection"]] = relationship(back_populates="event")


class Detection(Base):
    __tablename__ = "detections"

    id: Mapped[int] = mapped_column(primary_key=True)
    event_id: Mapped[int | None] = mapped_column(ForeignKey("events.id"), index=True, default=None)
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("endpoints.id"), index=True)
    model_kind: Mapped[str] = mapped_column(String(32))  # static | network | behaviour
    verdict: Mapped[str] = mapped_column(String(64), index=True)
    score: Mapped[float] = mapped_column(Float)  # threat score 1 - P(benign)
    technique: Mapped[str | None] = mapped_column(String(32), default=None)  # MITRE ATT&CK id
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, default=_now)
    # The verdict is what the model said. True: it is no attack, because the server found nothing
    # that bears it out (services/corroboration.py), or because a person said so (closing.py).
    dismissed: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())

    event: Mapped["Event | None"] = relationship(back_populates="detections")
    alert: Mapped["Alert | None"] = relationship(back_populates="detection", uselist=False)


class Incident(Base):
    __tablename__ = "incidents"

    id: Mapped[int] = mapped_column(primary_key=True)
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("endpoints.id"), index=True)
    severity: Mapped[str] = mapped_column(String(16), default="medium")  # low|medium|high|critical
    # open | suspicious | responding | recovering | resolved
    state: Mapped[str] = mapped_column(String(32), default="open", index=True)
    title: Mapped[str] = mapped_column(String(255), default="")
    opened_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)

    actions: Mapped[list["Action"]] = relationship(
        back_populates="incident", order_by="Action.id"
    )
    recovery_jobs: Mapped[list["RecoveryJob"]] = relationship(back_populates="incident")


class Action(Base):
    """One step the control unit took. Append-only, hash-chained (chaining in Prompt 4)."""

    __tablename__ = "actions"

    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), index=True)
    kind: Mapped[str] = mapped_column(String(32))  # terminate|quarantine|isolate|delete|restore|...
    target: Mapped[str] = mapped_column(String(1024), default="")
    result: Mapped[str] = mapped_column(String(32), default="pending")  # pending|ok|failed|rejected
    # What a held order needs when a person releases it (the program a PID stood for). Not hashed.
    args: Mapped[dict | None] = mapped_column(JSON, default=None)
    autonomous: Mapped[bool] = mapped_column(Boolean, default=True)
    detection_id: Mapped[int | None] = mapped_column(
        ForeignKey("detections.id"), default=None
    )
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    prev_hash: Mapped[str | None] = mapped_column(String(64), default=None)
    entry_hash: Mapped[str | None] = mapped_column(String(64), default=None)

    incident: Mapped[Incident] = relationship(back_populates="actions")

    @property
    def program(self) -> str | None:
        """The name of the program a step is about, where the target is only its number."""
        return (self.args or {}).get("image")


class Command(Base):
    """Signed command queued for an agent to fetch (GET /commands) and acknowledge (POST /ack)."""

    __tablename__ = "commands"
    # A restore carries a whole file in its signed payload. The two lookups on every poll and every
    # response (what is pending for a PC, and how many orders it got recently) are answered from
    # these indexes alone, without reading past those large rows.
    __table_args__ = (
        Index("ix_commands_endpoint_status", "endpoint_id", "status", "id"),
        Index("ix_commands_endpoint_issued", "endpoint_id", "issued_at", "kind"),
    )

    id: Mapped[int] = mapped_column(primary_key=True)
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("endpoints.id"), index=True)
    action_id: Mapped[int | None] = mapped_column(ForeignKey("actions.id"), default=None)
    kind: Mapped[str] = mapped_column(String(32))
    target: Mapped[str] = mapped_column(String(1024), default="")
    args: Mapped[dict] = mapped_column(JSON, default=dict)
    # The canonical bytes that were signed (base64) and the detached Ed25519 signature (base64).
    signed_payload: Mapped[str] = mapped_column(Text)
    signature: Mapped[str] = mapped_column(Text)
    # pending | sent | acked | expired (never carried out, or never answered)
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)
    success: Mapped[bool | None] = mapped_column(Boolean, default=None)
    result: Mapped[str | None] = mapped_column(Text, default=None)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    acked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    # How often it was handed to the agent: one whose answer was lost is sent again. Each time it
    # is signed anew, because the agent refuses a signature that is old or was used before.
    deliveries: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    signed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)


class FileVersion(Base):
    """Metadata for a file version the agent pushed to the vault (bytes stay in the vault)."""

    __tablename__ = "file_versions"
    # "What do we have of this file" is asked for every report, and one PC can have 100,000 files.
    # No index on endpoint_id alone beside it: SQLite would prefer that one, and read every row.
    __table_args__ = (Index("ix_file_versions_endpoint_path", "endpoint_id", "path"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("endpoints.id"))
    path: Mapped[str] = mapped_column(String(1024), index=True)
    sha256: Mapped[str] = mapped_column(String(64), index=True)
    # SQLite's one integer type holds any size; naming it BIGINT there would only confuse Alembic.
    size_bytes: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), default=0
    )
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True, default=_now)
    # Share of the version's 4 KB blocks that look random, as the agent measured it.
    high_entropy_ratio: Mapped[float | None] = mapped_column(Float, default=None)
    # The format its first bytes showed ("zip", "pdf", ...), "" when they matched none, null when
    # the agent did not say. Compressed formats look random too; encryption removes the format.
    format: Mapped[str | None] = mapped_column(String(16), default=None)
    # The file whose ordinary content this random-looking version took the place of: its own path,
    # or the name it had before. Null for every normal save. See services/encryption_rule.py.
    replaces: Mapped[str | None] = mapped_column(String(1024), default=None)
    # Copied because the file was already there, not because it changed (services/first_backup.py).
    # `ts` is then when the file was last written, not when it was copied.
    first_backup: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())


class RuntimeSetting(Base):
    """A setting the operator changes while the system runs. The console and the agent API are
    separate processes, so it has to live where both can see it."""

    __tablename__ = "runtime_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(String(255))
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, onupdate=_now
    )


class RecoveryJob(Base):
    __tablename__ = "recovery_jobs"

    id: Mapped[int] = mapped_column(primary_key=True)
    incident_id: Mapped[int] = mapped_column(ForeignKey("incidents.id"), index=True)
    # pending | running | done | completed_with_errors
    status: Mapped[str] = mapped_column(String(32), default="pending")
    total_files: Mapped[int] = mapped_column(Integer, default=0)
    restored_files: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    # What "clean" meant when this recovery was planned, for the files that are tried again later.
    attack_started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), default=None
    )
    evidence_from: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)

    incident: Mapped[Incident] = relationship(back_populates="recovery_jobs")
    files: Mapped[list["RecoveryFile"]] = relationship(
        back_populates="job", order_by="RecoveryFile.id"
    )


class RecoveryFile(Base):
    """Per-file state within a recovery job: the clean version chosen and its outcome."""

    __tablename__ = "recovery_files"

    id: Mapped[int] = mapped_column(primary_key=True)
    job_id: Mapped[int] = mapped_column(ForeignKey("recovery_jobs.id"), index=True)
    path: Mapped[str] = mapped_column(String(1024))
    clean_version: Mapped[int | None] = mapped_column(Integer, default=None)
    clean_sha256: Mapped[str | None] = mapped_column(String(64), default=None)
    # pending (held for a human) | waiting (tried again later, see `detail`) | restoring |
    # restored | changed_since (saved again after the attack, left alone) | failed |
    # no_clean_version | hash_mismatch
    status: Mapped[str] = mapped_column(String(32), default="pending", index=True)
    restored_sha256: Mapped[str | None] = mapped_column(String(64), default=None)
    command_id: Mapped[int | None] = mapped_column(
        ForeignKey("commands.id"), index=True, default=None
    )
    # How often the PC was told to restore it, and why it is not back yet, in plain words.
    attempts: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    detail: Mapped[str | None] = mapped_column(String(255), default=None)
    # While it waits: when it is tried next, and when trying stops.
    next_try_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)
    give_up_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), default=None)

    job: Mapped[RecoveryJob] = relationship(back_populates="files")


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(primary_key=True)
    detection_id: Mapped[int] = mapped_column(ForeignKey("detections.id"), index=True)
    severity: Mapped[str] = mapped_column(String(16), default="medium")
    acknowledged: Mapped[bool] = mapped_column(Boolean, default=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)

    detection: Mapped[Detection] = relationship(back_populates="alert")


class EndpointAccount(Base):
    """A sign-in for one endpoint's own status page. Only the network admin creates them, and only
    from the server itself; the password is stored as a scrypt hash (security/passwords.py)."""

    __tablename__ = "endpoint_accounts"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    endpoint_id: Mapped[int] = mapped_column(ForeignKey("endpoints.id"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
