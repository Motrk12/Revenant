"""Pydantic request/response models for the agent and dashboard APIs."""

from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

MODEL_KINDS = ("static", "network", "behaviour")


def _as_utc(value: datetime) -> datetime:
    """SQLite hands back naive datetimes; everything is stored as UTC, so say so on the way out.
    Without the offset a browser reads them as local time and every "last seen" is hours off."""
    return value if value.tzinfo else value.replace(tzinfo=UTC)


UtcDatetime = Annotated[datetime, AfterValidator(_as_utc)]


# --------------------------------------------------------------------------- agent -> backend
class EventIn(BaseModel):
    type: str = Field(max_length=64)
    ts: datetime | None = None
    payload: dict[str, Any] = Field(default_factory=dict)


class SuspectProcessIn(BaseModel):
    """The process the agent saw write the most during a behaviour sample's window.

    Windows' file watcher never says which process wrote a file, so the agent samples every
    process's write counter instead; this is the process the control unit stops.
    """

    pid: int = Field(ge=1)
    image: str = Field(min_length=1, max_length=260)
    path: str | None = Field(default=None, max_length=1024)
    started_at: datetime | None = None
    write_bytes: int = Field(default=0, ge=0)


class FeatureSampleIn(BaseModel):
    """A feature vector (or a sequence of them) for one model to classify."""

    kind: Literal["static", "network", "behaviour"]
    # tabular: a flat list; sequence (behaviour): a list of per-step lists.
    values: list[float] | list[list[float]]
    technique_hint: str | None = None
    # For a network flow: the offending source IP, so the control unit can block it. None when the
    # PC began the conversation, a loopback address when it did with itself.
    source_ip: str | None = None
    # For a behaviour sample: who did the writing (agents older than this send none).
    suspect: SuspectProcessIn | None = None


class FoundFileIn(BaseModel):
    """A file the agent copied to the vault because it was there, not because it saw it change:
    from before protection began, or changed while the agent was not running."""

    path: str = Field(min_length=1)
    sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    size_bytes: int = Field(ge=0)
    high_entropy_ratio: float = Field(ge=0, le=1)
    format: str = Field(default="", max_length=16)
    changed_at: datetime | None = None  # when the file was last written


class BackupStatus(BaseModel):
    """How far a PC is with copying the files it already had."""

    # checking (comparing the folders with what is stored) | copying | waiting (see `problem`) |
    # done
    state: str = Field(max_length=16)
    files_total: int = Field(default=0, ge=0)
    files_stored: int = Field(default=0, ge=0)
    bytes_total: int = Field(default=0, ge=0)
    bytes_stored: int = Field(default=0, ge=0)
    unreadable: int = Field(default=0, ge=0)  # in use, or the agent may not read them
    cloud_only: int = Field(default=0, ge=0)  # not on the PC's disk; copying would download them
    problem: str | None = Field(default=None, max_length=500)


class EventBatchIn(BaseModel):
    hostname: str | None = Field(default=None, max_length=255)
    os_version: str | None = Field(default=None, max_length=255)
    agent_version: str | None = Field(default=None, max_length=64)
    events: list[EventIn] = Field(default_factory=list)
    features: list[FeatureSampleIn] = Field(default_factory=list)
    # Seconds since the agent captured this batch, measured on the agent's own clock at sending
    # (so the two machines' clocks never need to agree). Large for a batch kept on disk while the
    # server was unreachable; agents older than this send none.
    age_seconds: float | None = Field(default=None, ge=0)
    # The process that wrote the most since the files in this batch began to change. Sent with any
    # batch that carries file content, so a burst too short for the behaviour model still names one.
    suspect: SuspectProcessIn | None = None
    # What the agent copied by going through its folders (services/first_backup.py).
    found: list[FoundFileIn] = Field(default_factory=list, max_length=5000)
    backup: BackupStatus | None = None
    # Which key the agent has for the vault (services/identity.py: fingerprint), never the key.
    vault_key: str | None = Field(default=None, max_length=64)


class DetectionSummary(BaseModel):
    id: int
    model_kind: str
    verdict: str
    score: float
    technique: str | None = None


class EventBatchResult(BaseModel):
    endpoint_id: int
    accepted_events: int
    detections: list[DetectionSummary]
    # Samples the loaded model could not take (wrong shape), so nothing was decided about them.
    rejected_samples: list[str] = []
    # Names the database and the vault the PC's backups are in. When it changes, they are not in
    # there any more and the agent copies everything again.
    backup_set: str | None = None
    # This server's own folder, for an agent on the same computer: not to be watched or copied.
    server_data: str | None = None
    # The key this PC is to use for the vault from now on, when it has another one.
    vault_token: str | None = None


class CommandAckIn(BaseModel):
    command_id: int
    success: bool
    result: str | None = None


class AckResult(BaseModel):
    command_id: int
    status: str


# --------------------------------------------------------------------------- backend -> agent
class CommandOut(BaseModel):
    id: int
    kind: str
    target: str
    args: dict[str, Any]
    signed_payload: str  # base64 canonical JSON that was signed
    signature: str  # base64 Ed25519 signature


class CommandList(BaseModel):
    commands: list[CommandOut]


# --------------------------------------------------------------------------- dashboard
class EndpointOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    hostname: str
    # The identity name given when the PC was enrolled (its certificate's common name).
    client_cn: str | None = None
    os_version: str
    status: str  # "disconnected" while it is, whatever it was before
    agent_version: str
    last_seen: UtcDatetime | None
    disconnected_at: UtcDatetime | None = None
    # False while its agent still stores backups with the key that all PCs used to share.
    own_vault_key: bool = False
    backup: BackupStatus | None = None

    @model_validator(mode="after")
    def _say_disconnected(self) -> "EndpointOut":
        if self.disconnected_at is not None:
            self.status = "disconnected"
        return self


class AlertOut(BaseModel):
    id: int
    severity: str
    acknowledged: bool
    created_at: UtcDatetime
    detection_id: int
    verdict: str
    score: float
    technique: str | None
    endpoint_id: int


# --------------------------------------------------------------------------- sign-in
class SessionOut(BaseModel):
    """Who this browser is signed in as. `auth_required` is false when no operator token is set."""

    role: Literal["admin", "endpoint"] | None
    username: str | None = None
    endpoint_id: int | None = None
    hostname: str | None = None
    auth_required: bool
    # Account management works only from the management server itself.
    from_host: bool


class AdminLoginIn(BaseModel):
    token: str = Field(min_length=1, max_length=512)


class EndpointLoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class AccountIn(BaseModel):
    username: str = Field(pattern=r"^[A-Za-z0-9._-]{3,64}$")
    password: str = Field(min_length=8, max_length=256)
    endpoint_id: int


class AccountOut(BaseModel):
    id: int
    username: str
    endpoint_id: int
    hostname: str
    client_cn: str | None = None  # the endpoint's enrollment name
    created_at: UtcDatetime


class MyDetectionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    model_kind: str
    verdict: str
    score: float
    technique: str | None
    ts: UtcDatetime
    dismissed: bool


class MyIncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    severity: str
    state: str
    title: str
    opened_at: UtcDatetime
    resolved_at: UtcDatetime | None


class MyRecoveryOut(BaseModel):
    files_total: int
    restored: int
    hash_mismatch: int
    no_clean_version: int
    failed: int
    changed_since: int  # saved again after the attack, so they were left as they are
    pending: int  # still being worked on


class MyEndpointOut(BaseModel):
    """Everything an endpoint account may see: its own endpoint, nothing about any other."""

    endpoint: "EndpointOut"
    detections: list[MyDetectionOut]
    incidents: list[MyIncidentOut]
    recovery: MyRecoveryOut


# --------------------------------------------------------------------------- endpoint enrollment
class EnrollCodeIn(BaseModel):
    """Admin creates a one-time code. `name` becomes the certificate common name (the endpoint's
    identity); left out, a random one is used. `label` is a free-text note for the admin.
    `endpoint_id` makes it a code for a PC that is known already: whoever uses it becomes that PC,
    with its history and its backups."""

    name: str | None = Field(default=None, pattern=r"^[A-Za-z0-9._-]{3,64}$")
    label: str = Field(default="", max_length=120)
    endpoint_id: int | None = None


class EnrollCodeOut(BaseModel):
    id: str
    code: str  # shown once, at creation
    common_name: str
    label: str
    endpoint_id: int | None = None  # the known PC it is for
    expires_in_seconds: int
    server_url: str  # the management server address to pass the agent, best guess
    command: str  # the one line to run on the endpoint


class EnrollCodeRow(BaseModel):
    id: str
    common_name: str
    label: str
    endpoint_id: int | None = None
    expires_in_seconds: int
    state: str  # active | used | expired


class EnrollInfoOut(BaseModel):
    """Public: what the sign-in page shows about setting up a new endpoint."""

    download_available: bool
    download_url: str | None
    enroll_url: str


class PreviousConnection(BaseModel):
    """How a PC that was connected before shows that it is the same one: the certificate it had, and
    this request signed with the key that belongs to it (security/ca.py: previous_connection)."""

    certificate: str = Field(min_length=1, max_length=8192)  # PEM
    signature: str = Field(min_length=1, max_length=1024)  # base64


class EnrollRequestIn(BaseModel):
    code: str = Field(min_length=1, max_length=64)
    csr: str = Field(min_length=1, max_length=8192)  # PEM certificate signing request
    previous: PreviousConnection | None = None


class EnrollResultOut(BaseModel):
    """Everything the agent needs to connect, in return for a valid code and CSR."""

    common_name: str
    certificate_pem: str
    ca_pem: str
    command_signing_pub_pem: str
    vault_token: str
    backend_url: str
    vault_url: str
    # True when the server knew this PC: its history and its backups go on.
    reconnected: bool = False
    warning: str | None = None


class RestoreOut(BaseModel):
    """What an operator restore planned: one restore command per file with a clean version."""

    incident_id: int
    files: int
    restoring: int
    waiting: int = 0  # the vault did not answer; tried again by itself
    no_clean_version: int
    failed: int


class ActionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    kind: str
    target: str
    program: str | None = None
    result: str
    autonomous: bool
    ts: UtcDatetime


class RecoveryJobOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    status: str
    total_files: int
    restored_files: int


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    endpoint_id: int
    severity: str
    state: str
    title: str
    opened_at: UtcDatetime
    resolved_at: UtcDatetime | None
    # How many of this incident's actions are held for operator approval. State alone is not enough:
    # in semi_auto the attack is stopped (so the incident is "responding") while the delete actions
    # still wait, and the dashboard must not hide those.
    actions_awaiting_approval: int = 0
    # What it was, in one line (services/incident_summary.py).
    verdict: str | None = None
    technique: str | None = None
    score: float | None = None
    source_ip: str | None = None
    program: str | None = None
    steps: dict[str, dict[str, int]] = Field(default_factory=dict)
    files_total: int = 0
    files_restored: int = 0
    stopped_seconds: float | None = None
    false_alarm: bool = False


class IncidentDetail(IncidentOut):
    actions: list[ActionOut] = Field(default_factory=list)
    recovery_jobs: list[RecoveryJobOut] = Field(default_factory=list)


class AssistantTurn(BaseModel):
    role: Literal["user", "assistant"]
    content: str = Field(max_length=2000)


class AssistantAskIn(BaseModel):
    """A question about an incident. Sanitised before it reaches the model."""

    question: str = Field(max_length=500)
    history: list[AssistantTurn] = Field(default_factory=list, max_length=16)


class AssistantOut(BaseModel):
    """The assistant's reply. ``answer`` is display text only and never gates a decision.

    ``context`` is the sanitised, metadata-only view the explanation was built from, returned even
    when the model is unavailable so the incident view can always show the audit log.
    """

    incident_id: int
    available: bool
    answer: str | None = None
    reason: str = ""
    model: str = ""
    disclaimer: str = ""
    context: dict[str, Any] = Field(default_factory=dict)


class ModeOut(BaseModel):
    # semi_auto sits between the two: everything reversible is immediate, only irreversible
    # deletion waits for approval. See services/policy.py for the per-action table.
    mode: Literal["autonomous", "semi_auto", "manual"]


# --------------------------------------------------------------------------- appliance console
class ActionOutWithIncident(BaseModel):
    """An audit-log entry, with the incident it belongs to, for the console's Logs and Firewall
    pages. Carries the chain fields so the operator can see the log really is chained."""

    model_config = ConfigDict(from_attributes=True)
    id: int
    incident_id: int
    kind: str
    target: str
    program: str | None = None
    result: str
    autonomous: bool
    ts: UtcDatetime
    detection_id: int | None = None
    prev_hash: str | None = None
    entry_hash: str | None = None


class PolicyOut(BaseModel):
    """The response policy as the console displays it. Read-only: editing thresholds from the web
    needs a settings table and an audit entry per change (docs/planned-features.md, feature 3)."""

    mode: Literal["autonomous", "semi_auto", "manual"]
    alert_threshold: float
    respond_threshold: float
    rate_limit_max_commands: int
    rate_limit_window_seconds: int
    critical_processes: list[str]
    # Run other people's code: stopped like any program, never moved to quarantine.
    script_hosts: list[str] = Field(default_factory=list)
    irreversible_actions: list[str]
    editable: bool = False


class SystemOut(BaseModel):
    """Status-page facts: what is loaded, reachable and configured on this server."""

    version: str
    models_loaded: list[str]
    signing_key_loaded: bool
    vault_configured: bool
    mtls_enforced: bool
    operator_auth_enabled: bool
    database_ok: bool


class ConfigOut(BaseModel):
    system: SystemOut
    policy: PolicyOut
