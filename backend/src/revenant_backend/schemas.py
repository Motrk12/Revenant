"""Pydantic request/response models for the agent and dashboard APIs."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

MODEL_KINDS = ("static", "network", "behaviour")


# --------------------------------------------------------------------------- agent -> backend
class EventIn(BaseModel):
    type: str = Field(max_length=64)
    ts: datetime | None = None
    payload: dict[str, Any] = Field(default_factory=dict)


class FeatureSampleIn(BaseModel):
    """A feature vector (or a sequence of them) for one model to classify."""

    kind: Literal["static", "network", "behaviour"]
    # tabular: a flat list; sequence (behaviour): a list of per-step lists.
    values: list[float] | list[list[float]]
    technique_hint: str | None = None
    # For a network flow: the offending source IP, so the control unit can block it.
    source_ip: str | None = None


class EventBatchIn(BaseModel):
    hostname: str | None = Field(default=None, max_length=255)
    os_version: str | None = Field(default=None, max_length=255)
    agent_version: str | None = Field(default=None, max_length=64)
    events: list[EventIn] = Field(default_factory=list)
    features: list[FeatureSampleIn] = Field(default_factory=list)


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
    os_version: str
    status: str
    agent_version: str
    last_seen: datetime | None


class AlertOut(BaseModel):
    id: int
    severity: str
    acknowledged: bool
    created_at: datetime
    detection_id: int
    verdict: str
    score: float
    technique: str | None
    endpoint_id: int


class ActionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    kind: str
    target: str
    result: str
    autonomous: bool
    ts: datetime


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
    opened_at: datetime
    resolved_at: datetime | None


class IncidentDetail(IncidentOut):
    actions: list[ActionOut] = Field(default_factory=list)
    recovery_jobs: list[RecoveryJobOut] = Field(default_factory=list)


class ModeOut(BaseModel):
    # semi_auto sits between the two: everything reversible is immediate, only irreversible
    # deletion waits for approval. See services/policy.py for the per-action table.
    mode: Literal["autonomous", "semi_auto", "manual"]
