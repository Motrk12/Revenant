"""Event-batch ingestion: persist events, mirror file-version metadata, classify features.

This is the detection path P3 requires: every batch is run through the inference host and each
feature sample becomes a detection row with a verdict and threat score. Turning detections into
alerts, incidents and signed responses is the control unit's job (Prompt 4); here we persist a
detection and raise a plain alert when the score crosses the alert threshold.
"""

from datetime import UTC, datetime

from sqlalchemy.orm import Session

from revenant_backend.config import Settings
from revenant_backend.inference_host import InferenceHost
from revenant_backend.models import Alert, Detection, Endpoint, Event, FileVersion
from revenant_backend.schemas import (
    DetectionSummary,
    EventBatchIn,
    EventBatchResult,
)


def _severity_for(score: float, settings: Settings) -> str:
    if score >= settings.respond_threshold:
        return "critical"
    if score >= settings.alert_threshold:
        return "high"
    return "low"


def ingest_batch(
    session: Session,
    host: InferenceHost,
    settings: Settings,
    endpoint: Endpoint,
    batch: EventBatchIn,
) -> EventBatchResult:
    if batch.hostname:
        endpoint.hostname = batch.hostname
    if batch.os_version:
        endpoint.os_version = batch.os_version
    if batch.agent_version:
        endpoint.agent_version = batch.agent_version

    persisted_events: list[Event] = []
    for event_in in batch.events:
        event = Event(
            endpoint_id=endpoint.id,
            type=event_in.type,
            ts=event_in.ts or datetime.now(UTC),
            payload=event_in.payload,
        )
        session.add(event)
        persisted_events.append(event)
        if event_in.type == "file_version":
            _record_file_version(session, endpoint, event_in.payload)
    session.flush()

    detections: list[DetectionSummary] = []
    for sample in batch.features:
        outcome = host.classify(sample.kind, sample.values)
        if outcome is None:  # model kind not loaded
            continue
        detection = Detection(
            endpoint_id=endpoint.id,
            model_kind=outcome["model_kind"],
            verdict=outcome["verdict"],
            score=outcome["score"],
            technique=outcome["technique"] or sample.technique_hint,
        )
        session.add(detection)
        session.flush()
        if outcome["verdict"] != "benign" and outcome["score"] >= settings.alert_threshold:
            session.add(
                Alert(
                    detection_id=detection.id,
                    severity=_severity_for(outcome["score"], settings),
                )
            )
        detections.append(
            DetectionSummary(
                id=detection.id,
                model_kind=detection.model_kind,
                verdict=detection.verdict,
                score=detection.score,
                technique=detection.technique,
            )
        )

    return EventBatchResult(
        endpoint_id=endpoint.id,
        accepted_events=len(persisted_events),
        detections=detections,
    )


def _record_file_version(session: Session, endpoint: Endpoint, payload: dict) -> None:
    path = payload.get("path")
    sha256 = payload.get("sha256")
    if not path or not sha256:
        return
    session.add(
        FileVersion(
            endpoint_id=endpoint.id,
            path=str(path),
            sha256=str(sha256),
            size_bytes=int(payload.get("size_bytes", 0) or 0),
        )
    )
