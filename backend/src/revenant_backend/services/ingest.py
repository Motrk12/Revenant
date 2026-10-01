"""Event-batch ingestion: persist events, mirror file-version metadata, classify, then respond.

Every batch is run through the inference host; each feature sample becomes a detection with a
and threat score, which is then handed to the control unit (services/control_unit.py) to alert or
respond. Returns the API result plus any live-update messages for the caller to publish.
"""

from datetime import UTC, datetime

from sqlalchemy.orm import Session

from revenant_backend.config import Settings
from revenant_backend.inference_host import InferenceHost
from revenant_backend.models import Detection, Endpoint, Event, FileVersion
from revenant_backend.schemas import DetectionSummary, EventBatchIn, EventBatchResult
from revenant_backend.security.signing import CommandSigner
from revenant_backend.services import control_unit
from revenant_backend.services.runtime import Runtime


def _extract_targets(events: list[Event]) -> tuple[dict | None, list[str]]:
    """From a batch, the offending process (most recent process event) and affected file paths."""
    process = None
    files: list[str] = []
    for event in events:
        if event.type == "process" and event.payload.get("image"):
            process = {"image": event.payload.get("image"), "pid": event.payload.get("pid")}
        elif event.type in ("file", "file_version"):
            path = event.payload.get("path")
            if path and path not in files:
                files.append(str(path))
    return process, files


def ingest_batch(
    session: Session,
    host: InferenceHost,
    settings: Settings,
    runtime: Runtime,
    signer: CommandSigner | None,
    endpoint: Endpoint,
    batch: EventBatchIn,
    vault=None,
) -> tuple[EventBatchResult, list[dict]]:
    if batch.hostname:
        endpoint.hostname = batch.hostname
    if batch.os_version:
        endpoint.os_version = batch.os_version
    if batch.agent_version:
        endpoint.agent_version = batch.agent_version

    persisted: list[Event] = []
    for event_in in batch.events:
        event = Event(
            endpoint_id=endpoint.id,
            type=event_in.type,
            ts=event_in.ts or datetime.now(UTC),
            payload=event_in.payload,
        )
        session.add(event)
        persisted.append(event)
        if event_in.type == "file_version":
            _record_file_version(session, endpoint, event_in.payload)
    session.flush()

    target_process, target_files = _extract_targets(persisted)
    notifications: list[dict] = []
    detections: list[DetectionSummary] = []
    for sample in batch.features:
        result = host.classify(sample.kind, sample.values)
        if result is None:  # model kind not loaded
            continue
        detection = Detection(
            endpoint_id=endpoint.id,
            model_kind=result["model_kind"],
            verdict=result["verdict"],
            score=result["score"],
            technique=result["technique"] or sample.technique_hint,
        )
        session.add(detection)
        session.flush()
        detections.append(
            DetectionSummary(
                id=detection.id,
                model_kind=detection.model_kind,
                verdict=detection.verdict,
                score=detection.score,
                technique=detection.technique,
            )
        )
        if detection.verdict != "benign":
            control_unit.handle_detection(
                session, runtime, signer, settings, endpoint, detection,
                target_process=target_process, target_files=target_files,
                source_ip=sample.source_ip, vault=vault,
                notify=notifications.append,
            )

    result = EventBatchResult(
        endpoint_id=endpoint.id, accepted_events=len(persisted), detections=detections
    )
    return result, notifications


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
