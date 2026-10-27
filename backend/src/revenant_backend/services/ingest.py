"""Event-batch ingestion: persist events, mirror file-version metadata, classify, then respond.

Every batch is run through the inference host; each feature sample becomes a detection with a
and threat score, which is then handed to the control unit (services/control_unit.py) to alert or
respond. Returns the API result plus any live-update messages for the caller to publish.
"""

import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from revenant_backend.config import Settings
from revenant_backend.inference_host import InferenceHost
from revenant_backend.models import Detection, Endpoint, Event, FileVersion
from revenant_backend.schemas import DetectionSummary, EventBatchIn, EventBatchResult
from revenant_backend.security.signing import CommandSigner
from revenant_backend.services import control_unit, recovery
from revenant_backend.services.runtime import Runtime

logger = logging.getLogger(__name__)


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


def _offender(sample, batch_process: dict | None) -> dict | None:
    """The process to stop for a detection.

    A behaviour sample names the process that wrote the most during its window: that is the
    encryptor, even when it started several batches ago. Without one (an older agent, or another
    model), fall back to the newest process start in this batch.
    """
    s = getattr(sample, "suspect", None)
    if s is None:
        return batch_process
    return {
        "image": s.image,
        "pid": s.pid,
        "path": s.path,
        "started_at": s.started_at.isoformat() if s.started_at else None,
        "write_bytes": s.write_bytes,
    }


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

    late = _is_late(session, endpoint, batch, settings.evidence_window_seconds)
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
    rejected: list[str] = []
    for sample in batch.features:
        try:
            result = host.classify(sample.kind, sample.values)
        except ValueError as exc:
            # The loaded model cannot take this sample's shape (an agent built for a different
            # feature layout). Failing the batch would also throw away its events and file
            # versions, so only the sample is skipped, and the agent is told it went unclassified.
            logger.warning(
                "endpoint %s: %s sample not classified: %s", endpoint.id, sample.kind, exc
            )
            rejected.append(f"{sample.kind}: {exc}")
            continue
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
        if detection.verdict != "benign" and late:
            # Kept on the PC while the server was unreachable and sent now: the process it names
            # has long gone (or its PID belongs to something else) and the files were written
            # minutes ago. Recorded for the history, never acted on.
            logger.info(
                "endpoint %s: late %s detection %s (%.3f) recorded, not acted on",
                endpoint.id, detection.model_kind, detection.verdict, detection.score,
            )
        elif detection.verdict != "benign":
            # A behaviour sample judges the last 30 s, not just this batch, so restore everything
            # written in that span.
            damaged, suspect = (
                _recently_changed(session, endpoint.id, settings.evidence_window_seconds)
                if detection.model_kind == "behaviour" else (None, frozenset())
            )
            control_unit.handle_detection(
                session, runtime, signer, settings, endpoint, detection,
                target_process=_offender(sample, target_process), target_files=target_files,
                source_ip=sample.source_ip, vault=vault,
                notify=notifications.append, damaged_files=damaged, suspect_hashes=suspect,
            )

    result = EventBatchResult(
        endpoint_id=endpoint.id,
        accepted_events=len(persisted),
        detections=detections,
        rejected_samples=rejected,
    )
    return result, notifications


def _is_late(session: Session, endpoint: Endpoint, batch: EventBatchIn, window: float) -> bool:
    """True for a batch captured longer ago than the evidence window: a replay from the agent's
    disk spool after an outage, not something happening now.

    An agent that reports the batch's age is taken at its word. For an older agent, the batch's
    newest event is compared with the newest event this endpoint already reported, so both times
    come from the same PC clock.
    """
    if batch.age_seconds is not None:
        return batch.age_seconds > window
    stamps = [_utc(e.ts) for e in batch.events if e.ts is not None]
    if not stamps:
        return False
    seen = session.scalar(select(func.max(Event.ts)).where(Event.endpoint_id == endpoint.id))
    return seen is not None and max(stamps) < _utc(seen) - timedelta(seconds=window)


def _utc(ts: datetime) -> datetime:
    """SQLite hands back naive datetimes; everything is stored in UTC."""
    return ts if ts.tzinfo is not None else ts.replace(tzinfo=UTC)


def _recently_changed(
    session: Session, endpoint_id: int, seconds: float
) -> tuple[list[str], frozenset[str]]:
    """`recovery.changed_since` over the last `seconds`, measured from the endpoint's own newest
    event, because event times come from the agent's clock."""
    latest = session.scalar(select(func.max(Event.ts)).where(Event.endpoint_id == endpoint_id))
    if latest is None:
        return [], frozenset()
    return recovery.changed_since(session, endpoint_id, latest - timedelta(seconds=seconds))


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
