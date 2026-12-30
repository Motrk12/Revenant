"""Event-batch ingestion: persist events, mirror file-version metadata, classify, then respond.

Every batch is run through the inference host; each feature sample becomes a detection with a
verdict and threat score, which is then handed to the control unit (services/control_unit.py) to
alert or respond. The file versions it reports are also checked by the encryption rule
(services/encryption_rule.py), which needs no model. A model's verdict leads to a response only
when something else backs it (services/corroboration.py). Returns the API result plus any
live-update messages for the caller to publish.
"""

import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from revenant_backend.config import Settings
from revenant_backend.inference_host import InferenceHost
from revenant_backend.models import Detection, Endpoint, Event
from revenant_backend.schemas import DetectionSummary, EventBatchIn, EventBatchResult
from revenant_backend.security.signing import CommandSigner
from revenant_backend.services import (
    control_unit,
    corroboration,
    encryption_rule,
    first_backup,
    fresh_start,
    identity,
    network_rule,
    recovery,
)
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


def _offender(source, batch_process: dict | None) -> dict | None:
    """The process to stop for a detection.

    A behaviour sample, and a batch that carries file content, name the process that wrote the most
    while the files changed: that is the encryptor, even when it started several batches ago.
    Without one the fallback is the newest process start in the batch, for agents too old to say.
    """
    s = getattr(source, "suspect", None)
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
    scanner=None,
) -> tuple[EventBatchResult, list[dict]]:
    if fresh_start.predates(session, batch.age_seconds):
        return _answer(session, settings, endpoint, batch), []
    late = _is_late(session, endpoint, batch, settings.evidence_window_seconds)
    if not late:  # a report kept from before an update still names the old version
        endpoint.hostname = batch.hostname or endpoint.hostname
        endpoint.os_version = batch.os_version or endpoint.os_version
        endpoint.agent_version = batch.agent_version or endpoint.agent_version
    if batch.backup is not None and not late:
        endpoint.backup = batch.backup.model_dump()
    changed_unseen = first_backup.take_in(session, endpoint.id, batch.found)
    persisted: list[Event] = []
    for event_in in [*batch.events, *changed_unseen]:
        event = Event(
            endpoint_id=endpoint.id,
            type=event_in.type,
            ts=event_in.ts or datetime.now(UTC),
            payload=event_in.payload,
        )
        session.add(event)
        persisted.append(event)
    session.flush()
    turned_window = datetime.now(UTC) - timedelta(seconds=settings.turned_files_window_seconds)
    newly_turned = encryption_rule.record_versions(session, endpoint.id, persisted, turned_window)

    # Only what the agent saw happening: a file changed while it was off says nothing about now.
    target_process, target_files = _extract_targets(persisted[:len(batch.events)])
    notifications: list[dict] = []
    detections: list[DetectionSummary] = []
    rejected: list[str] = []

    def record(
        result: dict, technique_hint: str | None = None, event_id: int | None = None
    ) -> Detection:
        detection = Detection(
            endpoint_id=endpoint.id,
            event_id=event_id,
            model_kind=result["model_kind"],
            verdict=result["verdict"],
            score=result["score"],
            technique=result["technique"] or technique_hint,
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
        return detection

    def actionable(detection: Detection) -> bool:
        if detection.verdict == "benign":
            return False
        if late:
            # Kept on the PC while the server was unreachable and sent now: the process it names
            # has long gone (or its PID belongs to something else) and the files were written
            # minutes ago. Recorded for the history, never acted on.
            logger.info(
                "endpoint %s: late %s detection %s (%.3f) recorded, not acted on",
                endpoint.id, detection.model_kind, detection.verdict, detection.score,
            )
            return False
        return True

    # Files turning from ordinary to random-looking content: known from the backups alone, seconds
    # after the first file, so it is judged before the model. Only a batch that adds to the count
    # responds; the process comes from the agent's write counters or not at all, because "the newest
    # process" would be a guess.
    if settings.turned_files_to_respond > 0 and newly_turned:
        turned, _, _ = encryption_rule.turned_since(session, endpoint.id, turned_window)
        if len(turned) >= settings.turned_files_to_respond:
            detection = record(encryption_rule.detection())
            if actionable(detection):
                # Everything that turned within the evidence window, also from before this batch.
                since = datetime.now(UTC) - timedelta(seconds=settings.evidence_window_seconds)
                files, copies, hashes = encryption_rule.turned_since(session, endpoint.id, since)
                control_unit.handle_detection(
                    session, runtime, signer, settings, endpoint, detection,
                    target_process=_offender(batch, None), target_files=copies,
                    vault=vault, notify=notifications.append,
                    damaged_files=files, suspect_hashes=hashes,
                )

    # A burst of flows from one source is a DoS (mostly to one port) or a port scan (probes to many
    # ports): a plain rule tells which before the network model sees the flows, because to the model
    # a storm of short connections looks like a scan either way (services/network_rule.py). The
    # flows the rule decided are not classified again.
    burst = network_rule.classify(batch.features)
    for verdict in burst.verdicts:
        detection = record(network_rule.detection(verdict))
        if actionable(detection):
            source = corroboration.attacker(verdict.source_ip)
            if source is not None:
                runtime.flows.ruled(endpoint.id, source)
            control_unit.handle_detection(
                session, runtime, signer, settings, endpoint, detection,
                target_process=None if "suspect" in batch.model_fields_set else target_process,
                target_files=target_files, source_ip=verdict.source_ip, vault=vault,
                notify=notifications.append, at_most="respond" if source else "alert",
            )

    for index, sample in enumerate(batch.features):
        if index in burst.handled:
            continue
        flow = network_rule.read(sample)
        if flow is not None and corroboration.says_nothing(flow, sample.source_ip):
            continue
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
        detection = record(result, sample.technique_hint)
        # An agent that reports the writer sends null when it cannot tell: do not guess for it.
        fallback = None if "suspect" in batch.model_fields_set else target_process
        if actionable(detection):
            damaged, suspect, at_most = None, frozenset(), "respond"
            # Below that the score alone keeps it from a response.
            sure = control_unit.decide(detection.score, settings) == "respond"
            if detection.model_kind == "behaviour" and sure:
                window = settings.evidence_window_seconds
                if corroboration.files_confirm(session, endpoint.id, window):
                    # The sample judges the last 30 s, not just this batch, so restore everything
                    # written in that span.
                    damaged, suspect = _recently_changed(session, endpoint.id, window)
                else:
                    at_most = "alert"
            elif detection.model_kind == "network":
                at_most = "alert" if flow is None else runtime.flows.level(
                    endpoint.id, sample.source_ip, flow, detection.verdict, sure=sure
                )
                detection.dismissed = at_most == "log"
            control_unit.handle_detection(
                session, runtime, signer, settings, endpoint, detection,
                target_process=_offender(sample, fallback), target_files=target_files,
                source_ip=sample.source_ip, vault=vault,
                notify=notifications.append, damaged_files=damaged, suspect_hashes=suspect,
                at_most=at_most,
            )
        elif late and detection.model_kind == "network" and (
            detection.verdict == corroboration.PORT_SCAN
        ):
            # What else the address did back then is not looked up, and one probe is no scan. A
            # real one is a burst, which the rule above has recognised.
            detection.dismissed = True

    # Executables this batch backed up, judged by the static model (services/static_scan.py). A
    # verdict is about one file, so the response is about that file alone: it is quarantined
    # (reversible), nothing else in the batch is deleted, and there is nothing to restore.
    if scanner is not None:
        for event, result in scanner.scan_batch(host, vault, endpoint.id, persisted):
            detection = record(result, event_id=event.id)
            if actionable(detection):
                control_unit.handle_detection(
                    session, runtime, signer, settings, endpoint, detection,
                    target_process=None, target_files=[], vault=vault,
                    notify=notifications.append,
                    quarantine_files=[str(event.payload["path"])], recover=False,
                )

    result = _answer(session, settings, endpoint, batch)
    result.accepted_events = len(persisted)
    result.detections = detections
    result.rejected_samples = rejected
    return result, notifications


def _answer(
    session: Session, settings: Settings, endpoint: Endpoint, batch: EventBatchIn
) -> EventBatchResult:
    """What every report is answered with: who the PC is here, and where its backups belong."""
    return EventBatchResult(
        vault_token=identity.missing_vault_key(
            endpoint, batch.vault_key, settings.vault_backend_token
        ),
        endpoint_id=endpoint.id,
        accepted_events=0,
        detections=[],
        backup_set=first_backup.current_set(session),
    )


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
