"""Monitoring API for the operator console's dashboard, threat-view, log and system pages.

Every route here is read-only and operator-gated. None of them can issue a command, change a
setting or edit a row: the console's power to act stays in the dashboard router's few POST routes,
which go through the control unit and the audit chain like everything else.

Two things are deliberately never returned: a command's argument values (a restore command
carries the file's bytes, which are the user's data) and vault content (only version metadata).
"""

from __future__ import annotations

from collections import defaultdict
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import Integer, and_, cast, distinct, extract, func, or_, select
from sqlalchemy.orm import Session, defer

from revenant_backend.deps import get_session, get_vault
from revenant_backend.models import (
    Action,
    Alert,
    Command,
    Detection,
    Endpoint,
    Event,
    FileVersion,
    Incident,
    RecoveryFile,
    RecoveryJob,
)
from revenant_backend.routers.dashboard import require_operator
from revenant_backend.services import network_rule, sysinfo
from revenant_backend.services import policy as policy_svc
from revenant_backend.services.commands import COMMAND_KINDS
from revenant_backend.services.runtime import MODES
from revenant_backend.vault_client import VaultUnavailable

router = APIRouter(prefix="/api/v1", tags=["monitor"], dependencies=[Depends(require_operator)])

BENIGN = "benign"
DAY = 86_400
QUARTER = 900  # seconds
# What a model said, unless it was found to be no attack.
IS_THREAT = and_(Detection.verdict != BENIGN, Detection.dismissed.is_(False))


def _utc(ts: datetime | None) -> datetime | None:
    """SQLite hands back naive datetimes; everything here is stored as UTC."""
    if ts is None:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=UTC)


def _hostnames(session: Session) -> dict[int, str]:
    return {e.id: e.hostname for e in session.scalars(select(Endpoint))}


def _limit(value: int, cap: int = 1000) -> int:
    return max(1, min(value, cap))


# --------------------------------------------------------------------------- system
@router.get("/system/status")
def system_status(session: Session = Depends(get_session)) -> dict:
    """The appliance's System Information and Resources widgets: host, uptime, CPU, memory, disk,
    and how many rows each evidence table holds."""
    counts = {
        name: session.scalar(select(func.count()).select_from(model)) or 0
        for name, model in (
            ("endpoints", Endpoint),
            ("events", Event),
            ("detections", Detection),
            ("alerts", Alert),
            ("incidents", Incident),
            ("actions", Action),
            ("commands", Command),
            ("file_versions", FileVersion),
        )
    }
    return {**sysinfo.snapshot(), "row_counts": counts}


# --------------------------------------------------------------------------- policy
@router.get("/policy/table")
def policy_table(session: Session = Depends(get_session)) -> dict:
    """The mode/action table as a firewall-style rule list, COMPUTED from services/policy.py by
    asking `requires_approval` for every mode and action — the console never keeps its own copy,
    so the table it shows cannot drift from the one the control unit enforces. Hits are how many
    times each action appears in the audit log."""
    counted = select(Action.kind, func.count(Action.id)).group_by(Action.kind)
    hits = {kind: n for kind, n in session.execute(counted).all()}
    return {
        "modes": list(MODES),
        "rules": [
            {
                "id": i,
                "action": kind,
                "irreversible": kind in policy_svc.IRREVERSIBLE,
                "decision": {
                    mode: "approval" if policy_svc.requires_approval(mode, kind) else "immediate"
                    for mode in MODES
                },
                "hits": hits.get(kind, 0),
            }
            for i, kind in enumerate(COMMAND_KINDS, start=1)
        ],
    }


# --------------------------------------------------------------------------- statistics
@router.get("/stats/timeline")
def timeline(
    session: Session = Depends(get_session),
    minutes: int = Query(60, ge=5, le=1440),
) -> dict:
    """Per-bucket counts of telemetry, threats, alerts, actions and commands over a recent window,
    for the dashboard's traffic and threat charts. Buckets are 1 minute up to 3 hours, then 5."""
    bucket = 60 if minutes <= 180 else 300
    now = datetime.now(UTC)
    since = now - timedelta(minutes=minutes)
    n = (minutes * 60) // bucket
    series = {k: [0] * n for k in ("events", "threats", "benign", "alerts", "actions", "commands")}

    def add(key: str, stamps) -> None:
        for ts in stamps:
            ts = _utc(ts)
            if ts is None or ts < since:
                continue
            i = min(n - 1, int((ts - since).total_seconds()) // bucket)
            series[key][i] += 1

    add("events", session.scalars(select(Event.ts).where(Event.ts >= since)))
    for ts, threat in session.execute(
        select(Detection.ts, IS_THREAT).where(Detection.ts >= since)
    ):
        add("threats" if threat else "benign", [ts])
    add("alerts", session.scalars(select(Alert.created_at).where(Alert.created_at >= since)))
    add("actions", session.scalars(select(Action.ts).where(Action.ts >= since)))
    add("commands", session.scalars(select(Command.issued_at).where(Command.issued_at >= since)))

    return {
        "since": since,
        "until": now,
        "bucket_seconds": bucket,
        "points": [
            {"t": since + timedelta(seconds=i * bucket), **{k: v[i] for k, v in series.items()}}
            for i in range(n)
        ],
    }


def _start(since: datetime) -> datetime:
    """In UTC, like everything stored: SQLite compares the time as written, whatever its zone."""
    return _utc(since).astimezone(UTC)


def _slot(column, start: datetime, seconds: int):
    """Which part of that many seconds since `start` a time falls into: 0, 1, 2, ... To be grouped
    by its name: PostgreSQL does not see that two expressions with parameters are the same."""
    since = extract("epoch", column) - int(start.timestamp())
    return cast((since - since % seconds) / seconds, Integer).label("slot")


@router.get("/stats/day")
def one_day(since: datetime, session: Session = Depends(get_session)) -> dict:
    """The 24 hours from `since` on, PC by PC: file changes and judged connections in every quarter
    of an hour, how many programs started, and when each was last reported. `since` is the reader's
    own midnight, which only the reader knows."""
    since = _start(since)
    until, slots = since + timedelta(seconds=DAY), DAY // QUARTER
    pcs: dict[int, dict] = {
        e.id: {
            "endpoint_id": e.id, "files": [0] * slots, "connections": [0] * slots, "programs": 0,
            "last": {"file": None, "process": None, "network": None},
        }
        for e in session.scalars(select(Endpoint).order_by(Endpoint.id))
    }

    def add(rows, what: str, series: str | None) -> None:
        for endpoint_id, slot, count, last in rows:
            pc = pcs[endpoint_id]
            if series is None:
                pc["programs"] += count
            else:
                pc[series][slot] += count
            pc["last"][what] = max(filter(None, (pc["last"][what], _utc(last))))

    def counted(model, *which):
        return session.execute(
            select(model.endpoint_id, _slot(model.ts, since, QUARTER), func.count(),
                   func.max(model.ts))
            .where(model.ts >= since, model.ts < until, *which)
            .group_by(model.endpoint_id, "slot")
        )

    add(counted(Event, Event.type == "file"), "file", "files")
    add(counted(Event, Event.type == "process"), "process", None)
    add(counted(Detection, Detection.model_kind.in_(("network", network_rule.MODEL_KIND))),
        "network", "connections")
    return {"since": since, "bucket_seconds": QUARTER, "pcs": list(pcs.values())}


@router.get("/stats/days")
def alerts_by_day(
    since: datetime, days: int = Query(14, ge=1, le=92), session: Session = Depends(get_session)
) -> dict:
    """How many alerts there were on each of the days from `since` on, without the false ones."""
    since = _start(since)
    alerts = [0] * days
    for day, count in session.execute(
        select(_slot(Alert.created_at, since, DAY), func.count())
        .join(Detection, Detection.id == Alert.detection_id)
        .where(Alert.created_at >= since, Alert.created_at < since + timedelta(days=days),
               Detection.dismissed.is_(False))
        .group_by("slot")
    ):
        alerts[day] = count
    return {"since": since, "alerts": alerts}


@router.get("/stats/threats")
def threat_stats(session: Session = Depends(get_session)) -> dict:
    """Top threats (by verdict and technique) and top endpoints, over every detection recorded:
    the threat-view pages. Benign and dismissed detections are counted but never listed as
    threats."""
    threats = [
        {
            "verdict": verdict,
            "technique": technique,
            "model_kind": kind,
            "count": count,
            "max_score": round(max_score or 0.0, 6),
            "last_seen": _utc(last_seen),
            "endpoints": endpoints,
        }
        for verdict, technique, kind, count, max_score, last_seen, endpoints in session.execute(
            select(
                Detection.verdict,
                Detection.technique,
                Detection.model_kind,
                func.count(Detection.id),
                func.max(Detection.score),
                func.max(Detection.ts),
                func.count(distinct(Detection.endpoint_id)),
            )
            .where(IS_THREAT)
            .group_by(Detection.verdict, Detection.technique, Detection.model_kind)
            .order_by(func.count(Detection.id).desc())
        )
    ]

    hosts = _hostnames(session)
    per_endpoint: dict[int, dict] = defaultdict(
        lambda: {"detections": 0, "threats": 0, "max_score": 0.0, "last_seen": None}
    )
    for endpoint_id, threat, score, ts in session.execute(
        select(Detection.endpoint_id, IS_THREAT, Detection.score, Detection.ts)
    ):
        row = per_endpoint[endpoint_id]
        row["detections"] += 1
        if threat:
            row["threats"] += 1
            row["max_score"] = max(row["max_score"], score)
        ts = _utc(ts)
        if ts and (row["last_seen"] is None or ts > row["last_seen"]):
            row["last_seen"] = ts
    incidents = dict(
        session.execute(
            select(Incident.endpoint_id, func.count(Incident.id)).group_by(Incident.endpoint_id)
        ).all()
    )
    endpoints = sorted(
        (
            {
                "endpoint_id": eid,
                "hostname": hosts.get(eid, f"#{eid}"),
                **row,
                "max_score": round(row["max_score"], 6),
                "incidents": incidents.get(eid, 0),
            }
            for eid, row in per_endpoint.items()
        ),
        key=lambda r: (-r["threats"], -r["detections"]),
    )

    total = sum(r["detections"] for r in endpoints)
    benign = total - sum(t["count"] for t in threats)
    return {
        "totals": {"detections": total, "threats": total - benign, "benign": benign},
        "threats": threats,
        "endpoints": endpoints,
    }


# --------------------------------------------------------------------------- logs
@router.get("/detections")
def list_detections(
    session: Session = Depends(get_session),
    limit: int = 200,
    verdict: str | None = None,
    min_score: float | None = None,
    threats: bool = False,
) -> list[dict]:
    """Every model verdict, benign ones included, newest first: the Log & Report detection log.
    `threats` leaves out those that are benign or were dismissed."""
    query = select(Detection).order_by(Detection.id.desc()).limit(_limit(limit))
    if verdict:
        query = query.where(Detection.verdict == verdict)
    if min_score is not None:
        query = query.where(Detection.score >= min_score)
    if threats:
        query = query.where(IS_THREAT)
    hosts = _hostnames(session)
    return [
        {
            "id": d.id,
            "ts": _utc(d.ts),
            "endpoint_id": d.endpoint_id,
            "hostname": hosts.get(d.endpoint_id, f"#{d.endpoint_id}"),
            "model_kind": d.model_kind,
            "verdict": d.verdict,
            "score": d.score,
            "technique": d.technique,
            "event_id": d.event_id,
            "dismissed": d.dismissed,
        }
        for d in session.scalars(query)
    ]


@router.get("/events")
def list_events(
    session: Session = Depends(get_session),
    limit: int = 200,
    type: str | None = None,
    endpoint_id: int | None = None,
) -> list[dict]:
    """Raw telemetry the agent reported (file, file_version, process, flow), newest first.

    The payload is returned as recorded. It is attacker-influenced text (paths, command lines), so
    the console renders it as plain text only — never as markup.
    """
    query = select(Event).order_by(Event.id.desc()).limit(_limit(limit))
    if type:
        query = query.where(Event.type == type)
    if endpoint_id is not None:
        query = query.where(Event.endpoint_id == endpoint_id)
    hosts = _hostnames(session)
    return [
        {
            "id": e.id,
            "ts": _utc(e.ts),
            "endpoint_id": e.endpoint_id,
            "hostname": hosts.get(e.endpoint_id, f"#{e.endpoint_id}"),
            "type": e.type,
            "payload": e.payload or {},
        }
        for e in session.scalars(query)
    ]


@router.get("/command-log")
def command_log(
    session: Session = Depends(get_session),
    limit: int = 200,
    status: str | None = None,
    incident_id: int | None = None,
) -> list[dict]:
    """The signed command channel: what was issued, delivered and acknowledged, and when.

    Argument VALUES are withheld — a restore command carries the file's bytes, and the console has
    no business displaying the user's documents. Only the argument names are listed.
    """
    query = (
        select(Command).options(defer(Command.signed_payload))  # a restore's holds a whole file
        .order_by(Command.id.desc()).limit(_limit(limit))
    )
    if status:
        query = query.where(Command.status == status)
    if incident_id is not None:
        of_incident = select(Action.id).where(Action.incident_id == incident_id)
        query = query.where(Command.action_id.in_(of_incident))
    hosts = _hostnames(session)
    rows = []
    for c in session.scalars(query):
        issued, delivered, acked = _utc(c.issued_at), _utc(c.delivered_at), _utc(c.acked_at)
        rows.append(
            {
                "id": c.id,
                "endpoint_id": c.endpoint_id,
                "hostname": hosts.get(c.endpoint_id, f"#{c.endpoint_id}"),
                "action_id": c.action_id,
                "kind": c.kind,
                "target": c.target,
                "arg_names": sorted((c.args or {}).keys()),
                "status": c.status,
                "success": c.success,
                "result": (c.result or "")[:200] or None,
                "signature_prefix": (c.signature or "")[:16],
                "issued_at": issued,
                "delivered_at": delivered,
                "acked_at": acked,
                "ack_seconds": (acked - issued).total_seconds() if acked and issued else None,
            }
        )
    return rows


# --------------------------------------------------------------------------- recovery
@router.get("/recovery-jobs")
def recovery_jobs(
    session: Session = Depends(get_session), limit: int = 50, incident_id: int | None = None
) -> list[dict]:
    """Each recovery run, with how many of its files are in which state. The files themselves are
    asked for one run at a time: an attack can damage thousands."""
    query = select(RecoveryJob).where(
        RecoveryJob.total_files > 0)  # older servers noted one for every incident
    if incident_id is not None:
        query = query.where(RecoveryJob.incident_id == incident_id)
    jobs = session.scalars(
        query.order_by(RecoveryJob.id.desc()).limit(_limit(limit, 500))
    ).all()
    states: dict[int, dict[str, int]] = defaultdict(dict)
    verified: dict[int, int] = defaultdict(int)
    next_try: dict[int, datetime] = {}
    matches = RecoveryFile.clean_sha256 == RecoveryFile.restored_sha256
    for job_id, state, files, good, soonest in session.execute(
        select(
            RecoveryFile.job_id, RecoveryFile.status, func.count(),
            func.count().filter(matches), func.min(RecoveryFile.next_try_at),
        )
        .where(RecoveryFile.job_id.in_([j.id for j in jobs]))
        .group_by(RecoveryFile.job_id, RecoveryFile.status)
    ):
        states[job_id][state] = files
        verified[job_id] += good
        if state == "waiting" and soonest is not None:
            next_try[job_id] = soonest
    return [
        {
            "id": j.id,
            "incident_id": j.incident_id,
            "status": j.status,
            "total_files": j.total_files,
            "restored_files": j.restored_files,
            "created_at": _utc(j.created_at),
            "states": states[j.id],
            "verified": verified[j.id],
            "next_try_at": _utc(next_try.get(j.id)),
        }
        for j in jobs
    ]


@router.get("/recovery-jobs/{job_id}/files")
def recovery_files(
    job_id: int, session: Session = Depends(get_session), limit: int = 1000
) -> list[dict]:
    """One run's files: which clean version was used, whether the hash the agent reported back
    matched it, and why a file is not back yet. Those that need attention come first."""
    if session.get(RecoveryJob, job_id) is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "recovery not found")
    fine = RecoveryFile.status.in_(("restored", "changed_since"))
    return [
        {
            "path": f.path,
            "clean_version": f.clean_version,
            "clean_sha256": f.clean_sha256,
            "restored_sha256": f.restored_sha256,
            "status": f.status,
            "detail": f.detail,
            "attempts": f.attempts,
            "next_try_at": _utc(f.next_try_at),
            "verified": bool(f.clean_sha256 and f.clean_sha256 == f.restored_sha256),
        }
        for f in session.scalars(
            select(RecoveryFile).where(RecoveryFile.job_id == job_id)
            .order_by(fine, RecoveryFile.id).limit(_limit(limit, 5000))
        )
    ]


@router.get("/vault/status")
def vault_status(vault=Depends(get_vault)) -> dict:
    """Whether the vault answers, how much it holds and how much room its disk has left. Backups
    stop without a sound when either goes wrong, so the console has to say it."""
    if vault is None:
        return {"available": False, "reason": "no vault is configured"}
    try:
        return {"available": True, "reason": None, **vault.stats()}
    except VaultUnavailable as exc:
        return {"available": False, "reason": str(exc)}


@router.get("/vault/inventory")
def vault_inventory(
    session: Session = Depends(get_session), limit: int = 500, q: str = Query("", max_length=200),
    endpoint_id: int | None = None,
) -> dict:
    """What the vault holds, per protected file — metadata only (path, versions, latest hash and
    size), from the backend's own record of every version the agent pushed. No bytes.

    The totals are of everything; `items` are the files stored last, of those whose path or PC
    contains `q`, on the PC `endpoint_id` if one is named."""
    hosts = _hostnames(session)
    versions, total_bytes = session.execute(
        select(func.count(FileVersion.id), func.coalesce(func.sum(FileVersion.size_bytes), 0))
    ).one()
    per_file = select(
        FileVersion.endpoint_id, FileVersion.path,
        func.count().label("versions"),
        func.max(FileVersion.id).label("latest_id"),
        func.min(FileVersion.ts).label("first_ts"),
    ).group_by(FileVersion.endpoint_id, FileVersion.path)
    files = session.scalar(select(func.count()).select_from(per_file.subquery()))
    if endpoint_id is not None:
        per_file = per_file.where(FileVersion.endpoint_id == endpoint_id)
    if needle := q.strip():
        per_file = per_file.where(or_(
            FileVersion.path.icontains(needle, autoescape=True),
            FileVersion.endpoint_id.in_(
                [i for i, name in hosts.items() if needle.lower() in name.lower()]
            ),
        ))
    matching = session.scalar(select(func.count()).select_from(per_file.subquery()))
    latest_first = per_file.order_by(func.max(FileVersion.id).desc())
    listed = latest_first.limit(_limit(limit, 5000)).subquery()
    rows = session.execute(
        select(FileVersion, listed.c.versions, listed.c.first_ts)
        .join(listed, FileVersion.id == listed.c.latest_id)
        .order_by(FileVersion.id.desc())
    )
    return {
        "files": files,
        "versions": versions,
        "total_bytes": int(total_bytes),
        "matching": matching,
        "by_pc": [
            {"endpoint_id": endpoint_id, "files": n, "versions": count, "bytes": int(size),
             "last_ts": _utc(last)}
            for endpoint_id, n, count, size, last in session.execute(
                select(
                    FileVersion.endpoint_id, func.count(distinct(FileVersion.path)),
                    func.count(), func.coalesce(func.sum(FileVersion.size_bytes), 0),
                    func.max(FileVersion.ts),
                ).group_by(FileVersion.endpoint_id).order_by(FileVersion.endpoint_id)
            )
        ],
        "items": [
            {
                "endpoint_id": v.endpoint_id,
                "hostname": hosts.get(v.endpoint_id, f"#{v.endpoint_id}"),
                "path": v.path,
                "versions": count,
                "latest_sha256": v.sha256,
                "latest_size_bytes": v.size_bytes,
                "latest_ts": _utc(v.ts),
                "first_ts": _utc(first_ts),
            }
            for v, count, first_ts in rows
        ],
    }
