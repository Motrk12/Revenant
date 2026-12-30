"""What an incident was, in a few figures.

An attack can leave a thousand steps in the log. A list of incidents needs one line for each: which
attack, from where, what was done about it, how fast, and how many files came back.
"""

import ntpath
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from revenant_backend.models import Action, Command, Detection, RecoveryJob
from revenant_backend.services.closing import FALSE_ALARM

# The steps that stop an attacker. Restoring and deleting come after that.
STOPPING = ("terminate", "quarantine", "block_ip", "isolate")
# Steps whose target says who or what attacked.
_NAMING = ("terminate", "quarantine", "block_ip")


@dataclass
class Summary:
    verdict: str | None = None
    technique: str | None = None
    score: float | None = None
    noticed_at: datetime | None = None
    source_ip: str | None = None
    program: str | None = None
    # How many steps of each kind ended how: {"delete": {"ok": 38}}.
    steps: dict[str, dict[str, int]] = field(default_factory=lambda: defaultdict(dict))
    files_total: int = 0
    files_restored: int = 0
    # From the first sign to the first stopping step the PC carried out. Only when nobody had to
    # approve it: otherwise it would measure the person.
    stopped_seconds: float | None = None
    false_alarm: bool = False


def summaries(session: Session, incident_id: int | None = None) -> dict[int, Summary]:
    """A summary of every incident, or of one. Incidents without any step are left out."""
    def of(query, column):
        return query if incident_id is None else query.where(column == incident_id)

    found: dict[int, Summary] = defaultdict(Summary)
    for incident, kind, result, count in session.execute(
        of(select(Action.incident_id, Action.kind, Action.result, func.count()), Action.incident_id)
        .group_by(Action.incident_id, Action.kind, Action.result)
    ):
        found[incident].steps[kind][result] = count
    for incident, kind, target, args in session.execute(
        of(select(Action.incident_id, Action.kind, Action.target, Action.args), Action.incident_id)
        .where(Action.kind.in_(_NAMING)).order_by(Action.id)
    ):
        it = found[incident]
        if kind == "block_ip":
            it.source_ip = it.source_ip or target
        else:
            name = (args or {}).get("image") if kind == "terminate" else ntpath.basename(target)
            it.program = it.program or name or None
    for (incident,) in session.execute(
        of(select(Action.incident_id), Action.incident_id)
        .where(Action.kind == "close_incident", Action.target.contains(FALSE_ALARM)).distinct()
    ):
        found[incident].false_alarm = True

    first = (
        of(select(Action.incident_id, func.min(Action.detection_id).label("id")),
           Action.incident_id)
        .where(Action.detection_id.is_not(None)).group_by(Action.incident_id).subquery()
    )
    for incident, detection in session.execute(
        select(first.c.incident_id, Detection).join(Detection, Detection.id == first.c.id)
    ):
        it = found[incident]
        it.verdict, it.technique = detection.verdict, detection.technique
        it.score, it.noticed_at = detection.score, _utc(detection.ts)
    for incident, acked in session.execute(
        of(select(Action.incident_id, func.min(Command.acked_at)), Action.incident_id)
        .join(Command, Command.action_id == Action.id)
        .where(Action.kind.in_(STOPPING), Action.autonomous.is_(True), Command.success.is_(True))
        .group_by(Action.incident_id)
    ):
        it = found[incident]
        if acked is not None and it.noticed_at is not None:
            it.stopped_seconds = max(0.0, (_utc(acked) - it.noticed_at).total_seconds())
    for incident, total, restored in session.execute(
        of(select(RecoveryJob.incident_id, func.sum(RecoveryJob.total_files),
                  func.sum(RecoveryJob.restored_files)), RecoveryJob.incident_id)
        .group_by(RecoveryJob.incident_id)
    ):
        found[incident].files_total = int(total or 0)
        found[incident].files_restored = int(restored or 0)
    return dict(found)


def _utc(ts: datetime) -> datetime:
    """SQLite hands back naive datetimes; everything is stored in UTC."""
    return ts if ts.tzinfo is not None else ts.replace(tzinfo=UTC)
