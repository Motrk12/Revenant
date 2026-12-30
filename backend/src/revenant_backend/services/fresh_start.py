"""When this server was given an empty database, and what must not find its way back into it.

An agent keeps the reports it could not send and sends them later. After a reset (``start_over.py``)
those tell of the time before it: attacks that were cleared away, and files that were stored in the
vault of then. So a report from before that moment is answered, or the agent would send it for ever,
and nothing in it is recorded. No file is missed: the agent sees that its backups are in another set
(services/first_backup.py) and copies every one again.
"""

from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from revenant_backend.models import RuntimeSetting

KEY = "started_over_at"


def note(session: Session, at: datetime) -> None:
    session.merge(RuntimeSetting(key=KEY, value=at.isoformat()))


def predates(session: Session, age_seconds: float | None) -> bool:
    """Whether a report of this age is from before the reset. An agent too old to give the age is
    believed to speak of now."""
    if not age_seconds:
        return False
    started = session.get(RuntimeSetting, KEY)
    return started is not None and (
        datetime.now(UTC) - timedelta(seconds=age_seconds) < datetime.fromisoformat(started.value)
    )
