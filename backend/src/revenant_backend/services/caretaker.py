"""Work nobody asks for: what the server does by itself, every few seconds, as long as it runs.

One thread in one process (the agent API; see ``Settings.run_caretaker``). Each job gets its own
database session, and one that fails is logged and tried again next time without holding up the
others: a vault that is down must not stop anything else from being looked after.
"""

import logging
import threading
from collections.abc import Callable
from datetime import UTC, datetime

from fastapi import FastAPI
from sqlalchemy.orm import Session

from revenant_backend import db
from revenant_backend.services import recovery

logger = logging.getLogger(__name__)

INTERVAL_SECONDS = 15.0

Job = Callable[[FastAPI, Session, datetime], object]


def resume_recoveries(app: FastAPI, session: Session, now: datetime) -> None:
    if app.state.vault is not None and app.state.signer is not None:
        recovery.resume(session, app.state.signer, app.state.vault, now)


JOBS: tuple[Job, ...] = (resume_recoveries,)


class Caretaker:
    def __init__(self, app: FastAPI, interval: float = INTERVAL_SECONDS, jobs=JOBS):
        self._app = app
        self._interval = interval
        self._jobs = jobs
        self._failing: set[str] = set()
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="caretaker", daemon=True)

    def start(self) -> "Caretaker":
        self._thread.start()
        return self

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=10)

    def _run(self) -> None:
        while not self._stop.wait(self._interval):
            self.run_once()

    def run_once(self, now: datetime | None = None) -> None:
        now = now or datetime.now(UTC)
        for job in self._jobs:
            name = job.__name__
            session = db.session_scope()
            try:
                job(self._app, session, now)
                session.commit()
                self._failing.discard(name)
            except Exception:  # whatever it is, the next job and the next round still have to run
                session.rollback()
                if name not in self._failing:  # said once per outage, not every round
                    logger.exception("caretaker: %s failed", name)
                self._failing.add(name)
            finally:
                session.close()
