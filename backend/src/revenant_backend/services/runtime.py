"""Runtime state shared across requests: response mode and the live-update hub.

The mode is kept in the database, not in this process: the console and the agent API run as separate
processes, so a switch made in one has to reach the other. It also survives a restart. The hub is
per process; the dashboard WebSocket subscribes to it.
"""

import asyncio
import contextlib
from typing import Any, Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from revenant_backend.models import RuntimeSetting
from revenant_backend.services.corroboration import FlowWindow

# Three-step escalation ladder. "semi_auto" sits between the other two: everything reversible
# happens immediately, only irreversible destruction waits for a human. The per-action table
# lives in services/policy.py, which is the only place that decides what a mode permits.
Mode = Literal["autonomous", "semi_auto", "manual"]
MODES: tuple[Mode, ...] = ("autonomous", "semi_auto", "manual")
MODE_KEY = "mode"


class UpdateHub:
    """Fan-out of JSON-serialisable update messages to every connected dashboard WebSocket."""

    def __init__(self) -> None:
        self._subscribers: set[asyncio.Queue] = set()

    def subscribe(self) -> asyncio.Queue:
        queue: asyncio.Queue = asyncio.Queue(maxsize=100)
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue) -> None:
        self._subscribers.discard(queue)

    async def publish(self, message: dict[str, Any]) -> None:
        for queue in list(self._subscribers):
            with contextlib.suppress(asyncio.QueueFull):
                queue.put_nowait(message)

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)


class Runtime:
    def __init__(self, mode: Mode = "autonomous") -> None:
        self.mode: Mode = mode
        self.hub = UpdateHub()
        self.flows = FlowWindow()

    def set_mode(self, mode: Mode) -> None:
        self.mode = mode

    def load_mode(self, session: Session) -> Mode:
        """The mode in force now: what the operator last chose, in whichever process.

        Before any choice it is this process's own default. A value nobody recognises becomes
        ``manual``: it must never authorise an action.
        """
        saved = session.scalar(select(RuntimeSetting.value).where(RuntimeSetting.key == MODE_KEY))
        if saved is not None:
            self.mode = saved if saved in MODES else "manual"
        return self.mode

    def save_mode(self, session: Session, mode: Mode) -> None:
        session.merge(RuntimeSetting(key=MODE_KEY, value=mode))
        self.set_mode(mode)
