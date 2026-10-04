"""Process-wide runtime state shared across requests: response mode and the live-update hub.

Kept deliberately small in Prompt 3 — the control unit (Prompt 4) drives the mode and publishes
incident-timeline updates through the same hub the dashboard WebSocket subscribes to.
"""

import asyncio
import contextlib
from typing import Any, Literal

# Three-step escalation ladder. "semi_auto" sits between the other two: everything reversible
# happens immediately, only irreversible destruction waits for a human. The per-action table
# lives in services/policy.py, which is the only place that decides what a mode permits.
Mode = Literal["autonomous", "semi_auto", "manual"]
MODES: tuple[Mode, ...] = ("autonomous", "semi_auto", "manual")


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

    def set_mode(self, mode: Mode) -> None:
        self.mode = mode
