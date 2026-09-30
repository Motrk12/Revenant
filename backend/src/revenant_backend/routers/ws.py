"""Dashboard live-updates WebSocket: streams detection/incident events from the UpdateHub."""

import asyncio
import contextlib

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from revenant_backend.services.runtime import Runtime

router = APIRouter()


@router.websocket("/ws/updates")
async def updates(websocket: WebSocket) -> None:
    runtime: Runtime = websocket.app.state.runtime
    await websocket.accept()
    queue = runtime.hub.subscribe()
    await websocket.send_json({"type": "hello", "mode": runtime.mode})
    try:
        while True:
            message = await queue.get()
            await websocket.send_json(message)
    except WebSocketDisconnect:
        pass
    finally:
        runtime.hub.unsubscribe(queue)
        with contextlib.suppress(RuntimeError):
            await websocket.close()


async def broadcast_ping(runtime: Runtime) -> None:  # small helper used by tests
    await runtime.hub.publish({"type": "ping"})
    await asyncio.sleep(0)
