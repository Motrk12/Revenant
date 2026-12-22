"""Dashboard live-updates WebSocket: streams detection/incident events from the UpdateHub."""

import asyncio
import contextlib

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from revenant_backend import db
from revenant_backend.security.operator_auth import resolve_principal
from revenant_backend.services.runtime import Runtime

router = APIRouter()


@router.websocket("/ws/updates")
async def updates(websocket: WebSocket) -> None:
    runtime: Runtime = websocket.app.state.runtime
    # Live detections are admin data: refuse the handshake to anyone else.
    principal = resolve_principal(websocket)
    if principal is None or principal.role != "admin":
        await websocket.close(code=4401)
        return
    await websocket.accept()
    queue = runtime.hub.subscribe()
    with db.session_scope() as session:
        mode = runtime.load_mode(session)
    await websocket.send_json({"type": "hello", "mode": mode})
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
