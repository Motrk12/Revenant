"""The runtime mode flag and the live-update hub that feeds the dashboard WebSocket."""

import asyncio

from revenant_backend.services.runtime import Runtime, UpdateHub


def test_mode_defaults_and_switch():
    runtime = Runtime()
    assert runtime.mode == "autonomous"
    runtime.set_mode("manual")
    assert runtime.mode == "manual"


def test_hub_fans_out_to_subscribers():
    async def scenario():
        hub = UpdateHub()
        a = hub.subscribe()
        b = hub.subscribe()
        assert hub.subscriber_count == 2
        await hub.publish({"type": "incident", "id": 1})
        return await a.get(), await b.get()

    msg_a, msg_b = asyncio.run(scenario())
    assert msg_a == {"type": "incident", "id": 1}
    assert msg_b == {"type": "incident", "id": 1}


def test_hub_unsubscribe_stops_delivery():
    async def scenario():
        hub = UpdateHub()
        q = hub.subscribe()
        hub.unsubscribe(q)
        await hub.publish({"type": "alert"})
        return hub.subscriber_count, q.empty()

    count, empty = asyncio.run(scenario())
    assert count == 0 and empty is True
