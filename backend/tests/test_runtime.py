"""The runtime mode flag and the live-update hub that feeds the dashboard WebSocket."""

import asyncio

from revenant_backend.models import RuntimeSetting
from revenant_backend.services.runtime import Runtime, UpdateHub


def test_mode_defaults_and_switch():
    runtime = Runtime()
    assert runtime.mode == "autonomous"
    runtime.set_mode("manual")
    assert runtime.mode == "manual"


def test_a_mode_switch_reaches_the_other_process(client, session):
    """The console and the agent API are two processes, each with its own Runtime; what they share
    is the database. The agent API used to stay autonomous whatever the operator chose."""
    agent_api = Runtime()
    assert agent_api.load_mode(session) == "autonomous"

    assert client.post("/api/v1/mode", json={"mode": "manual"}).json() == {"mode": "manual"}

    assert agent_api.load_mode(session) == "manual"
    assert Runtime().load_mode(session) == "manual"  # and it survives a restart
    assert client.get("/api/v1/mode").json() == {"mode": "manual"}


def test_an_unreadable_saved_mode_is_the_most_cautious_one(session):
    session.merge(RuntimeSetting(key="mode", value="automatic"))
    session.flush()
    assert Runtime().load_mode(session) == "manual"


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
