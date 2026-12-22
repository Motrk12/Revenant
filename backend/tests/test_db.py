"""The SQLite setup used by the native launcher must survive a large write during a long-poll."""

import asyncio
import time

import httpx
from sqlalchemy import text

from revenant_backend import db


def test_readers_are_not_locked_out_by_a_large_write(tmp_path):
    # Ingesting an attack writes every restore's content in one transaction. Past SQLite's page
    # cache that used to lock the whole file, so the agent's long-poll failed with "database is
    # locked" and both sides waited on each other: 32 files took 28 s instead of 2.
    engine = db.configure(f"sqlite:///{(tmp_path / 'lock.db').as_posix()}")
    with engine.begin() as setup:
        setup.execute(text("create table t (body text)"))
    with engine.connect() as writer, engine.connect() as reader:
        for _ in range(8):
            writer.execute(text("insert into t values (:b)"), {"b": "x" * 1_000_000})
        assert reader.execute(text("select count(*) from t")).scalar() == 0  # not yet committed
        writer.commit()
        reader.rollback()
        assert reader.execute(text("select count(*) from t")).scalar() == 8
    engine.dispose()


def test_a_waiting_long_poll_does_not_freeze_the_server(app, agent_headers):
    # The long-poll stamps the endpoint's last_seen, a write, so it waits while a large ingest holds
    # SQLite's write lock. Waiting on the event loop stopped the server for every other request.
    async def scenario() -> tuple[float, int]:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            url = "/api/v1/commands"
            await client.get(url, headers=agent_headers)  # registers the endpoint
            with db.get_engine().connect() as ingest:
                ingest.execute(text("update endpoints set status = 'infected'"))
                poll = asyncio.create_task(
                    client.get(url, params={"wait": "true"}, headers=agent_headers)
                )
                await asyncio.sleep(0.3)  # the long-poll has reached its write by now
                start = time.perf_counter()
                await client.get("/health")
                answered = time.perf_counter() - start
                ingest.rollback()
            app.state.settings.command_poll_seconds = 0
            return answered, (await poll).status_code

    app.state.settings.command_poll_seconds = 2
    answered, status = asyncio.run(asyncio.wait_for(scenario(), timeout=60))
    assert answered < 1.0
    assert status == 200


def test_more_waiting_agents_than_database_connections(app, monkeypatch):
    # Many long-polls can wake in the same instant. If each takes a pooled connection on the event
    # loop and keeps it across an await, the 16th blocks the loop for 30 s, waiting for a connection
    # that only the blocked loop could release.
    sleep = asyncio.sleep

    async def wake_together(delay: float) -> None:
        await sleep(delay - time.monotonic() % delay if delay == 0.5 else delay)

    monkeypatch.setattr(asyncio, "sleep", wake_together)
    app.state.settings.command_poll_seconds = 1.5

    async def scenario() -> tuple[list[int], float]:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            agents = [{"X-Client-Cert-CN": f"pc{i}"} for i in range(40)]
            for headers in agents:
                await client.get("/api/v1/commands", headers=headers)  # registers the endpoint
            start = time.perf_counter()
            replies = await asyncio.gather(*(
                client.get("/api/v1/commands", params={"wait": "true"}, headers=headers)
                for headers in agents
            ))
            return [r.status_code for r in replies], time.perf_counter() - start

    statuses, seconds = asyncio.run(asyncio.wait_for(scenario(), timeout=200))
    assert statuses == [200] * 40
    assert seconds < 15
