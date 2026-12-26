"""Signed command round-trip: issue -> agent fetch -> verify signature -> ack."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from revenant_backend.models import Action, Command, Endpoint, Incident
from revenant_backend.security import signing
from revenant_backend.services import commands as command_service

from .conftest import AGENT_CN


def _make_endpoint(session) -> Endpoint:
    endpoint = Endpoint(hostname="PC-01", client_cn=AGENT_CN, status="healthy")
    session.add(endpoint)
    session.commit()
    return endpoint


def test_issue_fetch_verify_ack(client, session, signer, agent_headers):
    endpoint = _make_endpoint(session)
    command = command_service.issue_command(
        session, signer, endpoint_id=endpoint.id, kind="terminate", target="pid:1234"
    )
    session.commit()

    # Agent long-polls for commands; the pending command is returned and marked delivered.
    response = client.get("/api/v1/commands", headers=agent_headers)
    assert response.status_code == 200
    commands = response.json()["commands"]
    assert len(commands) == 1
    wire = commands[0]

    # The agent verifies the backend's signature before acting.
    body = signing.verify(signer.public_key, wire["signed_payload"], wire["signature"])
    assert body["kind"] == "terminate"
    assert body["target"] == "pid:1234"
    assert body["endpoint_id"] == endpoint.id
    assert "nonce" in body and "issued_at" in body

    session.expire_all()
    assert session.get(Command, command.id).status == "sent"

    # Acknowledge the result.
    ack = client.post(
        "/api/v1/commands/ack",
        headers=agent_headers,
        json={"command_id": command.id, "success": True, "result": "terminated"},
    )
    assert ack.status_code == 200 and ack.json()["status"] == "acked"
    session.expire_all()
    done = session.get(Command, command.id)
    assert done.success is True and done.result == "terminated"


def test_tampered_command_is_rejected(session, signer):
    endpoint = _make_endpoint(session)
    command = command_service.issue_command(
        session, signer, endpoint_id=endpoint.id, kind="delete", target="C:/evil.exe"
    )
    # Flip a byte in the signed payload -> verification must fail.
    tampered = "A" + command.signed_payload[1:]
    with pytest.raises(signing.InvalidSignature):
        signing.verify(signer.public_key, tampered, command.signature)

    # A signature from a different key must also fail.
    other = signing.CommandSigner.generate()
    with pytest.raises(signing.InvalidSignature):
        signing.verify(other.public_key, command.signed_payload, command.signature)


def test_unknown_command_kind_rejected(session, signer):
    endpoint = _make_endpoint(session)
    with pytest.raises(ValueError):
        command_service.issue_command(session, signer, endpoint_id=endpoint.id, kind="format_disk")


def test_ack_unknown_command(client, session, agent_headers):
    _make_endpoint(session)
    response = client.post(
        "/api/v1/commands/ack",
        headers=agent_headers,
        json={"command_id": 999, "success": False, "result": "n/a"},
    )
    assert response.status_code == 200 and response.json()["status"] == "unknown"


def test_a_pc_cannot_acknowledge_another_pcs_order(client, session, signer):
    """A compromised PC could otherwise cancel a stop order meant for another one."""
    endpoint = _make_endpoint(session)
    command = command_service.issue_command(
        session, signer, endpoint_id=endpoint.id, kind="terminate", target="pid:7"
    )
    session.commit()
    response = client.post(
        "/api/v1/commands/ack",
        headers={"X-Client-Cert-CN": "agent-other"},
        json={"command_id": command.id, "success": True, "result": "done"},
    )
    assert response.json()["status"] == "unknown"
    session.expire_all()
    assert session.get(Command, command.id).status == "pending"


@pytest.mark.parametrize("wait", ["false", "true"])
def test_polling_keeps_a_pc_marked_as_seen(client, session, signer, agent_headers, wait):
    endpoint = _make_endpoint(session)
    command_service.issue_command(session, signer, endpoint_id=endpoint.id, kind="isolate")
    session.commit()
    client.get("/api/v1/commands", params={"wait": wait}, headers=agent_headers)
    session.expire_all()
    assert session.get(Endpoint, endpoint.id).last_seen is not None


def test_commands_only_returned_to_owning_agent(client, session, signer):
    endpoint = _make_endpoint(session)
    command_service.issue_command(session, signer, endpoint_id=endpoint.id, kind="isolate")
    session.commit()
    # A different agent CN must not receive PC-01's command (it registers as its own endpoint).
    other = client.get("/api/v1/commands", headers={"X-Client-Cert-CN": "agent-other"})
    assert other.status_code == 200 and other.json()["commands"] == []
    assert session.scalars(select(Command).where(Command.status == "pending")).one() is not None


def test_a_restores_file_is_stored_once_in_the_signed_payload(session, signer):
    """The agent executes the signed copy; a second copy beside it doubled every restore."""
    import base64
    import json

    endpoint = _make_endpoint(session)
    content = base64.b64encode(b"x" * 5000).decode()
    command = command_service.issue_command(
        session, signer, endpoint_id=endpoint.id, kind="restore", target="C:/a.txt",
        args={"version": 3, "sha256": "ab", "content_base64": content},
    )
    assert command.args == {"version": 3, "sha256": "ab", "content_bytes": 5000}
    signed = json.loads(base64.b64decode(command.signed_payload))["args"]
    assert signed["content_base64"] == content


def test_the_lookups_on_every_poll_do_not_read_the_commands_themselves(session):
    """Restores make the rows large. Finding what is pending and counting what was recently issued
    must come from the indexes, or each poll gets slower with every recovery."""
    from sqlalchemy import text

    if session.get_bind().dialect.name != "sqlite":
        pytest.skip("asks SQLite how it would look them up")

    def plan(sql):
        return " ".join(r[-1] for r in session.execute(text("EXPLAIN QUERY PLAN " + sql)))

    unanswered = plan(
        "SELECT id FROM commands WHERE endpoint_id = 1 AND status IN ('pending', 'sent')"
    )
    assert "ix_commands_endpoint_status" in unanswered
    recent = plan(
        "SELECT count(id) FROM commands WHERE endpoint_id = 1 AND issued_at >= '2026-01-01'"
        " AND kind != 'restore'"
    )
    assert "COVERING INDEX ix_commands_endpoint_issued" in recent


# ---- orders whose answer was lost, and orders that waited too long ----
def _order(session, signer, kind, *, autonomous=True, args=None):
    """An order as the control unit gives it, with its entry in the audit log."""
    endpoint = session.scalar(select(Endpoint)) or _make_endpoint(session)
    incident = Incident(endpoint_id=endpoint.id, title="attack", state="responding")
    session.add(incident)
    session.flush()
    action = Action(incident_id=incident.id, kind=kind, target="C:/x", autonomous=autonomous)
    session.add(action)
    session.flush()
    command = command_service.issue_command(
        session, signer, endpoint_id=endpoint.id, kind=kind, target="C:/x", args=args,
        action=action,
    )
    session.commit()
    return command, action, incident


def _collect(session, signer, command, **later):
    now = datetime.now(UTC) + timedelta(**later)
    due, expired = command_service.collect(session, signer, command.endpoint_id, now)
    session.commit()
    return due, expired


def test_an_order_whose_answer_was_lost_is_sent_again(session, signer):
    """The connection breaks after the PC fetched its orders: they used to be gone."""
    command, _, _ = _order(session, signer, "quarantine")
    [first], _ = _collect(session, signer, command)
    before = signing.verify(signer.public_key, first.signed_payload, first.signature)
    assert _collect(session, signer, command, seconds=5) == ([], [])  # it may be working on it

    [again], _ = _collect(session, signer, command, seconds=11)
    after = signing.verify(signer.public_key, again.signed_payload, again.signature)
    assert again.id == command.id and again.deliveries == 2
    assert after["nonce"] != before["nonce"]  # the agent refuses one it has seen before
    assert {k: after[k] for k in ("kind", "target", "args", "endpoint_id")} == {
        k: before[k] for k in ("kind", "target", "args", "endpoint_id")
    }
    command_service.acknowledge(session, command.endpoint_id, command.id, True, "done")
    session.commit()
    assert _collect(session, signer, command, minutes=5) == ([], [])


def test_an_order_the_pc_is_still_working_on_is_neither_repeated_nor_given_up(session, signer):
    """A restore can take minutes to download, and the PC asks for new orders meanwhile."""
    restore, _, _ = _order(session, signer, "restore", args={"version_id": 1, "sha256": "ab"})
    _collect(session, signer, restore)
    stop, _, _ = _order(session, signer, "terminate")
    now = datetime.now(UTC) + timedelta(minutes=5)
    for _ in range(command_service.MAX_DELIVERIES + 1):
        due, expired = command_service.collect(
            session, signer, restore.endpoint_id, now, working={restore.id}
        )
        assert restore not in due and expired == []
    assert stop.status == "sent" and restore.deliveries == 1


def test_a_stop_order_does_not_wait_behind_hundreds_of_restores(session, signer):
    limit = command_service.RESTORES_AT_ONCE
    endpoint = _make_endpoint(session)
    for i in range(limit + 50):
        command_service.issue_command(
            session, signer, endpoint_id=endpoint.id, kind="restore", target=f"C:/{i}.txt",
            args={"version_id": i, "sha256": "ab"},
        )
    stop = command_service.issue_command(
        session, signer, endpoint_id=endpoint.id, kind="terminate", target="pid:7"
    )
    first, _ = command_service.collect(session, signer, endpoint.id)
    session.commit()
    assert len(first) == limit + 1 and stop in first
    working = {c.id for c in first if c.kind == "restore"}
    assert command_service.collect(session, signer, endpoint.id, working=working) == ([], [])
    done = sorted(working)[:30]
    for order in done:
        command_service.acknowledge(session, endpoint.id, order, True, "ab")
    command_service.acknowledge(session, endpoint.id, stop.id, True, "stopped")
    session.commit()
    more, _ = command_service.collect(
        session, signer, endpoint.id, working=working - set(done)
    )
    assert len(more) == 30 and all(c.kind == "restore" for c in more)


def test_the_pc_names_the_orders_it_is_working_on(client, session, signer, agent_headers):
    endpoint = _make_endpoint(session)
    order = command_service.issue_command(
        session, signer, endpoint_id=endpoint.id, kind="restore", target="C:/a",
        args={"version_id": 1},
    )
    order.status, order.deliveries = "sent", 1
    order.signed_at = order.delivered_at = datetime.now(UTC) - timedelta(minutes=1)
    session.commit()

    def ask(**params):
        return client.get("/api/v1/commands", headers=agent_headers, params=params)

    assert ask(working=f"{order.id},99").json()["commands"] == []
    assert ask(working="1;drop").status_code == 422
    assert [c["id"] for c in ask().json()["commands"]] == [order.id]


def test_an_order_is_not_repeated_for_ever(session, signer):
    command, action, _ = _order(session, signer, "quarantine")
    handed_over = 0
    for minute in range(20):
        due, expired = _collect(session, signer, command, minutes=minute)
        handed_over += len(due)
        if expired:
            break
    assert handed_over == command_service.MAX_DELIVERIES
    assert command.status == "expired" and command.result == "the PC did not answer"
    assert action.result == "expired"


def test_an_order_that_waited_is_signed_again_on_its_way_out(session, signer):
    """The agent refuses a signature older than 15 minutes, so a PC that was switched off never
    carried out what it was told meanwhile."""
    command, _, _ = _order(session, signer, "block_ip")
    issued = signing.verify(signer.public_key, command.signed_payload, command.signature)
    [order], _ = _collect(session, signer, command, minutes=30)
    body = signing.verify(signer.public_key, order.signed_payload, order.signature)
    assert body["nonce"] != issued["nonce"] and order.deliveries == 1


def test_a_late_restore_makes_the_agent_look_for_newer_saves(session, signer):
    args = {"version": 1, "version_id": 4, "sha256": "ab", "size": 3}
    command, _, _ = _order(session, signer, "restore", args=args)
    [order], _ = _collect(session, signer, command, hours=8)
    body = signing.verify(signer.public_key, order.signed_payload, order.signature)
    assert datetime.fromisoformat(body["args"]["not_if_saved_after"]) <= datetime.now(UTC)
    assert body["args"] | args == body["args"]


@pytest.mark.parametrize("kind, autonomous, args, valid, too_late, becomes", [
    ("terminate", True, None, {"minutes": 9}, {"minutes": 11}, "expired"),
    ("terminate", False, None, {"minutes": 9}, {"minutes": 11}, "expired"),
    ("isolate", True, None, {"minutes": 59}, {"minutes": 61}, "expired"),
    ("block_ip", False, None, {"hours": 23}, {"hours": 25}, "expired"),
    # Not carried out late, and not forgotten either: deleting waits for a human again.
    ("delete", True, None, {"minutes": 59}, {"minutes": 61}, "awaiting_approval"),
    ("delete", False, None, {"hours": 23}, {"hours": 25}, "awaiting_approval"),
    # The agent checks for newer saves, or it is too old to do so.
    ("restore", True, {"version_id": 1}, {"hours": 23}, {"hours": 25}, "expired"),
    ("restore", True, {"content_base64": "eA=="}, {"minutes": 14}, {"minutes": 16}, "expired"),
])
def test_an_order_is_only_valid_for_so_long(
    session, signer, kind, autonomous, args, valid, too_late, becomes
):
    """Nobody wants a PC isolated, or a file deleted, over something from the day before."""
    in_time, _, _ = _order(session, signer, kind, autonomous=autonomous, args=args)
    due, expired = _collect(session, signer, in_time, **valid)
    assert due == [in_time] and expired == []
    command_service.acknowledge(session, in_time.endpoint_id, in_time.id, True, "ok")

    late, action, _ = _order(session, signer, kind, autonomous=autonomous, args=args)
    due, expired = _collect(session, signer, late, **too_late)
    assert due == [] and expired == [late]
    assert late.status == "expired" and action.result == becomes


def test_a_late_delete_of_a_closed_incident_does_not_come_back(session, signer):
    command, action, incident = _order(session, signer, "delete")
    incident.state = "resolved"
    session.commit()
    _collect(session, signer, command, hours=2)
    assert action.result == "expired"


def test_without_the_signing_key_no_order_goes_out_under_an_old_signature(session, signer):
    command, _, _ = _order(session, signer, "quarantine")
    assert _collect(session, None, command, minutes=6) == ([], [])
    [order], _ = _collect(session, signer, command, minutes=6)
    assert order.deliveries == 1

