"""Signed command round-trip: issue -> agent fetch -> verify signature -> ack."""

import pytest
from sqlalchemy import select

from revenant_backend.models import Command, Endpoint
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


def test_commands_only_returned_to_owning_agent(client, session, signer):
    endpoint = _make_endpoint(session)
    command_service.issue_command(session, signer, endpoint_id=endpoint.id, kind="isolate")
    session.commit()
    # A different agent CN must not receive PC-01's command (it registers as its own endpoint).
    other = client.get("/api/v1/commands", headers={"X-Client-Cert-CN": "agent-other"})
    assert other.status_code == 200 and other.json()["commands"] == []
    assert session.scalars(select(Command).where(Command.status == "pending")).one() is not None
