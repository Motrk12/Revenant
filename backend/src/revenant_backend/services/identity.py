"""Which PC is calling, and what it may do.

A PC is one row in ``endpoints``. Its history, its incidents and its backups hang on that row's id,
so connecting a PC again must lead back to the same row, or everything it had would be out of reach
just when it is needed.

**Certificates.** The row says which certificate speaks for the PC. Connecting it again issues a new
one, and the old one keeps counting until the new one is first used: an answer that got lost on the
way, or an installation that failed, leaves the PC protected as it was. From then on the old one is
refused, so a copy of it is worthless.

**Vault keys.** Every PC has its own key for the vault, good for nothing but adding versions to that
PC's own backups. The keys are not kept anywhere: each is computed from this server's vault token,
the PC's id and a number that goes up when an earlier key must stop working. The vault knows the
same token and checks keys by computing them again (``revenant_vault.access``; keep the two in
step).

PCs connected before that used one key for all. They get their own in the answer to their next
report, and once every connected PC has one the shared key stops working by itself.
"""

import hashlib
import hmac
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from revenant_backend.models import Endpoint
from revenant_backend.vault_client import VaultClient, VaultUnavailable


def vault_key(secret: str, endpoint_id: int, generation: int) -> str:
    name = f"rv1.{endpoint_id}.{generation}"
    mac = hmac.new(secret.encode(), f"revenant vault key {name}".encode(), "sha256")
    return f"{name}.{mac.hexdigest()}"


def fingerprint(key: str) -> str:
    """How an agent says which key it has without sending it."""
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def refusal(endpoint: Endpoint, serial: str | None) -> str | None:
    """Why a certificate with this serial number does not speak for the PC, or None when it does.
    The first use of a new one puts it in the place of the old one."""
    if serial is not None and serial == endpoint.new_cert_serial:
        endpoint.cert_serial = serial
        endpoint.new_cert_serial = None
        endpoint.disconnected_at = None
        endpoint.vault_generation += 1
        endpoint.own_vault_key = True  # it came with the certificate
        return None
    if endpoint.disconnected_at is not None:
        return "This PC was disconnected on the server. Connect it again with a new code."
    if endpoint.cert_serial is not None and serial != endpoint.cert_serial:
        return "This PC was connected again since, so this older connection has ended."
    return None


def expect(endpoint: Endpoint, serial: str) -> int:
    """Note the certificate just issued to a PC that is known already. Returns the generation of the
    vault key that goes with it."""
    endpoint.new_cert_serial = serial
    return endpoint.vault_generation + 1


def disconnect(endpoint: Endpoint) -> None:
    if endpoint.disconnected_at is not None:
        return
    endpoint.disconnected_at = datetime.now(UTC)
    endpoint.new_cert_serial = None  # one that is on its way must not connect it again
    endpoint.vault_generation += 1


def missing_vault_key(endpoint: Endpoint, reported: str | None, secret: str) -> str | None:
    """The key to send a PC whose agent says it uses another one; None when there is nothing to
    send. An agent from before 0.3 does not say, and could not take one."""
    if reported is None or not secret:
        return None
    key = vault_key(secret, endpoint.id, endpoint.vault_generation)
    endpoint.own_vault_key = reported == fingerprint(key)
    return None if endpoint.own_vault_key else key


def tell_vault(session: Session, vault: VaultClient | None) -> bool:
    """Tell the vault which keys count. It is told everything every time, so a vault that was off,
    or was replaced, knows it again soon. False when it does not answer."""
    if vault is None:
        return True
    endpoints = session.scalars(select(Endpoint)).all()
    shared = not endpoints or any(
        e.disconnected_at is None and not e.own_vault_key for e in endpoints
    )
    generations = {e.id: e.vault_generation for e in endpoints if e.vault_generation}
    try:
        vault.set_access(shared_key=shared, generations=generations)
    except VaultUnavailable:
        return False
    return True
