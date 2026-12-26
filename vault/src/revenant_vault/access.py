"""Who may add versions to the vault.

Each PC has its own key, which is good for nothing but adding versions to that PC's own backups. A
key is ``rv1.<PC>.<generation>.<proof>``, and the proof is computed from the backend token, which no
PC ever sees: a PC cannot turn its key into another's, and the vault needs no list of them. The
management server makes the keys (``revenant_backend.services.identity``; keep the two in step) and
tells the vault from which generation on a PC's keys count. That is how it takes one back.

The *shared* key is from before that: one for all PCs, good for any of them. It counts until the
management server says that no PC needs it any more.
"""

import hmac
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Access:
    """What the management server last said."""

    shared_key: bool = True
    generations: dict[str, int] = field(default_factory=dict)  # PC -> the first one that counts


def vault_key(secret: str, endpoint_id: int, generation: int) -> str:
    name = f"rv1.{endpoint_id}.{generation}"
    mac = hmac.new(secret.encode(), f"revenant vault key {name}".encode(), "sha256")
    return f"{name}.{mac.hexdigest()}"


def same(given: str, expected: str) -> bool:
    return bool(expected) and hmac.compare_digest(given.encode(), expected.encode())


def may_push(
    token: str, endpoint_id: int, access: Access, *, agent_token: str, backend_token: str
) -> bool:
    if same(token, backend_token):
        return True  # the management server itself
    if same(token, agent_token):
        return access.shared_key
    parts = token.split(".")
    if not backend_token or len(parts) != 4 or not (parts[2].isdecimal() and len(parts[2]) < 10):
        return False
    generation = int(parts[2])
    return (
        generation >= access.generations.get(str(endpoint_id), 0)
        and same(token, vault_key(backend_token, endpoint_id, generation))
    )
