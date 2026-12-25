"""The files a PC already had when protection began.

The agent backs up what changes. Files nobody touches would never get a copy, and the first program
to change them could be the attacker. So the agent also goes through the protected folders by itself
and reports what it copied as ``found``, separately from what it saw changing:

* a file this server knows nothing about is recorded as its first backup, dated when the file was
  last written. That is no change: it never counts towards the encryption rule, and never as a
  file an attack has damaged. When the attack comes a moment after the copy, or while the copying
  is still going on, its date says that this content is older than the attack;
* one it knows with the same content needs no new entry;
* one it knows with other content was changed while the agent was not running. That is a change
  like any other, so it is handed back as an ordinary ``file_version`` event. Files that were
  encrypted while protection was off are noticed that way.

The agent keeps its own list of what is stored. ``current_set`` names the database and the vault
that list is true for, so that an agent whose server started over with an empty one copies
everything again.
"""

import secrets
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from revenant_backend.models import FileVersion, RuntimeSetting
from revenant_backend.schemas import EventIn, FoundFileIn
from revenant_backend.vault_client import VaultClient, VaultUnavailable

INSTALLATION_KEY = "installation_id"
VAULT_KEY = "vault_id"


def take_in(session: Session, endpoint_id: int, found: list[FoundFileIn]) -> list[EventIn]:
    """Record the first backups among `found`. Returns the others that hold new content, as events
    for the caller to treat like changes the agent saw happen."""
    newest = _newest(session, endpoint_id, [f.path for f in found])
    now = datetime.now(UTC)
    changed: list[EventIn] = []
    for file in found:
        known = newest.get(file.path)
        newest[file.path] = file.sha256
        at = file.changed_at or now
        written = min(at if at.tzinfo else at.replace(tzinfo=UTC), now)
        if known is None:
            session.add(FileVersion(
                endpoint_id=endpoint_id, path=file.path, sha256=file.sha256,
                size_bytes=file.size_bytes, high_entropy_ratio=file.high_entropy_ratio,
                format=file.format, first_backup=True, ts=written,
            ))
        elif known != file.sha256:
            changed.append(EventIn(
                type="file_version",
                ts=written,
                payload=file.model_dump(exclude={"changed_at"}) | {"while_agent_was_off": True},
            ))
    return changed


def _newest(session: Session, endpoint_id: int, paths: list[str]) -> dict[str, str]:
    """The content this server knows as the newest of each path."""
    newest: dict[str, str] = {}
    for at in range(0, len(paths), 500):
        for path, sha256 in session.execute(
            select(FileVersion.path, FileVersion.sha256)
            .where(
                FileVersion.endpoint_id == endpoint_id,
                FileVersion.path.in_(paths[at:at + 500]),
            )
            .order_by(FileVersion.id)
        ):
            newest[path] = sha256
    return newest


def note_set(session: Session, vault: VaultClient | None) -> None:
    """Keep the names of this database and of its vault up to date. A vault that does not answer has
    not changed: the last known name stays."""
    if session.get(RuntimeSetting, INSTALLATION_KEY) is None:
        session.add(RuntimeSetting(key=INSTALLATION_KEY, value=secrets.token_hex(16)))
    if vault is None:
        return
    try:
        vault_id = vault.vault_id()
    except VaultUnavailable:
        return
    known = session.get(RuntimeSetting, VAULT_KEY)
    if vault_id and (known is None or known.value != vault_id):
        session.merge(RuntimeSetting(key=VAULT_KEY, value=vault_id))


def current_set(session: Session) -> str | None:
    """What the agents' lists of stored files are true for; None until both names are known."""
    known = dict(session.execute(
        select(RuntimeSetting.key, RuntimeSetting.value).where(
            RuntimeSetting.key.in_((INSTALLATION_KEY, VAULT_KEY))
        )
    ).all())
    if len(known) < 2:
        return None
    return f"{known[INSTALLATION_KEY]}/{known[VAULT_KEY]}"
