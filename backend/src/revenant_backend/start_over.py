"""Start over with an empty database and an empty vault, keeping the PCs that are named.

    python -m revenant_backend.start_over D:\\Revenant D:\\Revenant-backups\\before-reset --pc PC-01

Revenant has to be closed. Nothing is deleted: the old database, vault and logs are moved to the
second folder as they are, and moving them back undoes the reset.

What stays is the mode, and for each PC named with ``--pc`` (the name given at set-up) its
certificate, so that it goes on reporting without being set up again. It gets a number no PC had
before. The agent remembers for a day which orders it has carried out, by number of the order and of
the PC; the orders are counted from one again, so with its old number a new order could be taken for
one of those and not be carried out.

The agent notices the new vault with its first report and copies every file again.
"""

import argparse
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session

from revenant_backend.models import Endpoint, RuntimeSetting
from revenant_backend.services import fresh_start

DATABASE = "revenant.db"
MOVED = (DATABASE, f"{DATABASE}-wal", f"{DATABASE}-shm", "vault", "logs")
MODE = "mode"


class NotPossible(Exception):
    """Why nothing was changed."""


def _open(path: Path):
    return create_engine(f"sqlite:///{path.as_posix()}")


def _create(path: Path) -> None:
    """An empty database, made the way the server makes it."""
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"], cwd=Path(__file__).parents[2],
        env={**os.environ, "REVENANT_DATABASE_URL": f"sqlite:///{path.as_posix()}"},
        check=True, capture_output=True,
    )


def _carry_over(old: Path, new: Path, names: list[str]) -> list[str]:
    """Put the named PCs and the mode into the new database. Returns the names of the PCs."""
    source, target = _open(old), _open(new)
    try:
        with Session(source) as before, Session(target) as after:
            number = before.scalar(select(func.max(Endpoint.id))) or 0
            kept = []
            for name in names:
                pc = before.scalar(select(Endpoint).where(Endpoint.client_cn == name))
                if pc is None or pc.disconnected_at is not None:
                    raise NotPossible(f"there is no connected PC named {name}")
                number += 1
                after.add(Endpoint(
                    id=number, hostname=pc.hostname, os_version=pc.os_version,
                    agent_version=pc.agent_version, client_cn=pc.client_cn,
                    cert_serial=pc.cert_serial, new_cert_serial=pc.new_cert_serial,
                    # It is sent the key that goes with its new number. Until then it has none that
                    # counts, which is no reason to let the key in that all PCs used to share.
                    own_vault_key=True,
                ))
                kept.append(name)
            mode = before.get(RuntimeSetting, MODE)
            if mode is not None:
                after.add(RuntimeSetting(key=MODE, value=mode.value))
            fresh_start.note(after, datetime.now(UTC))
            after.commit()
            return kept
    finally:
        source.dispose()
        target.dispose()


def start_over(data: Path, aside: Path, names: list[str]) -> list[str]:
    """Do it, or change nothing and raise NotPossible. Returns the names of the PCs that stay."""
    if not (data / DATABASE).is_file():
        raise NotPossible(f"there is no database in {data}")
    if aside.exists():
        raise NotPossible(f"{aside} exists already; the old data needs a folder of its own")
    fresh = data / "fresh.db"
    fresh.unlink(missing_ok=True)
    moved: list[tuple[Path, Path]] = []
    try:
        _create(fresh)
        kept = _carry_over(data / DATABASE, fresh, names)
        aside.mkdir(parents=True)
        for name in MOVED:
            if (data / name).exists():
                (data / name).rename(aside / name)
                moved.append((data / name, aside / name))
        fresh.rename(data / DATABASE)
        return kept
    except (OSError, NotPossible, subprocess.CalledProcessError) as why:
        for was, now in reversed(moved):
            now.rename(was)
        if aside.is_dir() and not any(aside.iterdir()):
            aside.rmdir()
        fresh.unlink(missing_ok=True)
        if isinstance(why, OSError):  # Windows does not move a file that a program has open
            raise NotPossible(f"close Revenant first ({why})") from why
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description="Start over with an empty database and vault.")
    parser.add_argument("data", type=Path, help="Revenant's data folder")
    parser.add_argument("aside", type=Path, help="a new folder on the same drive for the old data")
    parser.add_argument("--pc", action="append", default=[], metavar="NAME", help="a PC that stays")
    given = parser.parse_args()
    try:
        kept = start_over(given.data, given.aside, given.pc)
    except NotPossible as why:
        print(f"Nothing was changed: {why}")
        return 1
    print(f"Clean. PCs that stay: {', '.join(kept) or 'none'}. The old data is in {given.aside}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
