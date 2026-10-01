"""Mass-delete simulator — removes files, sandbox only (mimics destructive wiper behaviour)."""

import os
from pathlib import Path

from revenant_sim.sandbox import ensure_within_sandbox, open_sandbox


def run(sandbox: str | os.PathLike[str] | None = None) -> list[str]:
    """Delete every file under the sandbox. Each path is re-checked to be inside the sandbox."""
    root = open_sandbox(sandbox)
    deleted = []
    for path in sorted(root.rglob("*")):
        if path.is_file():
            ensure_within_sandbox(path, root)
            path.unlink()
            deleted.append(str(path))
    return deleted


if __name__ == "__main__":  # pragma: no cover
    for p in run():
        print(f"deleted {p}")
