"""The safety core: every simulator must pass through these guards before touching the filesystem.

Two independent locks:
1. ``SANDBOX=1`` must be set in the environment — nothing runs otherwise.
2. Every path a simulator touches must resolve to inside the dedicated sandbox folder.

Together these make it impossible for a simulator to run on a real machine by accident or to escape its
folder, which is what keeps this harness harmless.
"""

import os
from pathlib import Path

SANDBOX_ENV = "SANDBOX"
DEFAULT_SANDBOX_DIRNAME = "sandbox"


class SandboxViolation(RuntimeError):
    """Raised when a simulator is run unsafely (no SANDBOX=1, or a path outside the sandbox)."""


def sandbox_enabled() -> bool:
    return os.environ.get(SANDBOX_ENV) == "1"


def require_sandbox_enabled() -> None:
    if not sandbox_enabled():
        raise SandboxViolation(
            "refusing to run: set SANDBOX=1 and run only inside an isolated, offline VM"
        )


def sandbox_root(explicit: str | os.PathLike[str] | None = None) -> Path:
    """The sandbox directory: the explicit path, else $SANDBOX_DIR, else ./sandbox next to sim/."""
    if explicit is not None:
        return Path(explicit).resolve()
    env = os.environ.get("SANDBOX_DIR")
    if env:
        return Path(env).resolve()
    return (Path(__file__).resolve().parents[2] / DEFAULT_SANDBOX_DIRNAME).resolve()


def ensure_within_sandbox(path: str | os.PathLike[str], root: Path) -> Path:
    """Resolve `path` and confirm it is inside `root`; raise SandboxViolation otherwise."""
    resolved = Path(path).resolve()
    root = root.resolve()
    if resolved != root and root not in resolved.parents:
        raise SandboxViolation(f"path escapes the sandbox: {resolved} not under {root}")
    return resolved


def open_sandbox(explicit: str | os.PathLike[str] | None = None) -> Path:
    """Full guard: require SANDBOX=1, create and return the sandbox root."""
    require_sandbox_enabled()
    root = sandbox_root(explicit)
    root.mkdir(parents=True, exist_ok=True)
    return root
