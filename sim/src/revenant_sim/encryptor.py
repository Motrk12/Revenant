"""Benign ransomware-behaviour simulator.

Mimics ransomware's *observable behaviour* — rapidly rewriting many files with high-entropy content
and renaming them — without any encryption, key, ransom note or network activity, and touching nothing
outside the sandbox. It exists to exercise the agent's behavioural detection and the recovery path.
"""

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

from revenant_sim.sandbox import SandboxViolation, ensure_within_sandbox, open_sandbox

LOCKED_SUFFIX = ".locked"


@dataclass(frozen=True)
class EncryptedFile:
    original: str
    locked: str
    sha256_before: str
    sha256_after: str


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def create_victim_files(root: Path, count: int = 20, size: int = 4096) -> list[Path]:
    """Create throwaway, low-entropy text files to be 'encrypted'."""
    files = []
    for i in range(count):
        path = ensure_within_sandbox(root / f"document_{i:03d}.txt", root)
        path.write_bytes(b"benign document content for Revenant simulation. " * (size // 48 + 1))
        files.append(path)
    return files


def encrypt(root: Path) -> list[EncryptedFile]:
    """Rewrite every non-locked file under the sandbox with high-entropy bytes and rename it."""
    results: list[EncryptedFile] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.name.endswith(LOCKED_SUFFIX):
            continue
        ensure_within_sandbox(path, root)
        before = _sha256(path)
        path.write_bytes(os.urandom(path.stat().st_size or 4096))  # high-entropy, like ciphertext
        locked = ensure_within_sandbox(path.with_suffix(path.suffix + LOCKED_SUFFIX), root)
        path.rename(locked)
        results.append(EncryptedFile(str(path), str(locked), before, _sha256(locked)))
    if not results:
        raise SandboxViolation("no victim files found to encrypt; create them first")
    return results


def run(sandbox: str | os.PathLike[str] | None = None, count: int = 20) -> list[EncryptedFile]:
    """Full run: enforce the sandbox guard, create victims, then 'encrypt' them."""
    root = open_sandbox(sandbox)
    create_victim_files(root, count)
    return encrypt(root)


if __name__ == "__main__":  # pragma: no cover
    for item in run():
        print(f"locked {item.locked}")
