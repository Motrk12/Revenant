"""Harmless 'malicious binary' placeholder for testing file-drop detection and quarantine.

This drops a file that only *stands in* for a dropped malware sample — its content is an inert script
that prints a line and exits. It performs no malicious action; it exists so the agent's file-drop and
quarantine paths can be exercised without any real binary.
"""

import hashlib
import os
from pathlib import Path

from revenant_sim.sandbox import ensure_within_sandbox, open_sandbox

# An inert placeholder: prints and exits. Not an executable dropper — just a marker file.
PLACEHOLDER_CONTENT = (
    "@echo off\r\n"
    "echo Revenant benign placeholder - this file is harmless and does nothing.\r\n"
    "exit /b 0\r\n"
)


def drop(sandbox: str | os.PathLike[str] | None = None, name: str = "suspicious_dropper.bat") -> dict:
    """Write the benign placeholder into the sandbox; return its path and SHA-256."""
    root = open_sandbox(sandbox)
    path = ensure_within_sandbox(root / name, root)
    data = PLACEHOLDER_CONTENT.encode("utf-8")
    path.write_bytes(data)
    return {"path": str(path), "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data)}


if __name__ == "__main__":  # pragma: no cover
    print(drop())
