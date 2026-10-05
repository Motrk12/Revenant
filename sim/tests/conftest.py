"""Shared fixtures for the simulator tests.

Every test runs with the sandbox guard *armed* (``SANDBOX=1``) and pointed at a pytest ``tmp_path``,
so the simulators behave exactly as they do in the offline VM while never touching the real
``sim/sandbox/`` folder or anything else on the machine.
"""

import pytest

from revenant_sim.sandbox import SANDBOX_ENV


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    """An armed sandbox rooted at a temporary directory. Returns the root path."""
    root = tmp_path / "sandbox"
    root.mkdir()
    monkeypatch.setenv(SANDBOX_ENV, "1")
    monkeypatch.setenv("SANDBOX_DIR", str(root))
    return root


@pytest.fixture
def disarmed(monkeypatch):
    """The sandbox guard *not* armed, to prove the simulators refuse to run."""
    monkeypatch.delenv(SANDBOX_ENV, raising=False)
