"""The safety core. These are the tests that matter most in this package.

Everything else in sim/ is only safe because these two locks hold: nothing runs without
``SANDBOX=1``, and no path outside the sandbox folder is ever accepted.
"""

import pytest

from revenant_sim import encryptor, malicious_placeholder, mass_delete
from revenant_sim.sandbox import (
    SandboxViolation,
    ensure_within_sandbox,
    open_sandbox,
    require_sandbox_enabled,
    sandbox_enabled,
    sandbox_root,
)


# --------------------------------------------------------------------------- lock 1: SANDBOX=1
def test_guard_is_closed_by_default(disarmed):
    assert sandbox_enabled() is False
    with pytest.raises(SandboxViolation):
        require_sandbox_enabled()


def test_guard_rejects_values_other_than_one(monkeypatch):
    for value in ("0", "true", "yes", "", "2"):
        monkeypatch.setenv("SANDBOX", value)
        assert sandbox_enabled() is False


def test_open_sandbox_refuses_when_disarmed(disarmed, tmp_path):
    with pytest.raises(SandboxViolation):
        open_sandbox(tmp_path)


@pytest.mark.parametrize(
    "run",
    [
        lambda: encryptor.run(),
        lambda: mass_delete.run(),
        lambda: malicious_placeholder.drop(),
    ],
    ids=["encryptor", "mass_delete", "malicious_placeholder"],
)
def test_every_simulator_refuses_without_the_flag(disarmed, run):
    """No simulator may do anything at all unless the operator armed the sandbox."""
    with pytest.raises(SandboxViolation):
        run()


# --------------------------------------------------------------------------- lock 2: containment
def test_path_inside_the_sandbox_is_accepted(sandbox):
    target = sandbox / "nested" / "file.txt"
    assert ensure_within_sandbox(target, sandbox) == target.resolve()


def test_the_root_itself_is_accepted(sandbox):
    assert ensure_within_sandbox(sandbox, sandbox) == sandbox.resolve()


@pytest.mark.parametrize(
    "escape",
    [
        "../outside.txt",
        "../../etc/passwd",
        "nested/../../outside.txt",
        "/etc/passwd",
        "/tmp",
    ],
)
def test_paths_escaping_the_sandbox_are_refused(sandbox, escape):
    with pytest.raises(SandboxViolation):
        ensure_within_sandbox(sandbox / escape if escape.startswith("..") else escape, sandbox)


def test_symlink_out_of_the_sandbox_is_refused(sandbox, tmp_path):
    """A symlink is the obvious way to smuggle a write out; resolve() must defeat it."""
    outside = tmp_path / "outside"
    outside.mkdir()
    link = sandbox / "escape"
    try:
        link.symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError) as exc:
        # Windows refuses symlink creation unless the process is elevated or Developer Mode is on.
        # The property under test is still covered on Linux and in the dev container; skipping
        # keeps the suite green for the team on Windows instead of demanding Administrator.
        pytest.skip(f"this system will not let us create a symlink to test with: {exc}")
    with pytest.raises(SandboxViolation):
        ensure_within_sandbox(link / "victim.txt", sandbox)


def test_a_sibling_directory_sharing_a_prefix_is_refused(sandbox):
    """`/x/sandbox_evil` must not pass as being inside `/x/sandbox`."""
    sibling = sandbox.parent / f"{sandbox.name}_evil"
    sibling.mkdir()
    with pytest.raises(SandboxViolation):
        ensure_within_sandbox(sibling / "file.txt", sandbox)


# --------------------------------------------------------------------------- root resolution
def test_explicit_root_wins_over_the_environment(sandbox, tmp_path):
    explicit = tmp_path / "explicit"
    assert sandbox_root(explicit) == explicit.resolve()


def test_environment_root_is_used_when_no_explicit_path(sandbox):
    assert sandbox_root() == sandbox.resolve()


def test_open_sandbox_creates_the_folder(monkeypatch, tmp_path):
    monkeypatch.setenv("SANDBOX", "1")
    root = tmp_path / "made" / "here"
    assert open_sandbox(root).is_dir()
