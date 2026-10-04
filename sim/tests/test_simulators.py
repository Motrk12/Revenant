"""The three file simulators: they must do what they claim, and nothing more."""

import hashlib

import pytest

from revenant_sim import encryptor, malicious_placeholder, mass_delete
from revenant_sim.sandbox import SandboxViolation


# --------------------------------------------------------------------------- encryptor
def test_victim_files_are_created_in_the_sandbox(sandbox):
    files = encryptor.create_victim_files(sandbox, count=5)
    assert len(files) == 5
    assert all(f.is_file() and f.parent == sandbox for f in files)


def test_encrypt_rewrites_and_renames_every_file(sandbox):
    encryptor.create_victim_files(sandbox, count=4)
    results = encryptor.encrypt(sandbox)

    assert len(results) == 4
    for item in results:
        assert item.locked.endswith(encryptor.LOCKED_SUFFIX)
        assert item.sha256_before != item.sha256_after  # content really changed
        assert not (sandbox / item.original).exists() or item.original != item.locked


def test_encrypted_content_is_high_entropy(sandbox):
    """Ransomware-like output: the rewritten bytes must not still be the readable original."""
    encryptor.create_victim_files(sandbox, count=1)
    results = encryptor.encrypt(sandbox)
    data = (sandbox / results[0].locked.split("/")[-1]).read_bytes()
    assert b"benign document content" not in data
    assert len(set(data)) > 64  # random bytes cover most of the byte range


def test_encrypt_refuses_when_there_is_nothing_to_encrypt(sandbox):
    with pytest.raises(SandboxViolation):
        encryptor.encrypt(sandbox)


def test_encrypt_skips_already_locked_files(sandbox):
    encryptor.create_victim_files(sandbox, count=2)
    encryptor.encrypt(sandbox)
    with pytest.raises(SandboxViolation):  # everything is locked, nothing left to do
        encryptor.encrypt(sandbox)


def test_run_does_the_whole_thing_under_the_guard(sandbox):
    results = encryptor.run(sandbox, count=3)
    assert len(results) == 3


def test_encryptor_leaves_the_world_outside_alone(sandbox, tmp_path):
    """The canary: a file next to the sandbox must be untouched after a full run."""
    canary = tmp_path / "do_not_touch.txt"
    canary.write_text("original", encoding="utf-8")
    before = hashlib.sha256(canary.read_bytes()).hexdigest()

    encryptor.run(sandbox, count=3)

    assert canary.read_text(encoding="utf-8") == "original"
    assert hashlib.sha256(canary.read_bytes()).hexdigest() == before


# --------------------------------------------------------------------------- mass delete
def test_mass_delete_removes_only_sandbox_files(sandbox, tmp_path):
    canary = tmp_path / "keep_me.txt"
    canary.write_text("safe", encoding="utf-8")
    encryptor.create_victim_files(sandbox, count=3)

    deleted = mass_delete.run(sandbox)

    assert len(deleted) == 3
    assert not any(sandbox.rglob("*.txt"))
    assert canary.is_file()  # untouched


def test_mass_delete_on_an_empty_sandbox_is_a_no_op(sandbox):
    assert mass_delete.run(sandbox) == []


# --------------------------------------------------------------------------- placeholder
def test_placeholder_is_inert_and_hashed(sandbox):
    info = malicious_placeholder.drop(sandbox)
    # Read bytes, not text: the placeholder is written with CRLF line endings and text mode would
    # collapse them, so the hash would not match what the agent and vault actually see.
    raw = (sandbox / "suspicious_dropper.bat").read_bytes()
    body = raw.decode("utf-8")

    assert info["sha256"] == hashlib.sha256(raw).hexdigest()
    assert info["size_bytes"] == len(raw)
    assert "harmless" in body.lower()
    # It must not contain anything that could actually do damage if run by accident.
    for forbidden in ("del ", "format", "vssadmin", "bcdedit", "cipher", "powershell", "curl"):
        assert forbidden not in body.lower()


def test_placeholder_name_cannot_escape_the_sandbox(sandbox):
    with pytest.raises(SandboxViolation):
        malicious_placeholder.drop(sandbox, name="../escaped.bat")
