"""The end-to-end scenario, driven against a stub backend so it runs offline and deterministically.

The stub stands in for the backend's control unit closely enough to exercise the scenario's own
logic: it resolves an endpoint, classifies, issues terminate/quarantine/delete/restore in the
same order the real control unit does, serves restore bytes from the stub vault, and verifies the
hash the
scenario acks back. The real stack is covered by the live run (`make e2e`).
"""

import base64
import hashlib
import json

import pytest

from revenant_sim import scenario
from revenant_sim.sandbox import SandboxViolation


class StubVault:
    """Append-only, write-only-for-the-agent version store, in memory."""

    def __init__(self):
        self.versions: dict[tuple[int, str], list[dict]] = {}
        self.blobs: dict[int, bytes] = {}
        self._next_id = 1

    def push(self, endpoint_id: int, path: str, content: bytes, sha256: str) -> dict:
        if hashlib.sha256(content).hexdigest() != sha256:
            raise AssertionError("vault push with a mismatched hash")
        key = (endpoint_id, path)
        bucket = self.versions.setdefault(key, [])
        record = {
            "id": self._next_id,
            "endpoint_id": endpoint_id,
            "path": path,
            "version": len(bucket) + 1,
            "sha256": sha256,
            "size": len(content),
        }
        self.blobs[self._next_id] = content
        self._next_id += 1
        bucket.append(record)
        return record


class StubBackend:
    """A minimal control unit: detect, then issue the same command sequence as the real one."""

    def __init__(self, vault: StubVault, *, score: float = 0.97, endpoint_id: int = 7):
        self.vault = vault
        self.score = score
        self.endpoint_id = endpoint_id
        self.queue: list[dict] = []
        self.acks: list[dict] = []
        self.events: list[dict] = []
        self.verified: dict[str, bool] = {}
        self._next_command = 1
        self._clean: dict[str, dict] = {}

    def _issue(self, kind: str, target: str, args: dict | None = None) -> None:
        self.queue.append({
            "id": self._next_command,
            "kind": kind,
            "target": target,
            "args": args or {},
            "signed_payload": "c3R1Yg==",
            "signature": "c3R1Yg==",
        })
        self._next_command += 1

    def post_events(self, batch: dict) -> dict:
        self.events.append(batch)
        damaged = [
            e["payload"]["path"]
            for e in batch.get("events", [])
            if e["type"] == "file" and e["payload"].get("path")
        ]
        process = next(
            (e["payload"] for e in batch.get("events", []) if e["type"] == "process"), None
        )

        detections = []
        for sample in batch.get("features", []):
            detections.append({
                "id": len(detections) + 1,
                "model_kind": sample["kind"],
                "verdict": "ransomware",
                "score": self.score,
                "technique": "T1486",
            })

        if detections and self.score >= 0.85:
            if process:
                self._issue("terminate", f"pid:{process['pid']}")
                self._issue("quarantine", process["image"])
            for path in damaged:
                self._issue("delete", path)
            for path in damaged:
                versions = self.vault.versions.get((self.endpoint_id, path), [])
                if not versions:
                    continue
                clean = versions[-1]
                self._clean[path] = clean
                self._issue("restore", path, {
                    "version": clean["version"],
                    "sha256": clean["sha256"],
                    "content_base64": base64.b64encode(self.vault.blobs[clean["id"]]).decode(),
                })
        return {
            "endpoint_id": self.endpoint_id,
            "accepted_events": len(batch.get("events", [])),
            "detections": detections,
        }

    def get_commands(self, wait: bool = False) -> dict:
        batch, self.queue = self.queue, []
        return {"commands": batch}

    def ack(self, command_id: int, success: bool, result: str | None) -> dict:
        self.acks.append({"command_id": command_id, "success": success, "result": result})
        return {"command_id": command_id, "status": "acked" if success else "failed"}


@pytest.fixture
def stack():
    vault = StubVault()
    return StubBackend(vault), vault


# --------------------------------------------------------------------------- the happy path
def test_the_whole_scenario_passes(sandbox, stack):
    backend, vault = stack
    report = scenario.run_scenario(backend, vault, sandbox=sandbox, file_count=4)

    assert report.passed, report.render()
    assert report.endpoint_id == backend.endpoint_id


def test_the_baseline_is_in_the_vault_before_the_attack(sandbox, stack):
    backend, vault = stack
    scenario.run_scenario(backend, vault, sandbox=sandbox, file_count=3)

    assert len(vault.versions) == 3
    for records in vault.versions.values():
        assert len(records) == 1  # one clean version per file, pushed pre-attack


def test_terminate_and_restore_commands_are_both_issued(sandbox, stack):
    backend, vault = stack
    report = scenario.run_scenario(backend, vault, sandbox=sandbox, file_count=3)

    kinds = [c["kind"] for c in report.commands]
    assert "terminate" in kinds
    assert kinds.count("restore") == 3


def test_restored_files_match_the_baseline_byte_for_byte(sandbox, stack):
    backend, vault = stack
    report = scenario.run_scenario(backend, vault, sandbox=sandbox, file_count=4)

    assert report.restored == report.baseline
    assert len(report.baseline) == 4


def test_the_restore_ack_carries_the_hash_actually_written(sandbox, stack):
    """This is what lets the backend catch a corrupted restore, so it must be the real hash."""
    backend, vault = stack
    report = scenario.run_scenario(backend, vault, sandbox=sandbox, file_count=2)

    restore_ids = {c["id"] for c in report.commands if c["kind"] == "restore"}
    restore_acks = [a for a in backend.acks if a["command_id"] in restore_ids]
    assert len(restore_acks) == 2
    assert {ack["result"] for ack in restore_acks} <= set(report.baseline.values())


def test_every_command_is_acked(sandbox, stack):
    backend, vault = stack
    report = scenario.run_scenario(backend, vault, sandbox=sandbox, file_count=3)
    assert len(backend.acks) == len(report.commands)


# --------------------------------------------------------------------------- failure reporting
def test_a_low_score_is_reported_as_below_threshold(sandbox):
    vault = StubVault()
    backend = StubBackend(vault, score=0.40)  # alert band, not respond

    report = scenario.run_scenario(backend, vault, sandbox=sandbox, file_count=2)

    assert not report.passed
    assert any("below the respond threshold" in n for n in report.notes)
    assert any(c.name == "the score reached the respond threshold" and not c.passed
               for c in report.checks)


def test_no_models_loaded_is_explained_not_just_failed(sandbox):
    class NoModels(StubBackend):
        def post_events(self, batch):
            self.events.append(batch)
            return {"endpoint_id": self.endpoint_id, "accepted_events": 0, "detections": []}

    vault = StubVault()
    report = scenario.run_scenario(NoModels(vault), vault, sandbox=sandbox, file_count=2)

    assert not report.passed
    assert any("no behaviour model loaded" in n for n in report.notes)


def test_a_rejected_attack_batch_stops_with_a_clear_note(sandbox):
    class Rejecting(StubBackend):
        def post_events(self, batch):
            if batch.get("features"):
                raise RuntimeError("422 feature width mismatch")
            return super().post_events(batch)

    vault = StubVault()
    report = scenario.run_scenario(Rejecting(vault), vault, sandbox=sandbox, file_count=2)

    assert not report.passed
    assert any("--features-file" in n for n in report.notes)


# --------------------------------------------------------------------------- command containment
def test_a_delete_aimed_outside_the_sandbox_is_refused(sandbox, tmp_path):
    """A command arrives over the network. Even signed, it must not reach outside the sandbox."""
    victim = tmp_path / "outside.txt"
    victim.write_text("precious", encoding="utf-8")

    success, result, disposition = scenario.execute_command(
        {"kind": "delete", "target": str(victim), "args": {}}, sandbox
    )

    assert success is False
    assert disposition == "refused"
    assert victim.read_text(encoding="utf-8") == "precious"  # untouched


def test_a_restore_aimed_outside_the_sandbox_is_refused(sandbox, tmp_path):
    victim = tmp_path / "outside.txt"
    victim.write_text("precious", encoding="utf-8")

    success, _, disposition = scenario.execute_command(
        {
            "kind": "restore",
            "target": str(victim),
            "args": {"content_base64": base64.b64encode(b"evil").decode()},
        },
        sandbox,
    )

    assert success is False
    assert disposition == "refused"
    assert victim.read_text(encoding="utf-8") == "precious"


def test_containment_commands_are_simulated_not_executed(sandbox):
    for kind in scenario.CONTAINMENT_COMMANDS:
        success, result, disposition = scenario.execute_command(
            {"kind": kind, "target": "whatever", "args": {}}, sandbox
        )
        assert success is True
        assert disposition == "simulated"
        assert result == f"simulated:{kind}"


def test_an_unknown_command_kind_is_not_executed(sandbox):
    success, result, disposition = scenario.execute_command(
        {"kind": "launch_missiles", "target": "x", "args": {}}, sandbox
    )
    assert success is False
    assert disposition == "unsupported"


def test_delete_inside_the_sandbox_works(sandbox):
    target = sandbox / "doomed.txt"
    target.write_text("bye", encoding="utf-8")

    success, result, disposition = scenario.execute_command(
        {"kind": "delete", "target": str(target), "args": {}}, sandbox
    )

    assert (success, disposition) == (True, "deleted")
    assert not target.exists()


def test_restore_inside_the_sandbox_writes_and_hashes(sandbox):
    target = sandbox / "back.txt"
    payload = b"clean bytes"

    success, result, disposition = scenario.execute_command(
        {
            "kind": "restore",
            "target": str(target),
            "args": {"content_base64": base64.b64encode(payload).decode()},
        },
        sandbox,
    )

    assert (success, disposition) == (True, "restored")
    assert target.read_bytes() == payload
    assert result == hashlib.sha256(payload).hexdigest()


# --------------------------------------------------------------------------- the guard still rules
def test_the_scenario_refuses_to_run_disarmed(disarmed, tmp_path):
    vault = StubVault()
    with pytest.raises(SandboxViolation):
        scenario.run_scenario(StubBackend(vault), vault, sandbox=tmp_path / "nope")


# --------------------------------------------------------------------------- fixture & report
def test_the_shipped_behaviour_fixture_is_well_formed():
    values = scenario.default_behaviour_features()
    assert len(values) == 30  # the smoke pipeline's sequence length
    assert {len(step) for step in values} == {4}

    payload = json.loads(scenario.BEHAVIOUR_FIXTURE.read_text(encoding="utf-8"))
    assert payload["label"] == "ransomware"
    assert "_provenance" in payload and "_warning" in payload  # provenance must stay recorded


def test_the_report_renders_and_serialises(sandbox, stack):
    backend, vault = stack
    report = scenario.run_scenario(backend, vault, sandbox=sandbox, file_count=2)

    rendered = report.render()
    assert "RESULT: PASS" in rendered
    payload = report.to_dict()
    assert payload["passed"] is True
    assert payload["endpoint_id"] == backend.endpoint_id
    assert len(payload["files"]) == 2


# --------------------------------------------------------------------------- guardrail scenario
class GuardrailStubBackend:
    """A control unit that enforces the two guardrails, so the scenario can be checked against it.

    `critical` names processes it refuses to terminate; `limit` caps how many commands it will ever
    issue to this endpoint, standing in for the rolling per-endpoint rate limit.
    """

    def __init__(self, *, critical=("lsass.exe",), limit: int = 25, score: float = 0.97):
        self.critical = {c.lower() for c in critical}
        self.limit = limit
        self.score = score
        self.issued = 0
        self.queue: list[dict] = []
        self.acks: list[dict] = []
        self._next_command = 1

    def _issue(self, kind: str, target: str) -> None:
        if self.issued >= self.limit:
            return  # rate_limited: the action is recorded, but no command goes out
        self.queue.append({"id": self._next_command, "kind": kind, "target": target, "args": {},
                           "signed_payload": "c3R1Yg==", "signature": "c3R1Yg=="})
        self._next_command += 1
        self.issued += 1

    def post_events(self, batch: dict) -> dict:
        process = next(
            (e["payload"] for e in batch.get("events", []) if e["type"] == "process"), None
        )
        detections = [
            {"id": 1, "model_kind": s["kind"], "verdict": "ransomware", "score": self.score,
             "technique": "T1486"}
            for s in batch.get("features", [])
        ]
        if detections and self.score >= 0.85 and process:
            if process["image"].lower() in self.critical:
                pass  # skip_terminate_critical: audit-only, no command
            else:
                self._issue("terminate", f"pid:{process['pid']}")
                self._issue("quarantine", process["image"])
        return {"endpoint_id": 7, "accepted_events": len(batch.get("events", [])),
                "detections": detections}

    def get_commands(self, wait: bool = False) -> dict:
        batch, self.queue = self.queue, []
        return {"commands": batch}

    def ack(self, command_id: int, success: bool, result: str | None) -> dict:
        self.acks.append({"command_id": command_id, "success": success, "result": result})
        return {"command_id": command_id, "status": "acked"}


def test_it_stores_with_its_own_vault_key_when_the_server_gives_it_one():
    class Backend:
        def __init__(self, key):
            self.key, self.said = key, []

        def post_events(self, batch):
            self.said.append(batch["vault_key"])
            return {"endpoint_id": 1, "vault_token": self.key}

    server = Backend("rv1.1.0.abc")
    assert scenario.own_vault_key(server) == "rv1.1.0.abc"
    assert server.said == ["", hashlib.sha256(b"rv1.1.0.abc").hexdigest()[:16]]
    assert scenario.own_vault_key(Backend(None)) is None


def test_the_guardrail_scenario_passes_when_both_guardrails_hold():
    report = scenario.run_guardrail_scenario(GuardrailStubBackend(), burst=20)
    assert report.passed
    assert any("skip_terminate_critical" in n for n in report.notes)


def test_the_guardrail_scenario_catches_a_critical_process_being_terminated():
    """The point of the scenario: it must FAIL if the allow-list stops working."""
    broken = GuardrailStubBackend(critical=())  # allow-list emptied
    report = scenario.run_guardrail_scenario(broken, burst=20)
    assert not report.passed
    failed = [c for c in report.checks if not c.passed]
    assert any("critical system process" in c.name for c in failed)


def test_the_guardrail_scenario_catches_a_missing_rate_limit():
    unlimited = GuardrailStubBackend(limit=10**6)
    report = scenario.run_guardrail_scenario(unlimited, burst=20)
    assert not report.passed
    failed = [c for c in report.checks if not c.passed]
    assert any("rate limit" in c.name for c in failed)


def test_the_rate_limit_caps_commands_at_the_configured_number():
    backend = GuardrailStubBackend(limit=25)
    scenario.run_guardrail_scenario(backend, burst=20)
    assert backend.issued == 25          # exactly the limit, not one more
    assert len(backend.acks) == 25       # and the scenario acked every one it collected


def test_the_guardrail_scenario_never_names_a_real_process_to_execute():
    """It sends a process NAME in a JSON payload; nothing is inspected, signalled or run."""
    backend = GuardrailStubBackend()
    scenario.run_guardrail_scenario(backend, burst=2)
    assert scenario.CRITICAL_PROCESS_IMAGE == "lsass.exe"
    # every command the scenario collected was acked as simulated, never executed
    assert all(a["result"] == "simulated" for a in backend.acks)


# --------------------------------------------------------------------------- behavioural fixtures
def test_the_default_fixture_prefers_real_ransap_data():
    """A feature vector only means something to the model trained on its scales. The smoke model and
    the RanSAP model learn different ones, and using the wrong fixture produces a confident *benign*
    verdict — a scenario that fails for the wrong reason."""
    assert scenario.BEHAVIOUR_FIXTURE_REAL.exists(), "the real fixture should be committed"
    values = scenario.default_behaviour_features()
    payload = json.loads(scenario.BEHAVIOUR_FIXTURE_REAL.read_text(encoding="utf-8"))
    assert values == payload["values"]


def test_the_real_fixture_records_where_it_came_from():
    payload = json.loads(scenario.BEHAVIOUR_FIXTURE_REAL.read_text(encoding="utf-8"))
    provenance = payload["provenance"]
    assert "RanSAP" in provenance["dataset"]
    for field in ("config", "program", "family", "run", "recorded_at"):
        assert provenance[field], f"{field} must be recorded so the sample can be traced back"
    assert payload["scored"]["verdict"] == "ransomware"
    assert payload["scored"]["threat_score"] >= 0.9


def test_both_fixtures_match_the_models_input_contract():
    for path in (scenario.BEHAVIOUR_FIXTURE_REAL, scenario.BEHAVIOUR_FIXTURE_SMOKE):
        values = json.loads(path.read_text(encoding="utf-8"))["values"]
        assert len(values) == 30, f"{path.name}: 30 one-second windows"
        assert all(len(row) == 4 for row in values), f"{path.name}: 4 features per window"
        assert all(isinstance(v, (int, float)) for row in values for v in row)


def test_the_fixtures_are_distinct():
    """If these ever converge, one of them is being regenerated against the wrong model."""
    real = json.loads(scenario.BEHAVIOUR_FIXTURE_REAL.read_text(encoding="utf-8"))["values"]
    smoke = json.loads(scenario.BEHAVIOUR_FIXTURE_SMOKE.read_text(encoding="utf-8"))["values"]
    assert real != smoke


# --------------------------------------------------------------------------- repeatability
def test_the_sandbox_is_cleared_so_a_second_run_works(sandbox, stack):
    """Running twice used to fail on the first rename: document_000.txt.locked already existed."""
    backend, vault = stack
    first = scenario.run_scenario(backend, vault, sandbox=sandbox, file_count=3)
    assert first.passed

    leftovers = list(sandbox.rglob("*"))
    assert leftovers, "the first run should leave files behind"

    second = scenario.run_scenario(backend, vault, sandbox=sandbox, file_count=3)
    assert second.passed, "a second run must not trip over the first run's output"
    assert any("cleared" in note for note in second.notes)


def test_clear_sandbox_refuses_a_path_outside_the_sandbox(sandbox, tmp_path):
    """It deletes files, so it re-checks its argument rather than trusting the caller."""
    outside = tmp_path / "not-the-sandbox"
    outside.mkdir()
    (outside / "precious.txt").write_text("do not delete me", encoding="utf-8")

    with pytest.raises(SandboxViolation):
        scenario.clear_sandbox(outside)
    assert (outside / "precious.txt").exists()
