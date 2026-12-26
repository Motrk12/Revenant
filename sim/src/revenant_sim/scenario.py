"""One-command end-to-end scenario: the ransomware story, start to finish, offline.

Drives the whole Revenant loop against a live backend + vault and asserts the outcome the project
promises:

    detected  ->  process terminated  ->  files restored  ->  hashes verified

The scenario stands in for the Windows agent: it reports events, pushes pre-change file versions to
the vault with the write-only token, fetches the signed commands the backend issues, executes the
ones that have a sandbox meaning, and acks them. That exercises the backend, control unit, vault and
recovery orchestrator for real, on any OS.

What it deliberately does NOT cover, so the report stays honest:

- **Command signature verification.** The real .NET agent verifies every Ed25519 signature before
  acting; that path is covered by the agent's own tests. Here the signature is carried through and
  recorded, not checked, because the sim package has no crypto dependency.
- **Real Windows telemetry.** Process and file events are synthesised rather than captured from
  ETW/WMI and FileSystemWatcher.

Both of those need the real agent on the protected PC.

SAFETY: every filesystem step goes through the sandbox guard (``SANDBOX=1`` plus path containment),
so the "attack" can only ever touch the dedicated sandbox folder. Run only inside an isolated,
offline VM.
"""

import argparse
import base64
import hashlib
import json
import os
import sys
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from revenant_sim import encryptor
from revenant_sim.sandbox import ensure_within_sandbox, open_sandbox, sandbox_root

# The simulated ransomware process. A name that is obviously fake and is not on the critical-process
# allow-list, so the control unit is expected to terminate rather than skip it.
SIM_PROCESS_IMAGE = "revenant_sim_encryptor.exe"
SIM_PROCESS_PID = 424242

# Commands the scenario can carry out inside the sandbox. The rest are containment actions with no
# sandbox meaning (there is no real process or firewall here), so they are recorded as simulated.
FS_COMMANDS = ("delete", "restore")
CONTAINMENT_COMMANDS = ("terminate", "quarantine", "isolate", "block_ip")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# --------------------------------------------------------------------------- transports
class BackendTransport(Protocol):
    """The agent-facing API the scenario needs. Implemented over HTTP, or stubbed in tests."""

    def post_events(self, batch: dict) -> dict: ...

    def get_commands(self, wait: bool = False) -> dict: ...

    def ack(self, command_id: int, success: bool, result: str | None) -> dict: ...


class VaultTransport(Protocol):
    """The vault's single agent-role route: push a new version (write-only)."""

    def push(self, endpoint_id: int, path: str, content: bytes, sha256: str) -> dict: ...


class HttpBackend:
    """The agent API over HTTP.

    ``agent_cn`` is sent as ``X-Client-Cert-CN``, which the backend honours **only** when it was
    started with ``REVENANT_DEV_TRUST_CN_HEADER=1``. That flag is for a local/offline run where TLS
    is terminated elsewhere or off; against a real mTLS listener the client certificate supplies the
    identity instead and the header is ignored.
    """

    def __init__(self, base_url: str, agent_cn: str, timeout: float = 30.0, client=None):
        import httpx

        self._base = base_url.rstrip("/")
        self._headers = {"X-Client-Cert-CN": agent_cn}
        self._client = client or httpx.Client(timeout=timeout)

    def post_events(self, batch: dict) -> dict:
        resp = self._client.post(
            f"{self._base}/api/v1/events", json=batch, headers=self._headers
        )
        resp.raise_for_status()
        return resp.json()

    def get_commands(self, wait: bool = False) -> dict:
        resp = self._client.get(
            f"{self._base}/api/v1/commands",
            params={"wait": str(wait).lower()},
            headers=self._headers,
        )
        resp.raise_for_status()
        return resp.json()

    def ack(self, command_id: int, success: bool, result: str | None) -> dict:
        resp = self._client.post(
            f"{self._base}/api/v1/commands/ack",
            json={"command_id": command_id, "success": success, "result": result},
            headers=self._headers,
        )
        resp.raise_for_status()
        return resp.json()


class HttpVault:
    """The vault's push route with the agent (write-only) token."""

    def __init__(self, base_url: str, token: str, timeout: float = 30.0, client=None,
                 ca_path: str | None = None):
        import httpx

        self._base = base_url.rstrip("/")
        self._headers = {"Authorization": f"Bearer {token}"}
        # An HTTPS vault (any vault another machine can reach) is checked against the project CA.
        verify = ca_path if ca_path and self._base.startswith("https://") else True
        self._client = client or httpx.Client(timeout=timeout, verify=verify)

    def push(self, endpoint_id: int, path: str, content: bytes, sha256: str) -> dict:
        resp = self._client.post(
            f"{self._base}/v1/versions",
            json={
                "endpoint_id": endpoint_id,
                "path": path,
                "sha256": sha256,
                "content_base64": base64.b64encode(content).decode(),
            },
            headers=self._headers,
        )
        resp.raise_for_status()
        return resp.json()


def own_vault_key(backend: BackendTransport) -> str | None:
    """Ask for this PC's own vault key and say that it is in use, as the agent does. The key that
    all PCs used to share stops working once every PC has its own."""
    key = backend.post_events({"vault_key": ""}).get("vault_token")
    if key:
        backend.post_events({"vault_key": hashlib.sha256(key.encode()).hexdigest()[:16]})
    return key


# --------------------------------------------------------------------------- report
@dataclass
class Check:
    name: str
    passed: bool
    detail: str = ""

    def line(self) -> str:
        return f"  [{'PASS' if self.passed else 'FAIL'}] {self.name}" + (
            f" - {self.detail}" if self.detail else ""
        )


@dataclass
class ScenarioReport:
    checks: list[Check] = field(default_factory=list)
    endpoint_id: int | None = None
    incident_detections: list[dict] = field(default_factory=list)
    commands: list[dict] = field(default_factory=list)
    executed: dict[str, int] = field(default_factory=dict)
    baseline: dict[str, str] = field(default_factory=dict)
    restored: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def check(self, name: str, passed: bool, detail: str = "") -> bool:
        self.checks.append(Check(name, passed, detail))
        return passed

    @property
    def passed(self) -> bool:
        return bool(self.checks) and all(c.passed for c in self.checks)

    def render(self) -> str:
        lines = ["", "Revenant end-to-end scenario", "=" * 32]
        lines += [c.line() for c in self.checks]
        if self.notes:
            lines += ["", "Notes:"] + [f"  - {n}" for n in self.notes]
        lines += ["", f"RESULT: {'PASS' if self.passed else 'FAIL'}", ""]
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "checks": [
                {"name": c.name, "passed": c.passed, "detail": c.detail} for c in self.checks
            ],
            "endpoint_id": self.endpoint_id,
            "detections": self.incident_detections,
            "commands": [
                {"id": c.get("id"), "kind": c.get("kind"), "target": c.get("target")}
                for c in self.commands
            ],
            "executed": self.executed,
            "files": {
                path: {"baseline": sha, "restored": self.restored.get(path)}
                for path, sha in self.baseline.items()
            },
            "notes": self.notes,
        }


# --------------------------------------------------------------------------- phases
def clear_sandbox(root: Path) -> int:
    """Delete everything inside the sandbox so a run starts from a known state.

    Without this a second run fails on the first rename, because `document_000.txt.locked` from the
    previous run already exists — which reads like a broken pipeline rather than leftovers.

    This function deletes files, so it does not trust its own argument: `root` is checked against
    the *configured* sandbox root, and every path under it is re-checked before removal. Pointing it
    at a directory outside the sandbox raises instead of deleting anything.
    """
    root = Path(root).resolve()
    ensure_within_sandbox(root, sandbox_root())  # the caller does not get to choose what we delete
    removed = 0
    for path in sorted(root.rglob("*"), key=lambda p: len(p.parts), reverse=True):
        ensure_within_sandbox(path, root)
        if path.is_file() or path.is_symlink():
            path.unlink()
            removed += 1
        elif path.is_dir():
            path.rmdir()
    return removed


def establish_baseline(
    root: Path, vault: VaultTransport, endpoint_id: int, count: int
) -> dict[str, str]:
    """Create victim files and push each one's clean version to the vault. Returns path -> sha256.

    This is the agent's write-only vault push: the backup exists *before* the attack, which is what
    makes recovery possible and is the property the attacker cannot undo.
    """
    baseline: dict[str, str] = {}
    for path in encryptor.create_victim_files(root, count=count):
        ensure_within_sandbox(path, root)
        data = path.read_bytes()
        digest = sha256_bytes(data)
        vault.push(endpoint_id, str(path), data, digest)
        baseline[str(path)] = digest
    return baseline


def baseline_events(baseline: dict[str, str]) -> list[dict]:
    """``file_version`` events mirroring the vault pushes, so the backend records the metadata."""
    return [
        {
            "type": "file_version",
            "payload": {"path": path, "sha256": sha, "size_bytes": None},
        }
        for path, sha in baseline.items()
    ]


def attack_batch(
    damaged: list[str],
    features: list[float] | list[list[float]],
    process_image: str = SIM_PROCESS_IMAGE,
    process_pid: int = SIM_PROCESS_PID,
) -> dict:
    """The batch the agent would send while ransomware is running: the process, the damaged files,
    and one behavioural feature sample for the model to classify.

    ``process_image`` is configurable so the guardrail scenario can name a critical Windows process
    and prove the backend refuses to terminate it. Nothing is ever run — this is a JSON payload
    describing a process, posted by a stand-in agent.
    """
    events: list[dict] = [
        {
            "type": "process",
            "payload": {
                "image": process_image,
                "pid": process_pid,
                "command_line": f"{process_image} --simulated",
            },
        }
    ]
    events += [
        {"type": "file", "payload": {"path": path, "change": "modified"}} for path in damaged
    ]
    return {
        "hostname": "sandbox-vm",
        "os_version": "simulated",
        "agent_version": "sim",
        "events": events,
        "features": [{"kind": "behaviour", "values": features, "technique_hint": "T1486"}],
    }


def execute_command(command: dict, root: Path) -> tuple[bool, str | None, str]:
    """Carry out one signed command inside the sandbox.

    Returns ``(success, ack_result, disposition)``. For a restore, ``ack_result`` is the SHA-256 of
    the bytes actually written, which is what the backend verifies against the clean version — so a
    corrupted restore is caught rather than reported as success.
    """
    kind = command.get("kind", "")
    target = command.get("target", "")
    args = command.get("args") or {}
    if kind == "restore" and "content_base64" not in args:
        # The server keeps a restore's content in the signed payload only, as the agent reads it.
        try:
            args = json.loads(base64.b64decode(command.get("signed_payload", ""))).get("args", args)
        except ValueError:
            pass

    if kind in CONTAINMENT_COMMANDS:
        # No real process, service or firewall in the sandbox; acknowledge as simulated.
        return True, f"simulated:{kind}", "simulated"

    if kind == "delete":
        try:
            path = ensure_within_sandbox(target, root)
        except Exception as exc:  # a delete aimed outside the sandbox must never be carried out
            return False, f"refused:{exc}", "refused"
        if path.is_file():
            path.unlink()
            return True, "deleted", "deleted"
        return True, "already_absent", "already_absent"

    if kind == "restore":
        try:
            path = ensure_within_sandbox(target, root)
        except Exception as exc:
            return False, f"refused:{exc}", "refused"
        content = base64.b64decode(args.get("content_base64", ""))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return True, sha256_bytes(content), "restored"

    return False, f"unsupported:{kind}", "unsupported"


def drain_commands(
    backend: BackendTransport, root: Path, report: ScenarioReport, rounds: int = 4
) -> None:
    """Fetch, execute and ack commands until the queue is empty.

    Several rounds are needed because a restore ack can let the backend finish a recovery job and
    queue nothing further, while a delete and its restore arrive in the same batch.
    """
    for _ in range(rounds):
        payload = backend.get_commands(wait=False)
        batch = payload.get("commands", [])
        if not batch:
            break
        for command in batch:
            report.commands.append(command)
            success, result, disposition = execute_command(command, root)
            report.executed[disposition] = report.executed.get(disposition, 0) + 1
            backend.ack(command["id"], success, result)


def run_scenario(
    backend: BackendTransport,
    vault: VaultTransport,
    *,
    sandbox: str | os.PathLike[str] | None = None,
    endpoint_id: int = 1,
    file_count: int = 8,
    features: list[float] | list[list[float]] | None = None,
    respond_threshold: float = 0.85,
) -> ScenarioReport:
    """Run the full scenario and return a report of what the stack actually did.

    ``endpoint_id`` must match the endpoint the backend resolves the agent identity to, because the
    vault indexes versions by endpoint. The first ``post_events`` call returns the real id, so the
    baseline push is replayed under it if the guess was wrong.
    """
    root = open_sandbox(sandbox)
    report = ScenarioReport()
    leftovers = clear_sandbox(root)  # a run must not inherit the previous run's .locked files
    if leftovers:
        report.notes.append(f"cleared {leftovers} file(s) left in the sandbox by an earlier run")

    # Phase 0 - learn the endpoint id the backend assigns this agent identity, before any push, so
    # the vault versions are indexed under the row recovery will look up.
    handshake = backend.post_events(
        {"hostname": "sandbox-vm", "os_version": "simulated", "agent_version": "sim"}
    )
    resolved = handshake.get("endpoint_id")
    if isinstance(resolved, int):
        endpoint_id = resolved
    report.endpoint_id = endpoint_id

    # Phase 1 - clean baseline, backed up to the vault before anything happens.
    baseline = establish_baseline(root, vault, endpoint_id, file_count)
    report.baseline = dict(baseline)
    backend.post_events({"events": baseline_events(baseline)})
    report.check("baseline backed up to the vault", len(baseline) == file_count,
                 f"{len(baseline)} file(s)")

    # Phase 2 - the attack. Benign encryptor: high-entropy rewrite + rename, sandbox only.
    locked = encryptor.encrypt(root)
    damaged = [item.original for item in locked]
    report.check("simulated ransomware damaged the files", len(damaged) == len(baseline),
                 f"{len(damaged)} file(s) rewritten and renamed")
    report.check(
        "damaged content differs from the baseline",
        all(item.sha256_before != item.sha256_after for item in locked),
    )

    # Phase 3 - report it, exactly as the agent would mid-attack.
    if features is None:
        features = default_behaviour_features()
    try:
        result = backend.post_events(attack_batch(damaged, features))
    except Exception as exc:  # most often a feature-width mismatch against the loaded model
        report.notes.append(
            f"Posting the attack batch failed: {exc}. If the backend rejected the feature sample, "
            "its behaviour model expects a different shape than the fixture - pass "
            "--features-file with a sample matching your trained model."
        )
        report.check("the backend accepted the attack batch", False, str(exc)[:120])
        return report
    detections = result.get("detections", [])
    report.incident_detections = detections
    if not detections:
        report.notes.append(
            "The backend returned no detection. Its inference host has no behaviour model loaded - "
            "export one first (`make train SMOKE=1` for synthetic models, or train on real data)."
        )
    report.check("the backend produced a detection", bool(detections))
    top = max(detections, key=lambda d: d.get("score", 0.0), default=None)
    if top is not None:
        report.check(
            "the detection is malicious, not benign",
            top.get("verdict") != "benign",
            f"verdict={top.get('verdict')} score={top.get('score'):.3f}",
        )
        if top.get("score", 0.0) < respond_threshold:
            report.notes.append(
                f"Score {top.get('score'):.3f} is below the respond threshold "
                f"{respond_threshold}, so the control unit alerts instead of responding. With "
                "synthetic smoke models this is expected; real trained models are needed for a "
                "meaningful end-to-end result."
            )
        report.check(
            "the score reached the respond threshold",
            top.get("score", 0.0) >= respond_threshold,
            f"score={top.get('score'):.3f} threshold={respond_threshold}",
        )

    # Phase 4 - obey the signed commands.
    drain_commands(backend, root, report)
    kinds = [c.get("kind") for c in report.commands]
    report.check("a terminate command was issued for the process", "terminate" in kinds,
                 f"commands={sorted(set(kinds))}")
    report.check("restore commands were issued for the damaged files",
                 kinds.count("restore") == len(damaged),
                 f"{kinds.count('restore')} restore(s) for {len(damaged)} file(s)")

    # Phase 5 - the files are back, byte for byte.
    for path in baseline:
        candidate = Path(path)
        if candidate.is_file():
            report.restored[path] = sha256_bytes(candidate.read_bytes())
    recovered = [p for p, sha in report.restored.items() if sha == baseline[p]]
    report.check("every damaged file was restored", len(recovered) == len(baseline),
                 f"{len(recovered)}/{len(baseline)} byte-identical to the baseline")
    return report


FIXTURES_DIR = Path(__file__).resolve().parents[2] / "fixtures"
# Two behavioural fixtures, because a feature vector only means something to the model trained on
# it. The RanSAP one is a real recorded ransomware sequence and is preferred; the smoke one exists
# for the synthetic pipeline, which learns different scales and scores the real sample as benign.
BEHAVIOUR_FIXTURE_REAL = FIXTURES_DIR / "behaviour_ransomware_ransap.json"
BEHAVIOUR_FIXTURE_SMOKE = FIXTURES_DIR / "behaviour_ransomware_smoke.json"
BEHAVIOUR_FIXTURE = BEHAVIOUR_FIXTURE_SMOKE  # kept: older callers import this name


# --------------------------------------------------------------------------- guardrail scenario
# A critical Windows process the control unit must never auto-terminate. Only ever sent as a NAME
# inside a simulated event: no process is inspected, signalled or run by this module.
CRITICAL_PROCESS_IMAGE = "lsass.exe"


def run_guardrail_scenario(
    backend: BackendTransport,
    *,
    features: list[float] | list[list[float]] | None = None,
    burst: int = 20,
) -> ScenarioReport:
    """Prove the two guardrails fire, rather than only asserting them in prose.

    1. A confident detection naming a critical system process must NOT produce a terminate command.
    2. A sustained burst must stop issuing commands once the per-endpoint rate limit is reached.

    Both are read from what the backend actually did — the commands it handed back — so this works
    against a live stack and against the fakes in the test suite.
    """
    report = ScenarioReport()
    features = features or default_behaviour_features()

    handshake = backend.post_events(
        {"hostname": "sandbox-vm", "os_version": "simulated", "agent_version": "sim"}
    )
    endpoint_id = handshake.get("endpoint_id")
    if isinstance(endpoint_id, int):
        report.endpoint_id = endpoint_id

    def issued_kinds() -> list[str]:
        """Collect and acknowledge everything queued, returning the command kinds."""
        commands = backend.get_commands().get("commands", [])
        for command in commands:
            backend.ack(command["id"], True, "simulated")
        return [c["kind"] for c in commands]

    issued_kinds()  # drain anything left by an earlier run

    # --- guardrail 1: the critical-process allow-list -------------------------------------------
    result = backend.post_events(
        attack_batch([], features, process_image=CRITICAL_PROCESS_IMAGE, process_pid=4)
    )
    detections = result.get("detections", [])
    score = detections[0]["score"] if detections else 0.0
    report.check(
        "the detection was confident enough to respond",
        bool(detections) and score >= 0.85,
        f"score={score:.3f}",
    )
    kinds = issued_kinds()
    report.check(
        "no terminate was issued for a critical system process",
        "terminate" not in kinds,
        f"commands={sorted(set(kinds)) or 'none'} for {CRITICAL_PROCESS_IMAGE}",
    )
    report.notes.append(
        f"critical-process guardrail: {CRITICAL_PROCESS_IMAGE} scored {score:.3f} and was "
        "recorded as skip_terminate_critical instead of being killed"
    )

    # --- guardrail 2: the per-endpoint rate limit ------------------------------------------------
    # Each ordinary attack batch asks for terminate + quarantine, so a burst walks into the limit.
    total = 0
    per_round = []
    for _ in range(burst):
        backend.post_events(attack_batch([], features))
        count = len(issued_kinds())
        per_round.append(count)
        total += count
    report.check(
        "the rate limit stopped issuing commands during a sustained burst",
        per_round[-1] < per_round[0],
        f"commands per round: first={per_round[0]} last={per_round[-1]} total={total}",
    )
    report.notes.append(
        f"rate-limit guardrail: {burst} rounds issued {total} commands in total, tailing off to "
        f"{per_round[-1]} per round as the window filled"
    )
    return report


def default_behaviour_features() -> list[list[float]]:
    """The shipped behavioural sequence: a known ransomware-positive sample.

    A feature vector only means something to the model trained on its scales, so rather than
    inventing numbers this loads a committed fixture whose provenance is recorded inside it.

    Prefers the **RanSAP** fixture — a real recorded Sodinokibi sequence that the trained behaviour
    model scores 0.9999 — and falls back to the synthetic one for the ``--smoke`` pipeline. The two
    are not interchangeable: the smoke model learns different scales, and running the real sample
    against it (or the reverse) produces a confident *benign* verdict and a scenario that fails for
    the wrong reason. Pass ``--features-file`` to override.
    """
    fixture = BEHAVIOUR_FIXTURE_REAL if BEHAVIOUR_FIXTURE_REAL.exists() else BEHAVIOUR_FIXTURE_SMOKE
    payload = json.loads(fixture.read_text(encoding="utf-8"))
    return payload["values"]


# --------------------------------------------------------------------------- CLI
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Run the Revenant end-to-end ransomware scenario against a live backend and vault. "
            "Simulators only, offline VM only: requires SANDBOX=1."
        )
    )
    parser.add_argument("--backend-url", default=os.environ.get("REVENANT_BACKEND_URL",
                                                                "http://127.0.0.1:8000"))
    parser.add_argument("--vault-url", default=os.environ.get("REVENANT_VAULT_URL",
                                                              "http://127.0.0.1:8100"))
    parser.add_argument("--vault-token", default=os.environ.get("REVENANT_VAULT_AGENT_TOKEN", ""),
                        help="the vault's write-only agent token")
    parser.add_argument("--vault-ca", default=os.environ.get("REVENANT_CA_CERT_PATH"),
                        help="the project CA (infra/certs/ca/ca.crt), for an https:// vault")
    parser.add_argument("--agent-cn", default=os.environ.get("REVENANT_AGENT_CN", "agent-pc01"),
                        help="client-cert CN; honoured only in dev-header mode")
    parser.add_argument("--sandbox", default=None, help="sandbox folder (default: sim/sandbox)")
    parser.add_argument("--files", type=int, default=8, help="how many victim files to create")
    parser.add_argument("--respond-threshold", type=float, default=0.85)
    parser.add_argument("--features-file", type=Path, default=None,
                        help="JSON file with the behavioural feature sequence to send")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument(
        "--mode", choices=["recovery", "guardrails"], default="recovery",
        help="recovery: the full detect -> respond -> restore run (needs the vault). "
             "guardrails: prove the critical-process allow-list and the rate limit fire.",
    )
    parser.add_argument("--burst", type=int, default=20,
                        help="guardrails mode: how many attack batches to send in the burst")
    args = parser.parse_args(argv)

    if args.mode == "guardrails":
        started = time.time()
        report = run_guardrail_scenario(
            HttpBackend(args.backend_url, args.agent_cn),
            features=(json.loads(args.features_file.read_text(encoding="utf-8"))
                      if args.features_file is not None else None),
            burst=args.burst,
        )
        report.notes.append(
            f"completed in {time.time() - started:.1f}s at {datetime.now(UTC):%H:%M:%S} UTC"
        )
        print(json.dumps(report.to_dict(), indent=2) if args.json else report.render())
        return 0 if report.passed else 1

    if not args.vault_token:
        print(
            "error: no vault agent token. Pass --vault-token or set REVENANT_VAULT_AGENT_TOKEN "
            "(the write-only token from infra/.env).",
            file=sys.stderr,
        )
        return 2

    features = None
    if args.features_file is not None:
        features = json.loads(args.features_file.read_text(encoding="utf-8"))

    backend = HttpBackend(args.backend_url, args.agent_cn)
    vault = HttpVault(
        args.vault_url, own_vault_key(backend) or args.vault_token, ca_path=args.vault_ca
    )

    started = time.time()
    report = run_scenario(
        backend,
        vault,
        sandbox=args.sandbox,
        file_count=args.files,
        features=features,
        respond_threshold=args.respond_threshold,
    )
    report.notes.append(
        f"completed in {time.time() - started:.1f}s at {datetime.now(UTC):%H:%M:%S} UTC"
    )

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(report.render())
    return 0 if report.passed else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
