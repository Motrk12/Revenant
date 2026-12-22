# sim

> ## ⚠️ WARNING — SIMULATORS ONLY, OFFLINE VM ONLY
>
> - Run anything in this folder **only inside an isolated, offline virtual machine**. Never on a
>   real machine, never on a real network.
> - **Never add, download, generate or run real malware here.** Every "attack" is a clearly-labelled,
>   harmless simulator.
> - Every simulator refuses to run unless `SANDBOX=1` is set, and refuses any target outside its
>   dedicated sandbox folder (`sim/sandbox/`, gitignored).

Safe attack simulators and the end-to-end test harness for Project Revenant.

## The safety core

`sandbox.py` holds two independent locks, and everything else in this package goes through them:

1. `SANDBOX=1` must be set in the environment — nothing runs otherwise.
2. Every path a simulator touches must resolve to inside the sandbox folder. Resolution defeats
   `..` traversal, absolute paths, symlinks out of the sandbox, and sibling folders that merely
   share a name prefix.

`tests/test_sandbox.py` is the suite that matters most here: it proves each simulator refuses to run
disarmed, and that every escape route above is rejected.

## Simulators

| Module | What it does | What it never does |
| --- | --- | --- |
| `encryptor.py` | Creates throwaway files, rewrites them with high-entropy bytes and renames them to `.locked` — ransomware's *observable behaviour* | No encryption, no key, no ransom note, no network |
| `mass_delete.py` | Deletes every file in the sandbox (wiper behaviour) | Never touches a path outside the sandbox |
| `malicious_placeholder.py` | Drops an inert marker file that stands in for a dropped sample, for file-drop and quarantine tests | Not an executable dropper; prints and exits |
| `flow_replayer.py` | Replays recorded flow fixtures to the backend | No live scanning, ever |
| `scenario.py` | The one-command end-to-end scenario (below) | — |

External tools the operator installs in the VM themselves — KnowBe4 RanSim, Atomic Red Team T1486 —
are documented here but never bundled.

## One-command end-to-end scenario

`scenario.py` runs the whole story against a live stack and asserts the outcome the project promises:

```
detected  ->  process terminated  ->  files restored  ->  hashes verified
```

It stands in for the Windows agent: it reports events, pushes each file's pre-change version to the
vault with the **write-only** token, fetches the signed commands the backend issues, carries out the
ones with a sandbox meaning, and acks them — so the backend, control unit, vault and recovery
orchestrator are exercised for real on any OS.

```bash
make gen-certs                 # once: CA, backend cert, Ed25519 signing key
make train SMOKE=1             # once: export ONNX models the inference host can load
REVENANT_DEV_TRUST_CN_HEADER=1 make run-backend    # stack up, in dev-identity mode
make e2e                       # the scenario
make e2e-guardrails            # prove the guardrails fire (backend only, no vault token)
```

### The guardrail scenario

`make e2e-guardrails` (`.\tasks.ps1 e2e-guardrails`) exists so the report can *show* the two
guardrails working rather than only assert them:

1. A detection confident enough to respond, naming a **critical Windows process**, must produce
   **no terminate command** — the control unit records `skip_terminate_critical` instead.
2. A sustained burst must stop issuing commands once the per-endpoint rate limit is reached.

Measured against the live stack: `lsass.exe` scored 0.981 and received no commands at all, and 20
batches asking for 40 commands were capped at exactly 25. The guardrail beating a 0.981-confidence
detection is the point — a model is allowed to be wrong, the allow-list is not.

It needs the backend only, not the vault, so it takes no token. **Nothing is executed:** the
scenario posts a JSON event *naming* a process; no process is inspected, signalled or run, and every
command it collects is acked as `simulated`. Its tests check that the scenario itself fails when a
guardrail is removed, so a PASS means the guardrail held rather than that the check was vacuous.

`REVENANT_DEV_TRUST_CN_HEADER=1` is needed because the scenario has no client certificate, so it
supplies its identity in the `X-Client-Cert-CN` header. That flag defaults to off and **must stay
off** wherever the real mTLS listener is in front — there the client certificate is the identity.

### What it deliberately does not cover

So the report stays honest about what this proves:

- **Command signature verification.** The real .NET agent verifies every Ed25519 signature before
  acting; that path is covered by the agent's own tests, not here (this package has no crypto
  dependency, and carries the signature through without checking it).
- **Real Windows telemetry.** Process and file events are synthesised, not captured from ETW/WMI and
  `FileSystemWatcher`.
- **The two-machine network path.** Everything runs against localhost, not mTLS over the router.

All three need the real agent on the protected PC. The scenario validates the management server side of the
system end to end; it does not replace a run on the real pair of machines.

### Feature fixtures

A feature vector only means anything to the model trained on its shape. `fixtures/` holds:

- `benign_flows.json`, `portscan_flows.json` — 83-feature CIC-IDS2017 flows, for `flow_replayer`.
  These match a model trained on the **real** corrected dataset; the smoke network model is narrower
  (24 features) and will reject them.
- `behaviour_ransomware_smoke.json` — a 30×4 behavioural sequence the **smoke** behaviour model
  classifies as ransomware (score 0.981). Its provenance is recorded inside the file. Models trained
  on real RanSAP data have a different width: regenerate the fixture from that model's test split, or
  pass your own with `--features-file`.

The scenario reports a shape mismatch as a clear note rather than an opaque failure.
