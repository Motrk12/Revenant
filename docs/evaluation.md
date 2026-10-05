# Evaluation (P9)

How Project Revenant is measured, and where each number comes from. Two halves, deliberately kept
apart:

| Half | Question | Source | Produced by |
| --- | --- | --- | --- |
| **Model quality** | How good are the classifiers? | Held-out test splits | `make eval` → `ml/reports/metrics.json` |
| **Operational behaviour** | How well does the *system* behave? | Rows the backend recorded during real runs | `GET /api/v1/metrics/operational` |

Keeping them apart matters: a model's F1 says nothing about whether the laptop actually contained
the threat in time or whether recovery restored the right bytes, and vice versa.

```bash
make train SMOKE=1 && make eval   # pipeline proof on synthetic data (clearly flagged)
make train && make eval           # real results, once ml/data is populated
make e2e                          # drive a real incident, then read the operational metrics
curl -s localhost:8000/api/v1/metrics/operational | python -m json.tool
```

---

## 1. Model metrics

`ml/evaluate.py` scores every exported model on its own held-out, **time-respecting** split (tested
on samples recorded after the ones trained on) and reports, per model: accuracy, macro and weighted
precision/recall/F1, per-class F1 with support, false-positive rate, ROC-AUC, one-vs-rest macro
ROC-AUC, and the confusion matrix. The binary "threat" view that FPR and ROC-AUC use is
`1 − P(benign)` — the same number the control unit thresholds on, so the metric matches the decision.

Every report carries a `synthetic` flag. **A run built with `--smoke` is not a result**; the flag and
the accompanying warning exist so synthetic numbers can never be mistaken for real ones in the
write-up.

### Status

| Model | Dataset | State |
| --- | --- | --- |
| `network` | CIC-IDS2017 (corrected) | **Real results**: accuracy 0.997, macro-F1 0.89, FPR 0.003, ROC-AUC 1.00 on 313,200 held-out flows. `web_attack` has too few samples to be reliable — say so in the write-up rather than quoting its F1. |
| `static` | EMBER2024 | **Real results** on 270,537 held-out PE samples: accuracy 0.968, macro-F1 0.799, FPR 0.018, ROC-AUC 0.997. Trained on 418,140 samples, 2568 features. Read the per-class breakdown below before quoting it. |
| `behaviour` | RanSAP | Downloading run-by-run via `datasets.ransap_fetch` (1495 runs, ~31 GB fetched, ~60 MB kept). Trains once that finishes. |

Neither needs a GPU — `models/gbm.py` is LightGBM on CPU, and `models/sequence.py` contains no
device handling at all (a 30×4 GRU with a 32-unit hidden state trains on CPU in minutes). The real
constraints are disk and RAM, which is why both datasets are fetched in pieces and truncated once
their features are cached.

**Until the behaviour run finishes, `ml/artifacts/behaviour/` is the `--smoke` model** — its card
carries `"synthetic": true` and a 32-feature input shape, and its numbers must not appear in the
report. `ml/reports/metrics.json` correctly marks the whole report `"synthetic": true` for that
reason; check each model's own flag before quoting a figure.

### What the static result actually says — read this before quoting 0.968

The headline accuracy is not the interesting number. The per-class breakdown is:

| Class | F1 | Support |
| --- | --- | --- |
| `benign` | 0.973 | 135,159 |
| `malware` | 0.968 | 134,414 |
| `ransomware` | **0.456** | 964 |

Confusion matrix (rows true, columns predicted — `benign`, `malware`, `ransomware`):

```
benign      [132785    2365       9]
malware     [  4874  128538    1002]
ransomware  [     7     373     584]
```

Two honest conclusions:

1. **As a malware detector it is strong.** ROC-AUC 0.997 on the binary threat view, and of 964
   ransomware samples only **7** were called benign. Almost nothing malicious is waved through.
2. **As a ransomware *classifier* it is weak**, and the errors say why: 373 of 964 ransomware were
   called `malware`, and 1002 `malware` were called `ransomware`. The confusion is almost entirely
   between the two malicious classes, not with benign. Static PE features describe what a file *is*;
   whether it will encrypt your documents is a statement about what it *does*.

That is an argument for the architecture rather than an embarrassment, and it should be presented
that way: the `static` model answers "is this file malicious?", and the `behaviour` model answers "is
something encrypting files right now?". Quoting macro-F1 0.799 without this paragraph would invite
the examiner to conclude the detector is poor; quoting accuracy 0.968 without it would be
flattering and equally uninformative. The 964-sample ransomware class is also small enough that its
F1 is noisy — the same caveat that applies to `web_attack` in the network model.

**A limitation to state, not hide:** FPR 0.018 means roughly 1 benign file in 57 is flagged. On a
real endpoint that is far too many to act on directly, and it is exactly why the control unit has
threshold bands (log / alert / respond) and guardrails rather than terminating on any positive.

---

## 2. Operational metrics

`GET /api/v1/metrics/operational` (operator token) derives everything from what the control unit and
recovery orchestrator actually wrote. These are measurements, not configured values.

### First real run — 2026-10-05

The end-to-end scenario (`make e2e`) was run against a live backend and vault: 8 victim files backed
up to the vault, damaged by the sandboxed encryptor, detected, responded to, and recovered. It
passed every check, with 8/8 files restored **byte-identical** to their baseline.

| | Measured |
| --- | --- |
| Detection score / verdict | 0.981 → `ransomware`, technique **T1486** |
| Decide and sign a response (`detection_to_command`) | **9.5 ms** |
| Command → agent collected it (`command_to_delivery`) | mean 77 ms, max 108 ms |
| Command → acknowledged (`command_to_ack`) | mean 244 ms, p95 314 ms, max 324 ms |
| **Incident opened → last file back (`incident_to_last_restore_ack`)** | **0.424 s** |
| Autonomy rate | 1.0 (10 of 10 command-bearing actions issued without approval, `autonomous` mode) |
| Recovery | 8/8 restored, **8/8 hash-verified**, 0 `hash_mismatch`, 0 `no_clean_version` |
| Audit chain | **verified**, 11 entries, 11 chained |

The headline for the report is the last-but-two row: **detection to the last damaged file restored
and hash-verified in under half a second.** That is the loop the project exists to demonstrate.

**Four caveats, and they must travel with the numbers:**

1. **Both ends were the same laptop over loopback.** No switch, no real network RTT, and the
   scenario stands in for the agent and collects commands immediately rather than waiting on
   `command_poll_seconds`. The delivery and ack figures are therefore a *floor*; the two-machine
   run over the router is the one to quote as the real result.
2. **The detector driving it was the `--smoke` behaviour model.** The 0.981 score measures nothing
   about detection quality — the scenario exercises the *pipeline* (detect → decide → sign → execute
   → restore → verify), not the model. Re-run it once the real behaviour model is trained.
3. **n = 1 incident, 8 files.** These are single-run timings, not a distribution. Repeat the run
   before putting min/p95/max in a table that implies one.
4. **The guardrails did not fire in *this* run, because nothing triggered them.**
   `critical_process_skipped` and `rate_limited` are both 0 here: the simulated process is not on the
   allow-list and 10 commands is far under the 25-per-60s limit. That is "not exercised", **not**
   "working". They are now exercised deliberately by `make e2e-guardrails` — see the Guardrails
   subsection below for the measured result.

### Latency

Each figure is the gap between two recorded timestamps, reported as count/mean/min/median/p95/max in
seconds. Negative gaps (clock skew, out-of-order rows) are discarded rather than reported.

| Metric | From → to | What it tells the reader |
| --- | --- | --- |
| `detection_to_command_seconds` | `detections.ts` → `commands.issued_at` | How long the laptop took to decide and sign a response. This is the autonomy claim. |
| `command_to_delivery_seconds` | `issued_at` → `delivered_at` | How long until the agent collected it. Includes the agent's poll interval (`command_poll_seconds`, default 25s), so quote it as *delivery*, not decision latency. |
| `command_to_ack_seconds` | `issued_at` → `acked_at` | The full round trip: decision to the endpoint confirming it acted. |
| `incident_to_last_restore_ack_seconds` | `incidents.opened_at` → last restore ack | Time to self-heal: how long until the last damaged file was back. |

### Autonomy

`autonomy_rate` is the share of **command-bearing** actions issued without approval. Audit-only
steps (`start_recovery`, `skip_terminate_critical`) are records, not actions, and are excluded so
they cannot inflate it. Expected shape, which is also what the mode table predicts:

| Mode | `autonomy_rate` |
| --- | --- |
| `autonomous` | 1.0 |
| `semi_auto` | everything but `delete` — e.g. 2/3 for a terminate + quarantine + delete incident |
| `manual` | 0.0 |

### Recovery

`files_restored` counts files whose status is `restored`; `files_hash_verified` additionally requires
the SHA-256 the agent reported back to equal the clean version's. Quote the **verified** number: a
restore that wrote the wrong bytes is a failure, and `hash_mismatch` is tracked separately alongside
`no_clean_version`.

### Integrity

`audit_chain_verified` re-walks the hash chain over the `actions` table. It is a boolean and it is
the audit log's whole guarantee, so it belongs in the report as a pass/fail, not a percentage.

### Guardrails

`critical_process_skipped` counts times the allow-list prevented a kill; `rate_limited` counts
commands the per-endpoint rate limit suppressed. Both are evidence the guardrails fire, which is
worth showing deliberately rather than only asserting in prose.

**Measured — `make e2e-guardrails` / `.\tasks.ps1 e2e-guardrails`, 2026-10-05.** A scenario that
exists to make both guardrails fire, run against the live stack:

| Guardrail | Provoked by | Result |
| --- | --- | --- |
| Critical-process allow-list | a detection scoring **0.981** naming `lsass.exe` | **no terminate command issued** — recorded as `skip_terminate_critical` instead |
| Per-endpoint rate limit | 20 attack batches in ~1.4 s, asking for 40 commands | **exactly 25 issued** (`rate_limit_max_commands`), tailing from 2 per round to 0 |

Both numbers are quotable as they stand: the system refused to kill `lsass.exe` *while holding a
0.981 confidence that it was ransomware* — the guardrail beating the model is the whole point — and
the rate limit capped a command storm at precisely its configured value.

Nothing is executed to produce this. The scenario posts a JSON event naming a process; no process is
inspected, signalled or run, and every command it collects is acked as `simulated`. Three of its
tests check the scenario itself fails when a guardrail is removed, so a PASS means the guardrail
held rather than that the check was vacuous.

---

## 3. MITRE ATT&CK coverage

The mapping lives in code as `TECHNIQUE_BY_VERDICT`
([`backend/src/revenant_backend/inference_host.py`](../backend/src/revenant_backend/inference_host.py)),
so the table and the behaviour cannot drift apart. The technique is stored on each detection, which
is what makes `by_technique` in the operational report a record of what was genuinely exercised.

| Technique | Name | Detected by | Automated response | Exercised by |
| --- | --- | --- | --- | --- |
| **T1486** | Data Encrypted for Impact | `behaviour` (RanSAP GRU) | terminate + quarantine the process, then restore every damaged file from the vault | `sim/` benign encryptor; `make e2e`; KnowBe4 RanSim, Atomic Red Team T1486 in the VM |
| **T1046** | Network Service Discovery | `network` | block the source IP, isolate the endpoint | `flow_replayer` + `portscan_flows.json` |
| **T1110** | Brute Force | `network` | block the source IP, isolate | CIC-IDS2017 flows |
| **T1498** | Network Denial of Service | `network` | block the source IP, isolate | CIC-IDS2017 flows |
| **T1071** | Application Layer Protocol (C2) | `network` | block the source IP, isolate | CIC-IDS2017 flows |
| **T1190** | Exploit Public-Facing Application | `network` | block the source IP, isolate | CIC-IDS2017 flows (low support — report the caveat) |
| **T1041** | Exfiltration Over C2 Channel | `network` | block the source IP, isolate | CIC-IDS2017 flows |
| **T1203** | Exploitation for Client Execution | `network` | block the source IP, isolate | CIC-IDS2017 flows |
| — | Malicious file on disk | `static` (EMBER2024) | quarantine; delete when identified as the dropper | `malicious_placeholder` |

Honest limits to state in the write-up: the `static` model classifies a *file*, not a technique, so
it has no single ATT&CK id; and seven of the nine rows above are the same `network` model, so the
breadth of the table reflects CIC-IDS2017's label set rather than nine independent detectors.

---

## 4. NIST CSF 2.0 mapping

Framework version 2.0 (February 2024), which has six functions — Govern was added in 2.0.

| Function | Covered by | Not covered |
| --- | --- | --- |
| **Govern (GV)** | The fixed constraints in `CLAUDE.md`; the response-mode policy in `services/policy.py` as a written, testable authorisation rule; the hash-chained audit log as the accountability record | No organisational risk-management programme — out of scope for a two-machine project |
| **Identify (ID)** | `endpoints` inventory with OS, agent version and last-seen; `file_versions` as the asset-and-backup inventory | No vulnerability or software inventory on the endpoint |
| **Protect (PR)** | mutual TLS on every agent↔backend hop; Ed25519-signed commands; the write-only vault role, so a compromised PC cannot read or destroy its own backups; the critical-process allow-list; the per-endpoint command rate limit | No hardening, patching or user access control on the protected PC |
| **Detect (DE)** | Three ML models over file, process and network telemetry; the alert band as a "suspicious but unconfirmed" state that raises monitoring without acting | No signature engine and no correlation across endpoints — there is one endpoint |
| **Respond (RS)** | Autonomous/semi-automatic/manual response; terminate, quarantine, isolate, block_ip, delete; the audit log as the incident record; operator approval for irreversible deletion | No external notification or forensic collection |
| **Recover (RC)** | The recovery orchestrator: last known-clean version selection, restore, and SHA-256 verification of what was written back | No documented recovery-plan testing beyond `make e2e` |

The "not covered" column matters more than the left one for a graduation report: it is what keeps the
mapping a claim about scope rather than a claim of compliance.

---

## 5. Comparison against Microsoft Defender

**Requires the two real machines and cannot be produced by the harness** — it needs Defender running
on the protected Windows PC. Methodology, so the result is reproducible:

1. In the offline VM, with Defender in its default configuration, run each simulator (`sim/`
   encryptor, mass delete, placeholder drop) and the external tools (KnowBe4 RanSim, Atomic Red Team
   T1486) with Revenant's agent **stopped**. Record what Defender detected, blocked, and quarantined.
2. Repeat with Defender's real-time protection off and Revenant's agent running. Record Revenant's
   detections, the responses it issued, and the operational metrics above.
3. Repeat with both running, to record interference (double-quarantine, file locks).
4. Compare on: detection (yes/no and how long), whether the offending process was stopped, and
   **whether the damaged files were recovered** — the last being the axis Revenant is built for and
   Defender does not attempt without separate backup tooling.

Report it as a scope comparison, not a quality claim. Defender is a general-purpose commercial AV
with a signature corpus and cloud reputation; Revenant is a narrow research prototype whose
contribution is the detect → respond → **self-heal** loop with an immutable backup. Claiming Revenant
"beats Defender" on detection would be indefensible; showing it recovers files Defender leaves
encrypted is both true and the point.

---

## 6. Threats to validity

State these plainly; they are the questions an examiner will ask.

- **Simulators are not malware.** Every attack is a behavioural stand-in, run in an offline VM. The
  `behaviour` model is therefore evaluated on RanSAP (real ransomware traces) but the *end-to-end*
  loop is exercised by a benign encryptor. These are different claims and must be reported as such.
- **One endpoint, one network.** No cross-endpoint correlation, no scale or contention results.
- **Smoke models are not results.** Anything carrying `synthetic: true` proves the pipeline runs,
  nothing more.
- **`make e2e` does not exercise the agent's crypto.** The scenario stands in for the agent and
  carries command signatures through without verifying them; verification is covered by the agent's
  own tests. Only a run with the real .NET agent tests both together.
- **Delivery latency includes a poll interval.** `command_to_delivery_seconds` is bounded below by
  how often the agent polls, so it measures the channel, not the decision.
- **Class imbalance.** CIC-IDS2017's rare classes (notably `web_attack`) have too little support for
  a trustworthy per-class F1; quote support alongside every per-class number.
