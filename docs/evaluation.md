# Evaluation (P9)

How Project Revenant is measured, and where each number comes from. Two halves, deliberately kept
apart:

| Half | Question | Source | Produced by |
| --- | --- | --- | --- |
| **Model quality** | How good are the classifiers? | Held-out test splits | `make eval` → `ml/reports/metrics.json` |
| **Operational behaviour** | How well does the *system* behave? | Rows the backend recorded during real runs | `GET /api/v1/metrics/operational` |

Keeping them apart matters: a model's F1 says nothing about whether the management server actually contained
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
| `behaviour` | RanSAP | **Real results** on 1,705 held-out sequences: accuracy 0.876, macro-F1 0.798, FPR 0.088, ROC-AUC 0.961. Trained on 13,425 sequences from all 1,495 runs. Read the analysis below — the benign class is adversarially hard by construction. |

Neither needs a GPU — `models/gbm.py` is LightGBM on CPU, and `models/sequence.py` contains no
device handling at all (a 30×4 GRU with a 32-unit hidden state trains on CPU in minutes). The real
constraints are disk and RAM, which is why both datasets are fetched in pieces and truncated once
their features are cached.

**All three models are now trained on real data.** `ml/reports/metrics.json` reports
`"synthetic": false` with no warning — the flag that guards against quoting smoke numbers is clear
for the first time. Check each model's own flag before quoting a figure anyway; a `--smoke` rebuild
would set it again.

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


### What the behaviour result says — and why the benign class is the hard part

| Class | F1 | Support |
| --- | --- | --- |
| `ransomware` | 0.924 | 1,467 |
| `benign` | **0.673** | 238 |

Confusion matrix (rows true, columns predicted — `benign`, `ransomware`):

```
benign      [ 217    21]
ransomware  [ 190  1277]
```

Which gives: **ransomware recall 87.1%** (1,277 of 1,467 one-second window sequences caught, 190
missed), **ransomware precision 98.4%**, and **8.8% of benign sequences wrongly flagged**.

**The benign class is adversarially hard by construction, and this is the point worth making.**
RanSAP's five benign programs are `aescrypt`, `excel`, `firefox`, `sdelete` and `zip` — and two of
those are an **encryption tool** and a **secure-deletion tool**. AESCrypt writes high-entropy data
over files on purpose; SDelete overwrites free space and files to destroy them. At the storage layer
they produce the same signature ransomware does: sustained, high-volume, high-entropy writes. The
dataset is therefore not asking "can you tell ransomware from idle?", it is asking "can you tell
ransomware from software that legitimately encrypts and wipes?" — which is the question that
actually matters on a real endpoint, and the reason 0.876 accuracy here is a more meaningful number
than a higher one on an easier benign set would be.

**Three limitations to state plainly:**

1. **The test set is dominated by ransomware** — 1,467 sequences against 238 benign, because RanSAP
   records many ransomware families and only five benign programs. Accuracy is therefore flattered
   by the majority class, and macro-F1 (0.798) is the number to quote.
2. **These are per-window judgements, not per-incident ones.** Each row is one 30-second sequence of
   one-second windows. The control unit does not act on a single sequence: it compares the threat
   score to the respond threshold, and the guardrails sit behind that. A per-window FPR of 8.8% is
   not an 8.8% rate of false terminations, and the report must not present it as one.
3. **Five benign programs is a narrow slice of real desktop behaviour.** Nothing here resembles a
   compiler, a game installer, a backup run or a video export. The honest claim is that the model
   separates ransomware from encryption-like benign tooling on this dataset — not that it has been
   shown safe on a general workstation.

### The behaviour model on agent data

The numbers above are on RanSAP. The live agent cannot reproduce RanSAP's view, and this section
states what changes when it feeds the model instead.

**The gap.** RanSAP recorded every write to the disk, so even its quiet seconds carry Windows' own
activity: in the test set an active second averages roughly 500–1,500 writes and 2–6 MB. The agent
watches one protected folder and sees a few file changes a second. Two choices keep its input as
close to the training data as it can be:

- **Writes are counted in 4 KB blocks.** Every write in RanSAP is one block: bytes per write is
  4,096 at the median and 4,084 at the 10th percentile. A file write therefore counts as its number
  of blocks, and entropy is measured per block rather than over the whole file. The agent's
  features agree with `ransap.window_features` to six decimal places on the same writes.
- **Nearly idle sequences are not classified.** The agent sends nothing below a mean
  `write_ops_log` of 1.0 over the 30 windows. Below that the model scores arbitrarily: a single text
  save scored 0.60. About 4% of the RanSAP test sequences fall below the cut-off; on the test set it
  moves recall from 0.87 to 0.83 and the false-positive rate from 0.088 to 0.071.

**What it does on agent-shaped activity.** These are synthetic sequences with the simulator's write
pattern (`sim/windows/simulate-encrypt.ps1`: ~8 files a second, each rewritten with at least 64 KB
of random bytes, plus a backup copy of the original). The window is slid every 5 s as the agent
does, and each row reports the highest score:

| Activity in the protected folder | Highest score | Outcome |
| --- | --- | --- |
| Simulator, 30 files or fewer | — | never classified (below the cut-off) |
| Simulator, 60–400 test files of 2–8 KB | 0.75–0.80 | alert (below the 0.85 response threshold) |
| Simulator, 60–400 test files of 40 KB | 0.85–0.94 | respond |
| One save, editing a document, unzipping 200 small files | — | never classified |
| Copying 60 photos in, one a second | 0.86 | alert: no file was harmed |
| Downloading for a minute at 5 MB/s | 0.92 | alert: no file was harmed |
| A minute of build output, 20 small files a second | 0.90 | alert: no file was harmed |

**What to claim.** The live agent's detections are real model verdicts on its own measurements, and
the simulator is caught. They are not as good as the RanSAP metrics, and sustained legitimate
writing into the protected folder is indistinguishable from an attack to the model. Part of that is
the 8.8% per-sequence false-positive rate compounding: a minute of activity is about 17 sequences.
Training on agent-collected data is the obvious next step and has not been done. What has been done is
to stop acting on this model alone: see the next section.

### What it takes to act on a verdict

**What went wrong.** On 19 December 2026 the system watched one laptop in normal use for 38 minutes
and opened 44 incidents, all of them wrong and all of them "portscan" from the network model. It had
judged 992 flows and called 323 of them (33%) a port scan, every one at 0.85 or more. No report held
more than two such flows, so nothing about them looked like a scan except the score. The database keeps
no packets, but the exact scores could be reproduced by giving the model flows of known shape:

| Flow | Score as "portscan" |
| --- | --- |
| A phone or television announcing itself (one mDNS packet to everybody, every five minutes) | 0.87–0.95 |
| The PC's own first packet to a web server that did not answer | 0.975 |
| The last acknowledgement of a connection that had just closed | 0.983 |
| A late reset on a connection long over | 0.997 |

The last two exist because the agent took what came after the end of a connection for a new one. The
model is not broken: one probe of a port scan is one packet, and so is each of these. In a trial with
made-up flows it calls 95–97% of refused connections, unanswered first packets and health checks a scan,
and none of the ordinary browsing from another device. A scan is a property of many flows, and the
model sees one.

**What is required now** (`services/corroboration.py`). A verdict of the network model leads to a
response only when the same address, within two minutes,

- knocked on five different ports, each knock judged a scan, or
- made five connections to one port, each judged the same attack, or
- made a hundred connections to one port that were judged any attack (a flood looks like a scan to this
  model), or
- was already recognised by the network rule.

Otherwise it is an alert, at most one in five minutes for the same verdict; and one knock on one port is
only a line in the detection log. What this PC started itself is never answered by a response, and
neither is an address no single machine has. A flow that is the rest of a connection, an announcement
or a late answer is not given to the model at all. The network rule keeps deciding on floods and scans
of a hundred flows in five seconds, except that a burst this PC started is an alert too: a browser that
reopens its tabs does that.

**Half a connection (27 December 2026).** The same laptop's agent had kept 6,830 reports while the server
was off. They hold 50,537 TCP connections the laptop had made, and not one packet that came back, though
26,895 of them acknowledged some. To the model that is a port scan (13,195 flows) or infiltration (9), and
the network rule called two bursts of web pages a DoS. The server now leaves out a connection of the PC's
own of which only one side was seen, and the rule no longer counts answered name lookups or the rest of
older connections. Of the 5,572 reports with network traffic none leads to an alert or counts as an attack
any more, and the recorded attacks are still answered. These reports hold no attack, so they say nothing
about what is missed.

**Why only half (30 December 2026).** The reason was Windows Firewall: it also hides incoming TCP from a
program that only watches packets, unless a rule lets that program receive. Measured with the agent's own
capture class on that laptop, six seconds each, while the same web page was fetched ten times:

| Firewall | TCP packets sent | TCP packets received |
| --- | --- | --- |
| no rule | 1,628 | **0** |
| a rule for this program | 1,644 | **1,782** |
| the rule removed again | 1,273 | **0** |

So up to version 0.3.0 the agent could not see a port scan or a flood over TCP from another device on such a
PC. From 0.3.1 it adds that rule while it runs, and notices when it sees only one side
(`docs/agent.md`, "What Windows Firewall hides"). With its first rule taken away on purpose, it noticed after
15 seconds, added it again, and saw both sides within the next 5.

Complete connections do not bring the false alarms back, as far as this was tried: of 99 flows recorded in
85 seconds of ordinary web traffic, the server judged none an attack. That is a small sample. A real scan from
another device has not been repeated with 0.3.1 yet.

**The PC against itself (30 December 2026).** An attack tool on the laptop, aimed at the laptop's own address,
left no trace, though the sensor received it: up to 54,000 reads in 4.5 seconds, while the network card moved
1.5 MB. Both ends of such a connection have the same address. The agent told the two directions apart by the
address alone, so everything counted as sent, and the server left it out as half a connection. From 0.3.2 the
port decides, and the flow is marked as the PC's own attack on itself. The network rule judges it like one from
another device; the model does not, since it only learned traffic between machines. The result is an alert.

A verdict of the behaviour model leads to a response only when at least two files lost their content
in the same 35 seconds: ordinary content became random-looking, a known format is gone, a file became
clearly more random (attackers in a hurry encrypt only parts of each file), or random bytes appeared
under a name such as `.docx` or `.jpg`. Copying photos, a zip, a download, a video export, a build, git
and a sync do none of that. The encryption rule still acts by itself on five files. Where nothing says what
the files hold now, because the agent is too old to measure it or the vault takes no copies, the
model is believed as before.

**Before and after**, on the stored verdicts of that day:

| | Before | After |
| --- | --- | --- |
| Incidents | 44 | **0** |
| Alerts | 323 | **0** |
| Verdicts at 0.85 or more | 323 | 26 not judged, 297 in the log only |

The database does not say which port a flow went to. If every one of them had gone to a different port,
the worst case, it would have been 0 incidents and 7 alerts. The recorded attacks
(`sim/fixtures/portscan_flows.json`, `dos_flows.json`), replayed one flow at a time with the real model,
are still answered, now at the fifth flow instead of the first.

**The price.** A scan of fewer than five ports in two minutes, a single web attack or a single suspicious
connection from outside is now an alert, not a response. An attacker who encrypts one large file is
answered when the second one is done; both can be restored. A PC that itself attacks others is
reported, not isolated.

### The three models together

| Model | What it answers | macro-F1 | ROC-AUC | Its weak spot |
| --- | --- | --- | --- | --- |
| `static` | is this file malicious? | 0.799 | 0.997 | separating ransomware from other malware (F1 0.46) |
| `network` | is this traffic an intrusion? | 0.888 | 1.000 | `web_attack`, 5 test samples (F1 0.16) |
| `behaviour` | is something encrypting files right now? | 0.798 | 0.961 | benign encryption tools (benign F1 0.67) |

Read together they support the design rather than undermine it. `static` is strong at "malicious or
not" and weak at "which kind" — so it should raise, not conclude. `behaviour` is the one that answers
the question the project is named for, and it does so while being tested against the hardest honest
benign set the data offers. Neither model is asked to carry a decision alone: the evidence described
above, the control unit's threshold bands, the critical-process allow-list and the rate limit all sit
between a score and an irreversible action.

---

## 2. Operational metrics

`GET /api/v1/metrics/operational` (operator token) derives everything from what the control unit and
recovery orchestrator actually wrote. These are measurements, not configured values.

### First real run — 2026-10-05

The end-to-end scenario (`make e2e`) was run against a live backend and vault **ten times**, with
all three models trained on real data. Each run backs 8 victim files into the vault, damages them
with the sandboxed encryptor, and must detect, respond and recover. Every file was restored
**byte-identical** to its baseline and hash-verified.

**Ten consecutive runs**, 80 files in total. Every run passed every check.

| Latency | n | min | median | mean | p95 | max |
| --- | --- | --- | --- | --- | --- | --- |
| Decide and sign a response | 100 | 2 ms | **12 ms** | 13 ms | 23 ms | 29 ms |
| Command → agent collected it | 180 | 10 ms | 139 ms | 118 ms | 189 ms | 203 ms |
| Command → acknowledged | 180 | 119 ms | 301 ms | 285 ms | 370 ms | 376 ms |
| **Incident opened → last file back** | 10 | 340 ms | **476 ms** | 474 ms | 518 ms | 518 ms |

| | Measured |
| --- | --- |
| Runs passed | **10 / 10** |
| Detection score / verdict | **0.9999** → `ransomware`, technique **T1486**, on all ten |
| Autonomy rate | 1.0 — 100 of 100 command-bearing actions issued without approval |
| Recovery | **80/80 restored and 80/80 hash-verified**, 0 `hash_mismatch`, 0 `no_clean_version` |
| Audit chain | **verified across 110 entries**, all chained |
| Guardrails | 0 `rate_limited`, 0 `critical_process_skipped` — see below |

Two things to read carefully before quoting the table. The **detection score is identical on every
run** because the model is deterministic and every run sends the same fixture; the variation being
measured is in the *system*, not the detector. And **p95 equals max for the 10-sample series**, which
is what a p95 does at n=10 — that column is only meaningful for the 100- and 180-sample rows.

The runs were spaced 66 seconds apart on purpose. Each scenario issues 18 commands against a limit
of 25 per 60 seconds, so back-to-back runs would be throttled by the rate limit and the later ones
would fail their restore checks. Waiting keeps the real configured guardrail in force rather than
measuring a system with its safety turned off — which is why `rate_limited` reads 0 here and the
guardrails get their own scenario below.

The headline for the report is the last-but-two row: **detection to the last damaged file restored
and hash-verified in under half a second.** That is the loop the project exists to demonstrate.

**Four caveats, and they must travel with the numbers:**

1. **Both ends were the same computer over loopback.** No switch, no real network RTT, and the
   scenario stands in for the agent and collects commands immediately rather than waiting on
   `command_poll_seconds`. The delivery and ack figures are therefore a *floor*; the two-machine
   run over the router is the one to quote as the real result.
2. **The detection is real, the attack is simulated.** The run above uses the RanSAP-trained
   behaviour model and a fixture that is a *real recorded Sodinokibi write sequence*
   (`sim/fixtures/behaviour_ransomware_ransap.json`), which the model scores 1.000 — so this is no
   longer a smoke model agreeing with synthetic numbers. What is still simulated is the attack
   itself: the sandboxed encryptor damages the files, and the scenario stands in for the agent.
   The model is reacting to genuine recorded ransomware behaviour, not to the encryptor it is
   running beside.
3. **n = 10 incidents, 80 files** — enough for a median, not enough for a tail. The p95 on the
   per-incident series is pinned to the maximum at this sample size, and all ten runs happened on
   one machine within about eleven minutes, so nothing here captures day-to-day variance.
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
| `detection_to_command_seconds` | `detections.ts` → `commands.issued_at` | How long the management server took to decide and sign a response. This is the autonomy claim. |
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

Verified means the chosen version arrived intact, not that the right version was chosen: a restore
of the attacker's own output verifies just as well. An experiment that knows each file's content
from before the attack should also compare against that (the paper's experiments do).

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
