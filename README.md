# Project Revenant

**An AI intrusion-detection and self-healing file-recovery system.**


Revenant protects a single Windows PC. A native Windows agent watches files, processes and network
flows and streams them over mutual TLS to a management server. The management server runs machine-learning models
(malware, ransomware and network-intrusion classifiers), decides on a response, and sends
Ed25519-signed commands back to the agent to terminate, quarantine, isolate, delete or restore.
The agent copies every protected file into an append-only vault, and each new version when a file
changes. The PC can write to that vault but never read, list or delete — so files an attacker damages
can be restored from their last known-clean version.

> **This README is the guide for the team.** It explains the design, the repository layout, every
> planned feature, the build phases with their commits, and what is left to do.

---

## Contents
- [The five fixed decisions](#the-five-fixed-decisions)
- [How it works (architecture)](#how-it-works-architecture)
- [Repository structure & features](#repository-structure--features)
- [Datasets & models](#datasets--models)
- [Build phases & commits](#build-phases--commits)
- [Roadmap — what's next](#roadmap--whats-next)
- [Getting started](#getting-started)
- [Running on two machines](docs/two-machine-setup.md)
- [Safety rules](#safety-rules)

---

## The five fixed decisions

These are settled and must not be changed (they are what make the design defensible):

1. **Windows-only protected endpoint** — one native Windows agent (.NET 8 worker service).
2. **Autonomous response above a confidence threshold**, with a tamper-evident (hash-chained) audit
   log and an approval mode for high-impact actions. Three modes — `autonomous`, `semi_auto`,
   `manual` — decided per action by one rule: everything reversible happens immediately, only
   irreversible destruction waits for a human. Critical system processes are never auto-terminated.
3. **Two machines on one home router** — a protected Windows PC (the agent) and a management server
   (everything else), talking only over mutual TLS.
4. **The management server is the sole authority** — it runs the AI, holds the backups, and issues every
   terminate / delete / restore command. The PC only reports and obeys, and pushes file versions it
   can never read back.
5. **Simulators only for testing** — KnowBe4 RanSim, Atomic Red Team T1486, and a sandboxed benign
   encryptor in an offline VM. **Never real malware.**

---

## How it works (architecture)

```
        Protected Windows PC (agent)                 Management server (authority)
    ┌──────────────────────────────────┐        ┌──────────────────────────────────────┐
    │  File / process / traffic monitor │        │  FastAPI backend                      │
    │           │                        │  mTLS  │   ├─ API (agent + dashboard)          │
    │           ▼  features + events ───────────► │   ├─ Inference host (ONNX models)     │
    │  File versions ───────────────────────────► │   ├─ Control unit (decide + respond)  │
    │           (write-only)             │        │   └─ Recovery orchestrator            │
    │                                    │        │  PostgreSQL  ·  Redis                 │
    │  Signed-command executor ◄──────────────────┤  Immutable vault (backups)            │
    │   terminate/quarantine/isolate/    │ Ed25519│  React + TypeScript dashboard         │
    │   delete/restore                   │ signed │                                        │
    └──────────────────────────────────┘        └──────────────────────────────────────┘
```

- **Detection.** Agent computes features → backend runs them through the ONNX models → a *detection*
  (verdict + threat score + MITRE ATT&CK technique) is stored.
- **Response.** The control unit compares the score to thresholds: below *alert* → log only; between
  *alert* and *respond* → raise an alert; at/above *respond*, and backed by more than the model's
  word (several flows from one address, or files that lost their content) → open an incident, issue
  signed commands, start recovery, and record every step in the hash-chained audit log.
- **Recovery.** For each damaged file, the backend picks the newest vault version from before the
  attack, sends a signed restore command, and verifies the restored file's SHA-256.

**Trust boundaries.** All agent↔backend traffic is mutual TLS (the agent presents a CA-signed client
certificate). Commands are Ed25519-signed by the management server and verified by the agent. The agent's vault
key is **write-only** — it can push a new version but can never list, read, overwrite or
delete, so ransomware on the PC cannot reach the backups. Every PC has its own key, good for its own
backups only, and disconnecting a PC in the console ends both its certificate and its key.

---

## Repository structure & features

Each component is a self-contained package with its own README.

| Path | Component | Key features |
| --- | --- | --- |
| [`agent/`](agent/) | Windows endpoint agent (C# / .NET 8) | File/process monitoring, live capture of the PC's own network flows (83 CICFlowMeter features), a first copy of every protected file and every later version pushed to the vault (write-only), event streaming over mTLS with an offline spool, signed-command execution with a freshness/replay guard, server discovery on UDP 8444, enrollment by one-time code (a PC that is connected again keeps its history and backups), Windows service + `RevenantAgent.exe` GUI |
| [`backend/`](backend/) | FastAPI service (Python 3.11) | Agent + dashboard APIs, rules ahead of the models (files turning to encrypted content; DoS vs port scan from flow bursts), ONNX inference host, live static scanning of backed-up executables, control unit, recovery orchestrator, PostgreSQL via SQLAlchemy/Alembic (SQLite for the native launcher) |
| [`ml/`](ml/) | Model training & evaluation (Python) | Dataset loaders, time-based splits, LightGBM + PyTorch models, ONNX export, evaluation metrics, inference wrapper |
| [`vault/`](vault/) | Backup store (Python) | Append-only versioned store, two-role access (agent write-only / backend restore), a key per PC, SHA-256 integrity |
| [`dashboard/`](dashboard/) | Operator console (React + TS + Vite) | Opens with what needs a person and every PC's day; incidents told step by step with yes/no decisions; attack types and coverage per PC; backups and restores; rules and mode; the hash-chained log; printable reports; a wall view; light, dark and phone layouts; live WebSocket |
| [`sim/`](sim/) | Safe test harness | Benign encryptor, mass-delete & benign-binary simulators, flow replayer, end-to-end scenario — all sandbox-guarded |
| [`infra/`](infra/) | Deployment & PKI | docker-compose (backend + postgres + vault), mTLS cert generation, dev/test container |
| [`launcher/`](launcher/) | `Revenant.exe` (C# / .NET 8) | Runs the whole management server natively from the `.venv` with SQLite, no Docker; the console opens by typing the server's IP in a browser |
| [`docs/`](docs/) | Documentation | Architecture, API contract, threat model, evaluation results, [library notebooks](docs/notebooks/) |
| [`Mohamed Tarek 202405384/`](Mohamed%20Tarek%20202405384/) | Course documents | SRS, Software Design Document, research paper (LaTeX) with its experiments, study sheet, design-pattern notes, presentation |

**Cross-cutting:**
- [`docs/notebooks/`](docs/notebooks/) — **study material for the team**: seven Colab notebooks
  covering every Python library the project uses, each section naming the Revenant file that uses it
  and why we chose it. They run standalone on synthetic data — no datasets, database or certificates.
  Start with [`06_security`](docs/notebooks/06_security.ipynb), which is where the design claims live.
- `CLAUDE.md` — the build rules and constraints (source of truth for contributors).
- `Makefile` + [`tasks.ps1`](tasks.ps1) — the same task targets for Linux/macOS/Git Bash and for
  Windows PowerShell: `setup`, `run-backend`, `run-dashboard`, `gen-certs`, `test`, `test-docker`,
  `train`, `eval`.
- Data model (PostgreSQL): `endpoints`, `events`, `detections`, `incidents`, `actions`
  (hash-chained), `file_versions`, `recovery_jobs`, `recovery_files`, `alerts`, `commands` (the
  signed agent channel) and `runtime_settings` (the response mode).

### The three ML models

| `kind` | Dataset | Algorithm | Classes |
| --- | --- | --- | --- |
| `static` | EMBER2024 (PE features) | LightGBM | benign / malware / ransomware |
| `network` | CIC-IDS2017 (corrected) | LightGBM | benign + portscan / dos / brute_force / botnet / web_attack / infiltration / heartbleed |
| `behaviour` | RanSAP (storage writes) | PyTorch GRU sequence | benign / ransomware-in-progress |

All export to ONNX (input `input`, output `probabilities`) with a `model_card.json` contract, so the
backend loads them with only `onnxruntime` + `numpy`.

---

## Datasets & models

**The trained models are in the repository**: `ml/artifacts/<kind>/model.onnx` plus its
`model_card.json`, for `static`, `network` and `behaviour`. That is all the backend needs, so the
system runs without downloading any dataset, and the evaluation report is in
[`ml/reports/metrics.json`](ml/reports/metrics.json).

The datasets and the held-out test sets (`test.npz`) are **not** committed (`ml/data/` is
gitignored). Retraining or re-running the evaluation means downloading them again: see
[`ml/DATASETS.md`](ml/DATASETS.md). Every split is time-respecting — models are tested on samples
recorded after the ones they trained on.

| Dataset | Size | Used by | Notes |
| --- | --- | --- | --- |
| CIC-IDS2017 (corrected) | 344 MB | `network` | Read straight from the zip; use the **corrected** version, not the flawed original |
| RanSAP | ~59 GB | `behaviour` | Downloaded run-by-run; write-side traces only; some runs are stored zipped |
| EMBER2024 (PE) | ~22 GB zips | `static` | Features only, never binaries; processed one archive at a time |

You can build and test the whole pipeline with **`--smoke`** (synthetic data, clearly flagged) with
no downloads. For big machines, [`ml/colab/`](ml/colab/) has a Colab notebook that trains on the real
data and downloads the models.

### Current real results

All three models are trained on their real datasets: 418,140 PE samples (`static`), 1,508,578
flows (`network`) and 13,425 write sequences (`behaviour`). Full analysis, with the caveats that must
travel with these numbers, is in [`docs/evaluation.md`](docs/evaluation.md).

| Model | Test set | Accuracy | macro-F1 | FPR | ROC-AUC |
| --- | --- | --- | --- | --- | --- |
| `network` | 313,200 held-out flows | 0.997 | 0.888 | 0.003 | 1.00 |
| `static` | 270,537 held-out PE samples | 0.968 | 0.799 | 0.018 | 0.997 |
| `behaviour` | 1,705 held-out sequences | 0.876 | 0.798 | 0.088 | 0.961 |

**Read the per-class breakdown before quoting any headline.** Accuracy flatters both and macro-F1
is the honest number, because each model has a class with too few test samples to be reliable —
`web_attack` for `network` (F1 0.16 on 5 samples), and `ransomware` for `static` (F1 0.46 on 964).
The `static` errors are almost entirely ransomware-vs-malware confusion rather than anything being
called benign: of 964 ransomware samples only 7 were missed as benign. That is an argument for the
architecture rather than a weakness to hide — static features describe what a file *is*, and the
`behaviour` model is what answers whether something is encrypting files *right now*.

`behaviour` looks the weakest on paper and is the most interesting: RanSAP's "benign" programs
include **AESCrypt and SDelete**, an encryption tool and a secure-deletion tool, which produce the
same high-entropy write storm ransomware does. It is being asked to separate ransomware from
software that legitimately encrypts and wipes — the question that actually matters on an endpoint —
and it catches 87% of ransomware windows at 98% precision.

**Operational results** over **ten consecutive end-to-end runs**, all passing: detection to the last
damaged file restored and hash-verified in a median of **0.476 s** (min 0.340 s, max 0.518 s), with
**80/80 files recovered byte-identical and hash-verified**, zero mismatches, and the audit chain
verified across all 110 entries. Deciding and signing a response takes a median of 12 ms.

Both guardrails are demonstrated firing by their own scenario (`make e2e-guardrails`): a critical
process scoring 0.981 received no terminate command, and a command burst was capped at exactly the
configured 25.

---

## Build phases & commits

The project is built in the phases below. Status: ✅ done · 🚧 in progress · ⬜ planned.

| Phase | Scope | Status | Commits |
| --- | --- | --- | --- |
| **P0** | Repository skeleton, constraints, toolchains, docker-compose, cert generation | ✅ | `94229de`, `8941fba` |
| **P1** | Windows endpoint agent: monitoring, version push, signed-command execution | ✅ | .NET 8 agent + feature-extractor & signed-command tests |
| **P2** | ML pipeline: datasets, features, LightGBM + GRU models, ONNX export, evaluation, inference wrapper | ✅ | `c40d566`, `33c8b5f`, `f9844e6`, `344c06a` |
| **P3** | Backend: API, PostgreSQL + migrations, mTLS, Ed25519 signing, inference host | ✅ | `4246018` + app wiring, Alembic migration, integration tests |
| **P4** | Control unit: thresholds, autonomous response, guardrails, hash-chained audit log | ✅ | control unit + audit chain + tests |
| **P5** | Vault (immutable store) + recovery flow (last known-clean version, hash-verified) | ✅ | two-role vault + recovery orchestrator + tests |
| **P6** | Operator dashboard: endpoints, alerts, incident timeline, mode switch, approvals, metrics | ✅ | React dashboard (web, by IP) + component tests |
| **P7** | Network intrusion detection: real flow extraction, response actions, ATT&CK mapping | ✅ | flow extractor + block-source response + ATT&CK, tests |
| **P8** | Safe test harness: simulators + one-command end-to-end scenario (sandbox-guarded) | ✅ | sandbox guard + 5 simulators + `make e2e` scenario + 53 tests |
| **P9** | Evaluation: model + operational metrics, ATT&CK & NIST CSF tables, Defender comparison | 🚧 | [`docs/evaluation.md`](docs/evaluation.md) + `/api/v1/metrics/operational`; **all three models trained on real data**, operational metrics and guardrails measured against a live stack. Left: the Defender comparison and a two-machine latency run, which need both machines |
| — | Housekeeping: gitignore folder-copies & dataset downloads | ✅ | `8b8295d` |

Each phase has an **acceptance check** it must pass before the next begins (kept in the team's build
plan). Commits are small and per-phase; tests ship with every phase.

---

## Roadmap — what's next

Order chosen so work isn't blocked: P3 → P4 → P5 → P6 can be built and tested with synthetic event
batches, before the agent (P1) exists. P7–P9 need the agent.

1. **P9 — evaluation** for the report. The methodology, the ATT&CK and NIST CSF tables, the
   operational-metrics endpoint and the real-data model metrics are in place
   ([`docs/evaluation.md`](docs/evaluation.md)); what is left needs both machines (the Defender
   comparison).
2. **Measure the false alarms again.** A model's verdict now needs backing before anything happens
   ([`docs/evaluation.md`](docs/evaluation.md), "What it takes to act on a verdict"). The numbers come
   from replaying one recorded day; a week of normal use has still to confirm them.
3. **Verify the incident assistant's answers.** It is built and tested (off by default; set
   `LLM_API_KEY` in `infra\.env`). It defaults to Google Gemini on Vertex AI, so incident metadata
   leaves the management server and it needs internet; `REVENANT_LLM_PROVIDER=ollama` keeps it local for the
   offline VM. Answer quality has still to be judged on real incidents.

Contributions: work one phase at a time, run its acceptance check, keep commits small, add tests, and
document schemas under `docs/`. Never weaken a fixed constraint to make something pass — raise it with
the team instead.

---

## Getting started

**Prerequisites:** Docker Desktop, .NET 8 SDK, Python 3.11, Node.js 20.19+ (or 22.12+), Git.

```bash
make setup          # or: .\tasks.ps1 setup   (Windows PowerShell)
make run-backend    # backend + postgres + vault via docker compose
make run-dashboard  # Vite dev server on http://localhost:5173
make test           # backend + vault + ml + agent + dashboard
make test-docker    # Python suites in a container, if Python 3.11 is not installed locally
```

On Windows, if PowerShell blocks scripts: `powershell -ExecutionPolicy Bypass -File .\tasks.ps1 <target>`.

Health checks: backend `http://localhost:8000/health`, vault `http://localhost:8100/health`.

**Running it for real, on two machines** — a protected Windows PC and this server as the admin —
is a different setup: mutual TLS instead of the development identity header, and the agent dialling
`https://<server-ip>:8443`. Follow [`docs/two-machine-setup.md`](docs/two-machine-setup.md):

```bash
make gen-certs       # with BACKEND_HOSTS naming the management server's LAN IP
make run-agent-api   # the mutual-TLS listener the agent connects to
```

**Without Docker, on Windows:** build and run `Revenant.exe` from [`launcher/`](launcher/). It runs
the management server natively with SQLite and keeps its data under `%LOCALAPPDATA%\Revenant`, or in the
folder you move it to with `Revenant.exe --move-data D:\Revenant`.

**Starting over with an empty database:** close Revenant, then, in `backend/`, run
`..\.venv\Scripts\python -m revenant_backend.start_over D:\Revenant D:\Revenant-backups\before --pc NAME`.
The PCs named with `--pc` stay connected and copy their files again; incidents, detections,
reports, sign-ins and backups of before are moved to the second folder, not deleted. What an
agent recorded before that moment and sends later is not taken in.

**Train / evaluate the models** (the trained models are already committed; this is only to rebuild them):
```bash
make train SMOKE=1  # synthetic smoke data, no downloads (proves the pipeline)
# real data: download per ml/DATASETS.md, then `make train` / `make eval`
# (eval writes ml/reports/metrics.json + plots and needs the test sets that training produces)
```

---

## Safety rules

**Simulators only.** This repository must never contain, download, generate or run real malware. All
attack testing uses harmless simulators — KnowBe4 RanSim, Atomic Red Team T1486, and the benign
encryptor in [`sim/`](sim/) — and only inside an **isolated, offline VM**. Every simulator is guarded
by `SANDBOX=1` and refuses to touch anything outside its dedicated sandbox folder. Do not run
simulators on a real machine or a real network.

**Secrets.** Nothing sensitive is committed: `infra/.env`, `infra/certs/`, keys and datasets are all
gitignored. Generated certificates and the Ed25519 signing key stay on the management server.
