# Project Revenant — build rules for Claude Code

Defensive security graduation project (Misr International University, Software Engineering):
an AI intrusion-detection and self-healing file-recovery system. Detect malware / ransomware /
network intrusions with ML, respond automatically, and restore damaged files from a backup the
attacker cannot reach.

## Fixed constraints (never violate)
- Windows-only protected endpoint; one native Windows agent (.NET 8 worker service).
- Autonomous response above a confidence threshold, with a hash-chained audit log and a
  manual-approval mode for high-impact actions. A critical-process allow-list is never auto-killed.
  Three modes exist (`autonomous`, `semi_auto`, `manual`) and the mode/action table lives in exactly
  one place, `backend/services/policy.py`, on one rule: everything reversible happens immediately,
  only irreversible destruction (`delete`) waits for a human. An unrecognised mode must fail to the
  most cautious behaviour — never silently authorise destruction.
- Two machines on one home router: protected Windows PC (agent) and management server (everything
  else). All agent↔backend traffic is mutual TLS. Commands from the backend are Ed25519-signed and
  verified by the agent.
- The management server is the sole authority: it runs the AI, stores backups, and issues every
  terminate/delete/restore command. The PC reports events and obeys; it has WRITE-ONLY access to the
  vault and can never list, read or delete versions.
- Testing uses simulators only, inside an offline VM. NEVER generate, download, or run real malware.
  Simulators must be harmless, guarded by SANDBOX=1, and confined to a dedicated sandbox folder.

## Architecture
Agent (PC): file + process + traffic monitoring → features; pushes a first copy of every protected
file and every later version (write-once) to the vault; streams events over mTLS; executes signed commands
(terminate, quarantine, isolate, delete, restore).
Management server: FastAPI backend (API + control unit + ONNX inference), PostgreSQL, the immutable vault,
and the React dashboard. The control unit decides and issues signed commands; recovery restores the
last known-clean version and hash-verifies it.

## Data model (PostgreSQL)
endpoints(id, hostname, os_version, status, backup, client_cn, cert_serial, new_cert_serial, disconnected_at,
          vault_generation, own_vault_key)
                                                                 -- backup: progress of the first copy;
                                                                 -- the rest: which certificate and which
                                                                 -- vault key count (services/identity.py)
events(id, endpoint_id, type, ts, payload)
detections(id, event_id, verdict, score, technique)
incidents(id, severity, state, opened_at)
actions(id, incident_id, kind, target, args, result, autonomous, ts)
                                                                 -- append-only, hash-chained
file_versions(id, endpoint_id, path, sha256, high_entropy_ratio, format, replaces, first_backup, ts)
                                                                 -- bytes live in the vault
recovery_jobs(id, incident_id, status)
alerts(id, detection_id, severity)
commands(id, endpoint_id, action_id, kind, target, args, signed_payload, signature, status, deliveries)
                                                                 -- the signed agent channel
recovery_files(id, job_id, path, clean_version, clean_sha256, status, restored_sha256, attempts,
               detail, next_try_at)
runtime_settings(key, value)                                     -- the response mode, shared by both APIs

## Tech
Agent: C# / .NET 8 (net8.0-windows), FileSystemWatcher, WMI/ETW.
Backend/ML/Vault: Python 3.11, FastAPI, LightGBM, PyTorch, ONNX Runtime, Alembic, PostgreSQL, Redis.
Dashboard: React + TypeScript (Vite).
Vault: Garage or SeaweedFS (S3-compatible) or an append-only SFTP/rsync vault. NOT MinIO (archived 2026).
Certs/mTLS: local CA in /infra/gen-certs; Ed25519 command signing keypair on the management server only.

## Datasets
EMBER2024 (static PE) · RanSAP/RanSMAP (behavioural storage/memory) · CIC-IDS2017 corrected (network).
Time-based train/test splits. Report accuracy, precision, recall, F1, FPR, ROC-AUC, per-class F1.
Report macro-F1 as the headline, never accuracy alone: a rare class with a handful of test samples
makes accuracy flattering and macro-F1 honest.
Both big sets are fetched run-by-run and truncated after their features are cached, because neither
fits on the disk whole (`datasets.ember fetch`, `datasets.ransap_fetch fetch`). A truncated source
must raise rather than train on a fraction of itself.

## LLM (incident assistant)
Optional (off by default), explanatory, and strictly non-acting: it describes an incident in plain
English for a non-technical teammate. By the owner's choice it runs on Google Gemini through Vertex
AI (`REVENANT_LLM_PROVIDER=gemini`, the default; key in `LLM_API_KEY` in `infra/.env`), so incident
*metadata* (titles, hostnames, scrubbed paths, scores, the actions taken) leaves the management server and the
assistant is unavailable offline; file contents, vault bytes, certificates and keys never do. Local
Ollama stays selectable (`REVENANT_LLM_PROVIDER=ollama`) for the offline VM. It gets no tools and no
function calling, no route lets it act, and its output is display text that never gates a decision.
Telemetry (file paths, command lines) is attacker-chosen text, so it is fenced as untrusted data in
the prompt — that fencing is hygiene, and the architectural rule (output cannot act) is the defence
that actually holds.

## Conventions
Small, reviewable commits per phase. Tests with every phase. Document schemas in /docs.
No secrets in the repo. Never weaken a constraint above to make something pass — ask instead.

## Repo layout & commands
- `agent/` .NET solution (`Revenant.Agent.sln`, projects under `agent/src`, tests under `agent/tests`).
- `backend/`, `vault/`, `ml/`, `sim/` are separate Python packages (src layout, pinned deps in each
  `pyproject.toml`) installed editable into one shared root `.venv`. Run pytest per package.
- `dashboard/` Vite app; `package-lock.json` is committed, install with `npm ci`.
- `infra/docker-compose.yml` runs backend + postgres + vault; secrets come from `infra/.env`
  (gitignored, created by `setup`). Generated certs/keys go to `infra/certs/` (gitignored).
- Task runner: `make <target>` (POSIX / Git Bash) and `.\tasks.ps1 <target>` (Windows PowerShell)
  expose the same targets — keep them in sync: setup, run-backend, run-dashboard, gen-certs, test,
  test-docker (Python suites in the `dev` compose service, for machines without Python 3.11).
- The agent builds in the .NET 8 SDK container when no local SDK is installed:
  `docker run --rm -v "<repo>:/src" -w /src/agent mcr.microsoft.com/dotnet/sdk:8.0 dotnet test -p:EnableWindowsTargeting=true`.
- `launcher/` builds `Revenant.exe`, which runs the management server side natively from the `.venv` with
  SQLite and the vault in one data folder: `DATA_DIR` in `infra/.env`, else `%LOCALAPPDATA%\Revenant`
  (Docker compose uses PostgreSQL instead).
- Ports: console/backend 8000, agent API 8443 (mutual TLS), vault 8100, discovery UDP 8444,
  postgres 5432 (compose only), dashboard dev server 5173. The vault serves TLS whenever another
  machine can reach it (`python -m revenant_vault.serve` refuses a network address without a
  certificate); plain HTTP only on 127.0.0.1.
