# Project Revenant

Project Revenant is a defensive-security graduation project (Misr International University,
Software Engineering): an AI intrusion-detection and self-healing file-recovery system for a single
Windows PC. A native Windows agent on the protected PC watches files, processes and network flows and
streams them over mutual TLS to a management laptop. The laptop runs the ML models (malware,
ransomware and network-intrusion classifiers), decides on a response, and sends Ed25519-signed
commands back to the agent to terminate, quarantine, isolate, delete or restore. Before any protected
file changes, the agent pushes the old version into an append-only vault that the PC can write to but
never read, list or delete, so damaged files can be restored from their last known-clean version.

## Safety

**Simulators only.** This repository must never contain, download, generate or run real malware.
All attack testing uses harmless simulators — KnowBe4 RanSim, Atomic Red Team T1486, and the benign
encryptor in [`sim/`](sim/) — and only inside an **isolated, offline VM**. Every simulator is
guarded by `SANDBOX=1` and refuses to touch anything outside its dedicated sandbox folder. Do not run
simulators on a real machine or a real network.

## Layout

| Folder | Role |
| --- | --- |
| [`agent/`](agent/) | Windows endpoint agent (C# / .NET 8 worker service) |
| [`backend/`](backend/) | FastAPI service: API, control unit, inference host |
| [`ml/`](ml/) | Model training + evaluation, ONNX export |
| [`vault/`](vault/) | Append-only backup store: write-only for the PC, restore only for the backend |
| [`dashboard/`](dashboard/) | React + TypeScript (Vite) operator dashboard |
| [`sim/`](sim/) | Safe attack simulators + test harness (offline VM only) |
| [`infra/`](infra/) | docker-compose for the laptop stack, mTLS cert generation |
| [`docs/`](docs/) | Architecture notes, API contract, threat model |

## Quick start

Prerequisites: Docker Desktop, .NET 8 SDK, Python 3.11, Node.js 20.19+ (or 22.12+), Git.

```bash
make setup          # or: .\tasks.ps1 setup   (Windows PowerShell)
make run-backend    # backend + postgres + vault via docker compose
make run-dashboard  # Vite dev server on http://localhost:5173
make test
make test-docker    # Python suites in a container, if Python 3.11 is not installed locally
```

On Windows, if PowerShell refuses to run scripts, use
`powershell -ExecutionPolicy Bypass -File .\tasks.ps1 <target>`.

Health checks: backend `http://localhost:8000/health`, vault `http://localhost:8100/health`.
