# backend

FastAPI service (Python 3.11) that runs on the **management laptop**. It is the sole authority in the
system:

- **API** — agent-facing endpoints (mTLS client certs) for event batches, signed commands and command
  acks; dashboard-facing endpoints (session auth) plus the `/ws/updates` WebSocket.
- **Inference host** — loads the ONNX models exported by `/ml` and classifies aggregated features.
- **Control unit** — turns detections into alerts, incidents and Ed25519-signed commands
  (autonomous above the respond threshold, approval-gated in manual mode), writing every step to the
  hash-chained audit log.
- **Recovery orchestrator** — selects last known-clean versions from the vault and drives restores.

Persistence: PostgreSQL via SQLAlchemy + Alembic migrations.

**Status: skeleton.** Only `GET /health` exists (returns 200 when PostgreSQL is reachable, 503
otherwise).

```bash
make run-backend                         # via docker compose, http://localhost:8000/health
.venv/bin/python -m pytest backend       # tests (.venv\Scripts\python on Windows)
```
