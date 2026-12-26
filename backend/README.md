# backend

FastAPI service (Python 3.11) that runs on the **management server**. It is the sole authority in the
system:

- **API** — agent-facing endpoints (mTLS client certs) for event batches, signed commands and command
  acks; dashboard-facing endpoints (session auth) plus the `/ws/updates` WebSocket.
- **Inference host** — loads the ONNX models exported by `/ml` and classifies aggregated features.
- **Control unit** *(Prompt 4)* — turns detections into alerts, incidents and Ed25519-signed commands
  (autonomous above the respond threshold, approval-gated in manual mode), writing every step to the
  hash-chained audit log.
- **Recovery orchestrator** *(Prompt 5)* — selects last known-clean versions from the vault and drives
  restores.

Persistence: PostgreSQL via SQLAlchemy + Alembic migrations. The full API contract is in
[`docs/api.md`](../docs/api.md).

**Status: Prompt 3 implemented.** The app factory wires the database, inference host, command signer,
runtime and the agent-identity middleware into the agent, dashboard and WebSocket routers. Detections
are produced from event batches through the ONNX inference host; commands are Ed25519-signed and
verified. The initial Alembic migration creates the full schema. Integration tests cover the event →
detection path, the signed-command round-trip, the dashboard endpoints and mTLS identity. Still to come
with later phases: the control unit (P4), recovery orchestrator (P5) and the mTLS listener wired into
`make run-backend`.

```bash
# apply migrations (PostgreSQL)
cd backend && REVENANT_DATABASE_URL=postgresql+psycopg://revenant:PW@127.0.0.1:5432/revenant \
  alembic upgrade head

make run-backend                    # via docker compose, http://localhost:8000/health
python -m pytest backend            # tests (uses a temporary SQLite database)

# the same tests on PostgreSQL, as GitHub runs them; every table in that database is dropped
REVENANT_TEST_DATABASE_URL=postgresql+psycopg://revenant:PW@127.0.0.1:5432/revenant_test \
  python -m pytest backend
```
