# infra

Everything needed to run the **management server** stack.

## docker compose

`docker-compose.yml` runs three services (skeleton stubs for now):

| Service | Port (127.0.0.1) | Health |
| --- | --- | --- |
| `backend` | 8000 | `GET /health` → 200 when PostgreSQL is reachable, 503 otherwise |
| `postgres` | 5432 | `pg_isready` (Docker healthcheck) |
| `vault` | 8100 | `GET /health` → 200 |

```bash
make setup      # creates infra/.env with random secrets (once)
make gen-certs  # creates the signing key and certs the backend mounts (once, before the first up)
make run-backend
docker compose -f infra/docker-compose.yml ps     # all three should show "healthy"
```

Ports are bound to localhost only. The agent-facing mTLS listener on the LAN is added in Prompt 3.

### What the backend container needs

Four things, all wired in `docker-compose.yml`; without any of them the container still reports
healthy (`/health` only probes the database with `SELECT 1`) while real requests fail:

| | Why |
| --- | --- |
| `REVENANT_DATABASE_URL` | `Settings` reads it under the `REVENANT_` prefix, with the `+psycopg` driver prefix for psycopg 3 |
| `REVENANT_VAULT_URL` + backend token | Without them the vault client is `None` and **recovery never runs**, even in autonomous mode |
| `REVENANT_SIGNING_KEY_PATH` (mounted from `infra/certs/`) | Without the Ed25519 key the backend cannot issue **any** command |
| `REVENANT_ARTIFACTS_DIR` (mounted from `ml/artifacts/`) | Without models the inference host classifies nothing, so nothing is ever detected |

Migrations are applied by the backend image's entrypoint on every start (`alembic upgrade head`,
idempotent), so a started container always matches the code.

The backend runs as `${REVENANT_UID:-999}:${REVENANT_GID:-999}`: `gen-certs` writes the signing key
`0600`, so on Linux the container must run as its owner to read it — `make run-backend` passes the
invoking user's ids. Loosening the key's permissions instead would be the wrong trade.

`REVENANT_DEV_TRUST_CN_HEADER` defaults to `0`. Setting it to `1` makes the backend trust an
`X-Client-Cert-CN` header for the agent identity, which only the end-to-end scenario needs (it has no
client certificate). It must stay off wherever the real mTLS listener is in front.

### Incident assistant (optional)

Off by default. Ollama runs on the management server **host**, not in a container, which is why the backend
service carries an `extra_hosts` entry for `host.docker.internal`:

```bash
ollama serve &&  ollama pull llama3.1:8b          # on the management server
REVENANT_LLM_ENABLED=1 make run-backend
```

`REVENANT_LLM_URL` defaults to `http://host.docker.internal:11434` and `REVENANT_LLM_MODEL` to
`llama3.1:8b`. With the feature off or Ollama unreachable, the assistant routes still return 200 and
report themselves unavailable, so nothing else in the dashboard breaks.

## gen-certs

`gen-certs/gen-certs.sh` (bash + openssl; on Windows it runs under Git Bash via `.\tasks.ps1
gen-certs`) creates, under `infra/certs/` (gitignored):

- `ca/` — local certificate authority (P-256). The CA key stays on the management server.
- `backend/` — backend server cert. Set `BACKEND_HOSTS` to include the management server's LAN IP, e.g.
  `BACKEND_HOSTS="DNS:localhost,IP:127.0.0.1,IP:192.168.1.20" make gen-certs`.
- `agent/` — agent client cert (`AGENT_ID`, default `agent-pc01`), a copy of the CA cert, and the
  command-signing **public** key. This folder is what gets copied to the protected PC.
- `signing/` — Ed25519 command-signing private key. Management server only, never copied to the PC.

Re-running re-issues leaf certs from the existing CA; `FORCE=1` regenerates everything. The
rotation procedure is documented in Prompt 3.
