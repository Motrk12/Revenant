# infra

Everything needed to run the **management laptop** stack.

## docker compose

`docker-compose.yml` runs three services (skeleton stubs for now):

| Service | Port (127.0.0.1) | Health |
| --- | --- | --- |
| `backend` | 8000 | `GET /health` → 200 when PostgreSQL is reachable, 503 otherwise |
| `postgres` | 5432 | `pg_isready` (Docker healthcheck) |
| `vault` | 8100 | `GET /health` → 200 |

```bash
make setup    # creates infra/.env with a random POSTGRES_PASSWORD (once)
docker compose -f infra/docker-compose.yml up --build
docker compose -f infra/docker-compose.yml ps     # all three should show "healthy"
```

Ports are bound to localhost only. The agent-facing mTLS listener on the LAN is added in Prompt 3.

## gen-certs

`gen-certs/gen-certs.sh` (bash + openssl; on Windows it runs under Git Bash via `.\tasks.ps1
gen-certs`) creates, under `infra/certs/` (gitignored):

- `ca/` — local certificate authority (P-256). The CA key stays on the laptop.
- `backend/` — backend server cert. Set `BACKEND_HOSTS` to include the laptop's LAN IP, e.g.
  `BACKEND_HOSTS="DNS:localhost,IP:127.0.0.1,IP:192.168.1.20" make gen-certs`.
- `agent/` — agent client cert (`AGENT_ID`, default `agent-pc01`), a copy of the CA cert, and the
  command-signing **public** key. This folder is what gets copied to the protected PC.
- `signing/` — Ed25519 command-signing private key. Laptop only, never copied to the PC.

Re-running re-issues leaf certs from the existing CA; `FORCE=1` regenerates everything. The
rotation procedure is documented in Prompt 3.
