# vault

Backup store service (Python 3.11) that runs on the **management server**. It holds every pre-change
file version the agent pushes, so damaged files can be restored after an attack.

## Storage engine choice

An **append-only, write-once versioned filesystem store** (SQLite index + one blob file per version),
served by a small FastAPI app. Chosen over an S3-compatible server (Garage / SeaweedFS) because:

- the deployment is a single management server on a home network — an object-storage cluster is overkill;
- write-once semantics and the two-role split are easy to enforce and audit in a few hundred lines;
- no external service to run, secure or keep patched.

**Not MinIO** — its community edition was archived in 2026. If this ever needs to scale out, the API
here maps cleanly onto Garage or SeaweedFS buckets.

## Properties

- **Append-only & versioned.** Each file is `(endpoint_id, path)` with versions `1, 2, 3, …`. A push
  always creates a new version; blob files are never overwritten (`store.py`).
- **Two roles** (bearer tokens):
  - **agent** (`REVENANT_VAULT_AGENT_TOKEN`) — may only `POST /v1/versions`. Every list/read/delete
    route returns **403** for it. The PC can write to the vault but can never see or remove what is in
    it.
  - **backend** (`REVENANT_VAULT_BACKEND_TOKEN`) — may list, read (for restore) and delete.
- **Integrity.** SHA-256 is verified on push (claimed vs actual) and again on every read; a corrupted
  blob fails the read instead of returning bad bytes.
- **TLS on the network.** What the agent pushes is the protected files' contents, so
  `python -m revenant_vault.serve` serves HTTPS with the backend's certificate
  (`REVENANT_VAULT_TLS_CERT`, `REVENANT_VAULT_TLS_KEY`) and refuses to listen on anything but
  127.0.0.1 without them. The agent pins that certificate to the project CA, as it does the agent API.
- **Streaming.** The agent pushes through `/v1/versions/stream`: the body is the raw file, written to
  `incoming/` as it arrives and hashed on the way, then moved into place only if it matches the
  claimed SHA-256. Neither the PC nor the vault holds a whole file in memory.

## API

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| GET | `/health` | none | liveness |
| POST | `/v1/versions` | agent/backend | push a new version `{endpoint_id, path, sha256, content_base64}` (small files, test harness) |
| POST | `/v1/versions/stream?endpoint_id=&path=&sha256=` | agent/backend | push a new version as the raw `application/octet-stream` body (what the agent uses) |
| GET | `/v1/versions?endpoint_id=&path=` | backend | list a file's versions |
| GET | `/v1/versions/{id}/content` | backend | download a version's bytes (re-verified), `X-Sha256` header |
| DELETE | `/v1/versions/{id}` | backend | delete a version |

```bash
python -m pytest vault      # 23 tests (store, two-role API, streamed pushes, the TLS rule)
python -m revenant_vault.serve --host 0.0.0.0 --port 8100   # needs REVENANT_VAULT_TLS_CERT/KEY
```

Version blobs and the index live under the `/data` volume (`REVENANT_VAULT_DATA_DIR`).
