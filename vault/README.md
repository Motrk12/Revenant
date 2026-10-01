# vault

Backup store service (Python 3.11) that runs on the **management laptop**. It holds every pre-change
file version the agent pushes, so damaged files can be restored after an attack.

## Storage engine choice

An **append-only, write-once versioned filesystem store** (SQLite index + one blob file per version),
served by a small FastAPI app. Chosen over an S3-compatible server (Garage / SeaweedFS) because:

- the deployment is a single laptop on a home network — an object-storage cluster is overkill;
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

## API

| Method | Path | Role | Description |
| --- | --- | --- | --- |
| GET | `/health` | none | liveness |
| POST | `/v1/versions` | agent/backend | push a new version `{endpoint_id, path, sha256, content_base64}` |
| GET | `/v1/versions?endpoint_id=&path=` | backend | list a file's versions |
| GET | `/v1/versions/{id}/content` | backend | download a version's bytes (re-verified), `X-Sha256` header |
| DELETE | `/v1/versions/{id}` | backend | delete a version |

```bash
python -m pytest vault      # 14 tests (store + two-role API)
```

Version blobs and the index live under the `/data` volume (`REVENANT_VAULT_DATA_DIR`).
