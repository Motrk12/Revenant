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
  never overwrites a blob file (`store.py`). Content identical to the newest version is not stored
  twice: the agent repeats a push whose answer it did not get, and is told the version it has.
- **Survives a crash.** The bytes are flushed to disk, moved into place and only then indexed, so a
  power cut leaves the earlier versions as they were. A blob without an index row is stepped over: the
  next version takes the number after it.
- **Two roles** (bearer tokens):
  - **agent** — may only `POST /v1/versions`, and only for its own PC. Every list/read/delete route
    returns **403** for it. The PC can write to the vault but can never see or remove what is in it.
  - **backend** (`REVENANT_VAULT_BACKEND_TOKEN`) — may list, read (for restore) and delete, and says
    which agent keys count.
- **A key per PC** (`access.py`). A PC's key names the PC and a generation, with a proof computed from the
  backend token, so the vault can check it without a list and no PC can make another's. The backend sends
  `PUT /v1/access` with the first generation that counts for each PC: that is how a key is taken back when
  a PC is disconnected or connected again. The vault keeps that list with its index, so a restart does
  not bring an old key back. Another PC's key, or one that no longer counts, gets **401**.
- **The shared key** (`REVENANT_VAULT_AGENT_TOKEN`) is from before that: one for all PCs, good for any of
  them. It works until the backend says that no connected PC needs it any more. A PC that is set up by
  hand starts with it.
- **Integrity.** SHA-256 is verified on push (claimed vs actual) and again on every read; a corrupted
  blob fails the read instead of returning bad bytes, and recovery then uses the next older version.
- **Never fills the disk.** Below `REVENANT_VAULT_MIN_FREE_MB` (default 1024) of free space, pushes are
  refused with **507** and the console shows a warning. Nothing already stored is removed. A PC's first
  backup is refused from twice that on, so that files that change now still find room.
- **Has an id.** Made up once and kept in the index. The agents are told when it changes, and then
  copy everything again: a new or emptied vault does not have what they stored before.
- **Can be moved.** With the vault stopped, move the whole data folder to another disk and point
  `REVENANT_VAULT_DATA_DIR` at it.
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
| GET | `/health` | none | liveness, and the vault's id |
| POST | `/v1/versions` | agent/backend | push a new version `{endpoint_id, path, sha256, content_base64}` (small files, test harness) |
| POST | `/v1/versions/stream?endpoint_id=&path=&sha256=` | agent/backend | push a new version as the raw `application/octet-stream` body (what the agent uses); `&can_wait=true` for a first backup |
| GET | `/v1/versions?endpoint_id=&path=` | backend | list a file's versions |
| GET | `/v1/versions/{id}/content` | backend | download a version's bytes (re-verified, streamed), `X-Sha256` header; **409** when they are damaged |
| GET | `/v1/versions/{id}/check` | backend | re-verify a version without sending it; **409** when it is damaged |
| GET | `/v1/stats` | backend | files, versions and bytes held, and the free space on the disk |
| PUT | `/v1/access` | backend | which agent keys count: `{shared_key, generations: {"<endpoint_id>": <first that counts>}}`; always the whole list |
| DELETE | `/v1/versions/{id}` | backend | delete a version |

```bash
python -m pytest vault      # the store, the two-role API, the keys, streamed pushes, the TLS rule
python -m revenant_vault.serve --host 0.0.0.0 --port 8100   # needs REVENANT_VAULT_TLS_CERT/KEY
```

Version blobs and the index live under the `/data` volume (`REVENANT_VAULT_DATA_DIR`).
