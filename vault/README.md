# vault

Backup store service (Python 3.11) that runs on the **management laptop**. It holds every
pre-change file version the agent pushes, so damaged files can be restored after an attack.

Required properties (implemented in Prompt 5):

- **Append-only and versioned** — objects keyed by `(endpoint_id, file_path, version, sha256,
  timestamp)`; nothing is ever overwritten.
- **Two roles** — the PC/agent credential is **write-only** (push a new version; cannot list, read,
  overwrite or delete). Only the backend credential can restore or delete.
- **Integrity** — SHA-256 verified on push and again on restore.

Storage engine: Garage, SeaweedFS, or an append-only versioned filesystem — the choice and its
reasoning will be documented here in Prompt 5. **Not MinIO** (community edition archived in 2026).

**Status: skeleton.** Only `GET /health` exists (port 8100). Version bytes will live in the `/data`
volume.
