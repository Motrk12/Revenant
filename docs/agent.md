# Agent event & command schema

The Windows agent (`agent/`) observes the protected PC and obeys signed backend commands. It holds no
authority of its own: it streams events over mutual TLS, pushes file versions it can never read back,
and executes a command only after verifying the backend's Ed25519 signature.

## Configuration (`appsettings.json`, `Agent` section)

| Key | Meaning |
| --- | --- |
| `ProtectedFolders` | folders watched for change and versioned |
| `BackendUrl` | backend agent API base (mTLS), e.g. `https://192.168.1.20:8443` |
| `VaultUrl` | vault base for write-only version push |
| `EndpointId` | this endpoint's id |
| `ClientCertPath` / `ClientCertPassword` | agent mTLS client certificate (PFX) |
| `CaCertPath` | CA the backend server cert is validated against |
| `CommandPublicKeyPath` | backend's Ed25519 command-signing **public** key (PEM) |
| `VaultToken` | the agent's **write-only** vault token |
| `BatchIntervalSeconds` / `FeatureWindowSeconds` | event flush cadence / feature window |
| `SandboxMode` | when true, commands are logged but not performed (safe dry-run) |

## Events (agent → backend, `POST /api/v1/events`)

A batch carries `hostname`, `os_version`, `agent_version`, an `events` array and a `features` array.

| Event `type` | `payload` |
| --- | --- |
| `file` | `{ path, kind }` where kind ∈ created/modified/renamed/deleted |
| `file_version` | `{ path, sha256, size_bytes }` — metadata for a version pushed to the vault |
| `process` | `{ image, pid, parent_pid, command_line }` |

Feature samples: `{ "kind": "behaviour", "values": [...] }`. The behaviour vector is
`[write_rate, rename_rate, delete_rate, distinct_extensions, mean_write_entropy,
high_entropy_write_ratio, recovery_inhibit_flag]` (per `FeatureExtractor`). Write/rename/delete rates
are per second over the window; entropy is normalised Shannon entropy (0–1); the recovery-inhibit flag
is set when a process command line matches a backup-destroying operation (e.g. `delete shadows`,
`shadowcopy delete`, `delete catalog`, `recoveryenabled no` — MITRE T1490).

## Commands (backend → agent)

`GET /api/v1/commands` returns pending commands:

```json
{"id": 12, "kind": "terminate", "target": "pid:4321", "args": {},
 "signed_payload": "<base64 canonical JSON>", "signature": "<base64 Ed25519>"}
```

The agent verifies `signature` over the exact bytes of `signed_payload` with the backend's public key
before acting (`SignedCommandVerifier`). The signed body is canonical JSON (sorted keys, no
whitespace) with `args, endpoint_id, issued_at, kind, nonce, target`. An unsigned or altered command
is rejected and acknowledged as `signature rejected`.

| `kind` | `target` | action |
| --- | --- | --- |
| `terminate` | `pid:<n>` | kill the process (and its tree) |
| `quarantine` | file path | move the file to the quarantine folder |
| `isolate` | hostname | block non-management traffic via Windows Firewall |
| `delete` | file path | delete the file |
| `restore` | file path | write back the clean bytes from `args.content_base64`; the ack's `result` is the SHA-256 the agent wrote, which the backend verifies against the clean version |

`POST /api/v1/commands/ack` reports `{ command_id, success, result }` for each command.

## Trust & safety

- All backend traffic is mutual TLS: the agent presents its client certificate and pins the backend to
  the local CA.
- The vault client is **write-only** — it can push a new version but has no list/read/delete method,
  so ransomware on the PC cannot reach the backups.
- In `SandboxMode` the agent performs no destructive action, for safe testing in the offline VM.
