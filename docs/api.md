# Backend API contract

The backend exposes two API surfaces plus a WebSocket. **Agent-facing** routes are authenticated by a
mutual-TLS client certificate; **dashboard-facing** routes use an operator session token. All paths are
under `/api/v1` unless noted.

## Authentication

- **Agent (mTLS).** The backend serves the agent API with an SSL context that requires a client
  certificate signed by the local CA (`ssl.CERT_REQUIRED`). The certificate's common name (CN)
  identifies the endpoint; a connection with no valid client certificate cannot be established, and a
  request whose CN cannot be resolved is rejected with `403`. A valid certificate is also answered
  `403` when the admin has disconnected that PC, or when the PC was connected again since and this is
  the certificate it had before; `detail` says which, and the agent shows it. In local development,
  when `REVENANT_DEV_TRUST_CN_HEADER=true`, the CN and the serial number may be supplied in
  `X-Client-Cert-CN` and `X-Client-Cert-Serial` headers instead (never enable this in deployment).
- **Dashboard (operator).** When `REVENANT_OPERATOR_TOKEN` is set, dashboard routes require that token
  in an `X-Operator-Token` header; otherwise they are open (local development only).

## Health

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| GET | `/health` | none | `200` with `{status: ok}` when the database is reachable, `503` otherwise |

## Agent-facing (mTLS)

| Method | Path | Description |
| --- | --- | --- |
| POST | `/api/v1/events` | Submit a batch of events and feature samples. Persists events, records `file_version` metadata, classifies each feature sample through the inference host, and stores a detection (verdict + threat score + ATT&CK technique) per sample. Auto-registers the endpoint on first contact and stamps `last_seen`. |
| GET | `/api/v1/commands` | Fetch the signed commands this endpoint has to carry out: the new ones, and those it was given before whose answer never arrived (see *Delivery* below). `?wait=true` long-polls until a command is available or the poll window elapses (25 s). The agent runs a dedicated loop on `?wait=true`, so a command is collected as soon as it is issued. `?working=12,13` names the commands the agent has and is still carrying out, so that they are not sent again. |
| GET | `/api/v1/commands/{id}/content` | The bytes a `restore` tells this PC to write back, as a stream. Answers only for a restore that was signed for the calling PC and that it has not acknowledged yet (`404` otherwise, `409` when the vault's copy is damaged, `503` when the vault is down). It is not a way to read the vault. |
| POST | `/api/v1/commands/ack` | Acknowledge a command's result (`{command_id, success, result}`). |

### Event batch (POST /events)

```json
{
  "hostname": "PC-01",
  "os_version": "Windows 11",
  "agent_version": "0.1.0",
  "events": [
    {"type": "file", "ts": "2026-01-01T00:00:00Z", "payload": {"path": "C:/docs/a.txt", "op": "modify"}},
    {"type": "file_version", "payload": {"path": "C:/docs/a.txt", "sha256": "…", "size_bytes": 4096}}
  ],
  "features": [
    {"kind": "behaviour", "values": [[0.0, 0.0, 0.0, 0.0], "… 30 windows …"]},
    {"kind": "network", "values": ["… 83 flow features …"]}
  ],
  "suspect": {"pid": 4321, "image": "evil.exe", "path": "C:/tmp/evil.exe", "write_bytes": 9000000},
  "found": [
    {"path": "C:/docs/old.docx", "sha256": "…", "size_bytes": 20480, "high_entropy_ratio": 1.0,
     "format": "zip", "changed_at": "2024-03-01T09:00:00Z"}
  ],
  "backup": {"state": "copying", "files_total": 12000, "files_stored": 3400, "bytes_total": 9000000000,
             "bytes_stored": 2000000000, "unreadable": 0, "cloud_only": 0, "problem": null},
  "vault_key": "9f2c4e1ab07d3365",
  "captured_at": "2026-01-01T00:00:00Z",
  "age_seconds": 0.4
}
```

Response: `{endpoint_id, accepted_events, detections: [{id, model_kind, verdict, score, technique}],
backup_set, server_data, vault_token}`.
A non-benign detection at or above the alert threshold also raises an alert.

**First backup.** `found` (at most 5,000 per batch) lists files the agent copied because they were
there, not because it saw them change. They become versions with `first_backup` set, dated by
`changed_at`, the time the file was last written: a file last saved a year ago is older than an attack
today, even if it was copied a minute before. The encryption rule leaves them out; executables among
them are scanned like any other. `backup` says how far the PC is: `state` is `checking`, `copying`,
`waiting` (`problem` says for what) or `done`. `backup_set` in the answer names the database and the
vault; when it changes, the agent copies everything again. `server_data` is this server's own data
folder and only sent to an agent on the same computer, which leaves that folder out
([`services/first_backup.py`](../backend/src/revenant_backend/services/first_backup.py)).

**Vault key.** `vault_key` says which key the agent has for the vault: the first 16 hex digits of the
key's SHA-256, never the key itself. When that is not the key this PC should have (an agent from before
0.3 was given the one all PCs shared), the answer carries the right one as `vault_token`, and the agent
uses it from then on ([`services/identity.py`](../backend/src/revenant_backend/services/identity.py)).

**Static scanning.** A `file_version` event whose path is an executable (`.exe`, `.dll`, `.sys`,
`.scr`, `.cpl`, `.ocx`, `.drv`, `.efi`, `.com`) of at most 50 MB is also judged by the `static`
model: the backend reads those bytes back from the vault, checks for an `MZ` header, extracts the
EMBER v3 features with `thrember`, and records a `static` detection linked to that event. A
malicious verdict at the response threshold **quarantines that file** (reversible, so it is not held
in `semi_auto`); nothing else in the batch is deleted and no recovery runs. Each distinct SHA-256 is
parsed once, at most five new executables per batch. Needs the ml package's `[ember]` extra in the
backend's environment; without it static scanning is off and logged once
([`services/static_scan.py`](../backend/src/revenant_backend/services/static_scan.py)).

**Encryption rule.** Independently of the models, the backend compares each backed-up version with
the one it replaces (the same path, the `previous_path` of a rename, or the original of a deleted
`name.ext` beside a new `name.ext.locked`). A file has *turned* when its
new content looks random and the old content was either ordinary or began like a known file format
that is now gone: Office documents, PDFs and photos are compressed and look random all along, so for
them only the lost format shows the encryption. When at least five files on one endpoint turn within
30 seconds, it records a detection with
`model_kind: "rule"`, verdict `ransomware`, score 1.0 and technique `T1486`, and the control unit
responds. `REVENANT_TURNED_FILES_TO_RESPOND` sets the number (default 5; `0` turns the rule off) and
`REVENANT_TURNED_FILES_WINDOW_SECONDS` the window
([`services/encryption_rule.py`](../backend/src/revenant_backend/services/encryption_rule.py)).
Compressing or encrypting many files in place on purpose triggers it too.

**What it takes to act on a model.** A `network` or `behaviour` detection at the response threshold
leads to a response only when something else backs it: the same address was judged an attacker several
times within two minutes, or at least two files lost their content. Otherwise it raises an alert, once in five
minutes for the same verdict, and a single knock on a single port only stays in the detection log. The
score in the answer is always the model's own. A network flow that says nothing (the rest of a TCP
connection, a device announcing itself, a late UDP answer) is left out: no detection comes back for it.
The reasons and the numbers are in `docs/evaluation.md`, "What it takes to act on a verdict"
([`services/corroboration.py`](../backend/src/revenant_backend/services/corroboration.py)).

`suspect` is the process that wrote the most while the files changed. An agent that sends the field
as `null` does not know, and then no process is stopped: the backend never guesses.

`age_seconds` is how long ago the agent captured the batch, by the agent's own clock. A batch older
than the evidence window (35 s) is a replay from the agent's disk after an outage: its events and
detections are recorded, but the control unit does not act on it, because the process it names has
gone and its PID may belong to something else. For an agent that sends no age, a batch whose newest
event is older than that endpoint's newest recorded event by more than the window is treated the same.
A batch from before the server was started over with an empty database (`start_over.py`) is
answered, and nothing in it is recorded.

### Signed commands

A command the backend issues is delivered as:

```json
{"id": 12, "kind": "terminate", "target": "pid:1234", "args": {},
 "signed_payload": "<base64 canonical JSON>", "signature": "<base64 Ed25519>"}
```

The agent **must** verify `signature` against the backend's Ed25519 public key over the exact
`signed_payload` bytes before acting. The signed body is canonical JSON (sorted keys, no whitespace)
with fields `args, endpoint_id, issued_at, kind, nonce, target`. After the signature verifies, the
agent also refuses a command (and acknowledges it as failed, with the reason) unless all of these
hold, using only the signed fields
([`Security/CommandGuard.cs`](../agent/src/Revenant.Agent/Security/CommandGuard.cs)):

- `endpoint_id` is this agent's own endpoint id;
- `issued_at` is within 15 minutes of the agent's clock, either way;
- `nonce` has not been seen before (nonces are remembered for 30 minutes, on disk in
  `seen-commands.json`, so a restart does not forget them).

Command kinds: `terminate`, `quarantine`, `isolate`, `delete`, `restore`, `block_ip` (blocks the
address both inbound and outbound; anything that is not a literal IP address is refused).

**What a `restore` says.** `sha256` and `version` always. For an agent from 0.2 on also `version_id` and
`size`: it downloads the bytes from `/commands/{id}/content` and checks them against the signed
`sha256` before it touches the file. An older agent gets the bytes in `content_base64`. An order that
goes out later than a minute after the incident also carries `not_if_saved_after` (UTC): when the file
was saved after that and holds ordinary content, the agent leaves it alone and answers
`changed_since`, so a late restore never undoes somebody's work.

**Delivery.** A command is `pending` until the PC fetches it, `sent` until the PC acknowledges it, then
`acked`. One that was fetched but never acknowledged is handed over again (after 10 s, at most five
times, for at most an hour), with the same `id` and a new nonce, time and signature; one that waited
for a PC to be switched on is signed again on its way out. A command that is too old to be carried out
safely becomes `expired` instead: `terminate` after 10 minutes, what the server decided by itself after
an hour, what an operator approved and a `restore` after 24 hours (a `restore` with `content_base64`
after 15 minutes). An expired `delete` goes back to waiting for approval
([`services/commands.py`](../backend/src/revenant_backend/services/commands.py)).

## Signing in

The dashboard asks everyone to sign in. Both ways end in an HttpOnly, `SameSite=Strict` session
cookie (12 h, in memory, so a backend restart signs everyone out). Five failed sign-ins from one
address lock it out for 60 s (`429` with `Retry-After`).

- **Network admin**: the operator token (`REVENANT_OPERATOR_TOKEN`; the launcher keeps it in
  `infra/.env` as `OPERATOR_TOKEN`). Sees every dashboard route below. Scripts may send the token
  as `X-Operator-Token` instead of signing in.
- **Endpoint account**: a username and password the admin created. Sees `/api/v1/my/endpoint` and
  the incident assistant for its own incidents (`/api/v1/my/assistant/...`) only; every other
  dashboard route answers `403`.

With no operator token configured the dashboard is open, as for local development; the launcher
always configures one.

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/session` | Who this browser is signed in as (`role` is `admin`, `endpoint` or null), whether sign-in is required, and whether the request comes from the management server itself. |
| POST | `/api/v1/session/admin` | `{"token"}` → sign in as the network admin. |
| POST | `/api/v1/session/endpoint` | `{"username", "password"}` → sign in as an endpoint account. The username is not case-sensitive (stored lowercase); the password is. A wrong password and an unknown username give the same `401`; five failures from one address lock it out for 60 s (`429`). |
| POST | `/api/v1/session/logout` | End this session. |
| GET | `/api/v1/my/endpoint` | Endpoint accounts only: that endpoint's status, its last 50 detections and incidents, and its restore counts. |
| POST | `/api/v1/my/assistant/incidents/{id}/explain` | Endpoint accounts only: the incident assistant's plain-English explanation of one of **its own** incidents. Same reply and guarantees as the admin's route (text only, no tools). Another endpoint's incident answers `404`, exactly like a missing one. |
| POST | `/api/v1/my/assistant/incidents/{id}/chat` | Endpoint accounts only: `{"question", "history"}` → a follow-up question about one of its own incidents. Text only. |
| GET | `/api/v1/accounts` | Admin: the endpoint accounts (never the passwords). |
| POST | `/api/v1/accounts` | Admin, **from the management server itself only**: `{"username", "password", "endpoint_id"}`. Usernames are 3–64 of `A-Z a-z 0-9 . _ -`; passwords at least 8 characters, stored as scrypt hashes. |
| DELETE | `/api/v1/accounts/{id}` | Admin, from the management server itself only. Also ends that account's sessions. |
| WS | `/ws/updates` | Live updates: admin only; anyone else's handshake is refused. |

## Connecting and disconnecting PCs

How a PC gets its certificate without a USB stick. The agent generates its own key pair, so the
private key never leaves it; the management server signs the request in exchange for a one-time code. See
`docs/two-machine-setup.md`.

**The same PC again.** Everything a PC has (incidents, history, backups) belongs to its entry in
`/endpoints`, so connecting it again must lead back to that entry. The server takes it for the same PC in
two cases: the code was made for that entry (`endpoint_id`), or the request carries `previous`, the
certificate the PC had and a signature made with its key. A computer name proves nothing. The old
certificate keeps working until the new one is first used, so an answer that got lost or an
installation that failed leaves the PC protected as it was.

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/enroll/info` | Public: whether the agent program can be downloaded here, for the sign-in page. |
| GET | `/download/revenant-agent.zip` | Public: the agent program (no secrets), when one has been built (`tasks.ps1 agent-download`). |
| POST | `/api/v1/enroll/codes` | Admin, **from the management server itself only**: create a one-time code. `{"name"?, "label"?, "endpoint_id"?}`; `name` becomes the certificate common name (auto if omitted), `409` when a PC has it already. With `endpoint_id` the code connects that known PC again and `name` is ignored. Returns the code and the command to run, shown once. |
| GET | `/api/v1/enroll/codes` | Admin: the pending codes (state and time left, never a used code's value). |
| DELETE | `/api/v1/enroll/codes/{id}` | Admin, from the management server itself only: revoke a code. |
| POST | `/api/v1/endpoints/{id}/disconnect` | Admin, from the management server itself only: refuse this PC from now on, its reports as well as new versions of its files. Its entry, history and backups stay, with status `disconnected`; a new code connects it again. |
| POST | `/api/v1/enroll` | Public but code-gated: `{"code", "csr", "previous"?}`. `csr` is a PEM certificate request; `previous` is `{"certificate", "signature"}`, where the signature (ECDSA with SHA-256, base64) covers the line `revenant: this request comes from the same PC` followed by the CSR. A `previous` that proves nothing is ignored. Signs the CSR with the CA and returns the certificate, the CA certificate, the command-signing public key, this PC's own write-only vault key, `reconnected` (true when the server knew this PC), and the `backend_url`/`vault_url` to dial (derived from the address the agent reached the management server on). One-time; a wrong, used or expired code is `401`. Case, spaces and dashes in the typed code are ignored. |

## Dashboard-facing (network admin)

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/endpoints` | All protected endpoints and their status (`disconnected` while the admin has them disconnected, with `disconnected_at`). `own_vault_key` is false for a PC that still uses the shared vault key. |
| GET | `/api/v1/alerts?limit&severity` | Recent alerts with detection verdict, score and ATT&CK technique. `critical` ones opened or joined an incident; a `high` one is a warning the control unit did not act on. |
| GET | `/api/v1/incidents` | Incidents, newest first, each with a short account of itself: `verdict`, `technique`, `score`, `source_ip`, `program`, `steps` (how many of each kind ended how, `{"delete": {"ok": 38}}`), `files_total`, `files_restored`, `stopped_seconds` (from the first sign to the first stopping step the PC carried out; null when a person had to approve it) and `false_alarm`. |
| GET | `/api/v1/incidents/{id}` | One incident with its action timeline and recovery jobs. |
| POST | `/api/v1/incidents/{id}/approve` | Approve an incident's actions that are awaiting approval. Holds released in this order: stop the process, restore the damaged files (in `manual` mode), delete. A held `delete` whose file has been restored is not issued; its result becomes `not_needed_restored`. One whose original has no clean version becomes `kept_only_copy`: the encrypted file is all that is left of it. |
| POST | `/api/v1/incidents/{id}/decline` | Say no to everything the incident is waiting with: its steps get the result `declined`, its files are not restored, and the incident stays open. Audited as `decline`. Answer: `{"declined": n}`. |
| GET | `/api/v1/actions?kind&result&q&limit&before` | The audit log, newest first: all of it, or the steps of some kinds (`kind` may be repeated), with one result, or that contain `q`. At most 1000 at a time; the header `X-Next-Before` holds what to pass as `before` for the next page. |
| GET | `/api/v1/actions.csv` | The whole audit log with its hash chain, for a spreadsheet. |
| POST | `/api/v1/incidents/close` | `{"ids", "decline_waiting", "false_alarm"}`: close incidents that are dealt with. Answer: `{"closed": [ids], "left": [{"id", "reason"}]}`. One that waits for a decision stays open unless `decline_waiting` says that the answer is no; its steps get the result `declined`. One whose files are being restored stays open in any case. With `false_alarm` what waits is declined too, and the detections no longer count as attacks. Audited as `close_incident`. A PC is `healthy` again once its last incident is closed. |
| POST | `/api/v1/detections/{id}/restore` | Operator restore: every file the endpoint wrote from 35 s before the detection on goes back to its newest vault version from before then, as signed restore commands. Opens an `operator restore` incident so it is audited and hash-verified; 503 without a vault or signing key. |
| POST | `/api/v1/recovery-jobs/{id}/retry` | Try the files of a recovery again that are not back (`waiting`, `failed`, `no_clean_version`, `hash_mismatch`). Audited as `retry_recovery`. 503 without a vault or signing key, 409 for a recovery planned before this server kept what a retry needs. |
| POST | `/api/v1/assistant/incidents/{id}/explain` | Plain-English explanation of an incident from the local model. Text only. |
| POST | `/api/v1/assistant/incidents/{id}/chat` | Follow-up question about an incident. Text only. |
| GET | `/api/v1/mode` | Current response mode (`autonomous` \| `semi_auto` \| `manual`). |
| POST | `/api/v1/mode` | Switch the response mode. |
| WS | `/ws/updates` | Live detection/incident updates for the dashboard. The console also looks for news by itself every 5 seconds while its page is visible. |

Response modes are an escalation ladder, decided per action by one rule: **everything reversible
happens immediately, only irreversible destruction waits for a human.** So `autonomous` issues
everything, `manual` holds everything, and `semi_auto` stops the attack and restores files
unattended while holding back only `delete`. The per-action table lives in
`backend/src/revenant_backend/services/policy.py`, which is the single place that decides.

### What happens to each file of a recovery

| State | Meaning |
| --- | --- |
| `pending` | The mode holds the restore for a person. |
| `waiting` | Tried again by itself, `detail` says why: the vault did not answer (every 30 s), or the PC could not write the file (after 15 s, 1 min, 5 min, 15 min, 1 h). |
| `restoring` | The PC has the order. |
| `restored` | Back, and the hash the PC reported is that of the clean version. `detail` is set when a newer clean version was damaged in the vault and an older one was used. |
| `changed_since` | Saved again after the attack, so it was left as it is. |
| `no_clean_version` | The vault has no version from before the attack. |
| `hash_mismatch` | The PC wrote something else than the clean version. |
| `failed` | Given up: every clean version is damaged, the PC failed six times, or a day has passed. |

One file's trouble never stops the others. The waiting files are looked after by the caretaker
([`services/caretaker.py`](../backend/src/revenant_backend/services/caretaker.py)), which runs inside
the agent API (`python -m revenant_backend.serve`), or in a lone `main:app` with
`REVENANT_RUN_CARETAKER=true`.

## Monitoring (operator session, read-only)

Served by `routers/monitor.py` for the pages of the console. Every route is a `GET`, gated by the operator token, and none of them can issue a
command, change a setting or edit a row.

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/system/status` | Management server host, platform, uptime, CPU / memory / disk (stdlib only; `null` where a platform offers no reading) and row counts per evidence table. |
| GET | `/api/v1/stats/timeline?minutes=60` | Per-bucket counts of events, threat and benign detections, alerts, actions and commands. 1-minute buckets up to 3 h, then 5-minute; `minutes` 5–1440. |
| GET | `/api/v1/stats/day?since` | The 24 hours from `since` (the reader's midnight) on, PC by PC: file changes and judged connections in every quarter of an hour, how many programs started, and when each was last reported. |
| GET | `/api/v1/stats/days?since&days=14` | How many alerts there were on each day, without the false ones. |
| GET | `/api/v1/stats/threats` | Top threats grouped by verdict, technique and model (count, max score, last seen, endpoints) and top endpoints. Benign and dismissed verdicts are counted, never ranked as threats. |
| GET | `/api/v1/policy/table` | The mode × action table **computed by calling `services/policy.py`** for every pair, plus each action's hit count in the audit log. The console never keeps its own copy. |
| GET | `/api/v1/detections?limit&verdict&min_score&threats` | Every model verdict, benign included, newest first. `dismissed`: it was found to be no attack, because nothing else bore the verdict out or because its incident was closed as a false alarm. `threats=true` leaves those and the benign ones out. |
| GET | `/api/v1/events?limit&type` | Raw telemetry as reported. Payloads are attacker-influenced text and are rendered as text only. |
| GET | `/api/v1/command-log?limit&status&incident_id` | The signed command channel with issue / delivery / ack times. **Argument values are withheld** (only their names are listed): a restore carries the file's bytes. |
| GET | `/api/v1/recovery-jobs?limit&incident_id` | Each recovery run with how many of its files are in which state (table above) and how many are hash-verified. |
| GET | `/api/v1/recovery-jobs/{id}/files?limit` | One run's files, the ones that need attention first: clean version, hashes, a `verified` flag, `detail`, `attempts` and `next_try_at`. |
| GET | `/api/v1/vault/status` | Whether the vault answers, how much it holds, and the free space on its disk. |
| GET | `/api/v1/vault/inventory?limit&q&endpoint_id` | Per-file vault metadata from the backend's own record of pushed versions (versions, latest SHA-256, size, dates of the oldest and latest version). The totals are of everything, `items` are the files stored last whose path or PC contains `q` (on one PC, if `endpoint_id` names it), and `matching` says how many there are. No bytes. |

## Certificate & key rotation

Certificates and the signing key are generated by `infra/gen-certs/gen-certs.sh` into `infra/certs/`
(gitignored). See [`infra/README.md`](../infra/README.md) for the layout.

- **Agent client cert** — re-issue with `AGENT_ID=<cn> make gen-certs` (reuses the existing CA), copy
  `agent/agent.crt` + `agent/agent.key` to the PC, and remove the old certificate. The backend maps the
  new CN to the endpoint on first contact.
- **Backend server cert** — re-issue with `BACKEND_HOSTS="DNS:localhost,IP:<server-ip>" make gen-certs`
  and restart the backend.
- **Command-signing key** — rotating it (`FORCE=1 make gen-certs` regenerates everything) invalidates
  previously issued commands; distribute the new `command-signing.pub` to the agent before issuing new
  commands. The private key never leaves the management server.
- **CA** — rotating the CA (`FORCE=1`) requires redeploying every certificate; do this only if the CA
  key is believed compromised.

## Database migrations

Schema changes are Alembic migrations under `backend/src/revenant_backend/migrations/`. Apply them with:

```bash
cd backend && REVENANT_DATABASE_URL=postgresql+psycopg://revenant:…@127.0.0.1:5432/revenant alembic upgrade head
```

---

## Incident assistant

`POST /api/v1/assistant/incidents/{id}/explain` and `.../chat` return
`{incident_id, available, answer, reason, model, disclaimer, context}`.

The assistant explains; it cannot act. It has no tools and no function calling (the request to
Ollama never carries a `tools` key), and there is no route under `/assistant/` that mutates
anything. Its `answer` is display text only and never gates a decision, so a prompt injection
hidden in an attacker-chosen file path can change what a human reads but never what the system
does. Attacker-influenced values are fenced in `<untrusted>` tags and stripped of newlines and
control characters before they enter the prompt; that is hygiene on top of the architectural
guarantee, not a substitute for it.

Only incident metadata is sent — never file contents, vault bytes, certificates or keys.

The feature is **off by default** (`REVENANT_LLM_ENABLED`). When it is disabled or Ollama cannot be
reached, both routes still return **200** with `available: false`, a human-readable `reason`, and
the full sanitised `context`, so the incident view keeps working with the audit log as its source
of truth.

`GET /api/v1/incidents` additionally carries `actions_awaiting_approval` per incident. Filter the
dashboard's approvals list on that count rather than on `state`: a `semi_auto` incident reads
`responding` because the attack was stopped, while its `delete` actions are still held.
