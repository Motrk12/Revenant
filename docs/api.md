# Backend API contract

The backend exposes two API surfaces plus a WebSocket. **Agent-facing** routes are authenticated by a
mutual-TLS client certificate; **dashboard-facing** routes use an operator session token. All paths are
under `/api/v1` unless noted.

## Authentication

- **Agent (mTLS).** The backend serves the agent API with an SSL context that requires a client
  certificate signed by the local CA (`ssl.CERT_REQUIRED`). The certificate's common name (CN)
  identifies the endpoint; a connection with no valid client certificate cannot be established, and a
  request whose CN cannot be resolved is rejected with `403`. In local development, when
  `REVENANT_DEV_TRUST_CN_HEADER=true`, the CN may be supplied in an `X-Client-Cert-CN` header instead
  (never enable this in deployment).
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
| GET | `/api/v1/commands` | Fetch this endpoint's pending signed commands (marks them delivered). `?wait=true` long-polls until a command is available or the poll window elapses. |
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
  ]
}
```

Response: `{endpoint_id, accepted_events, detections: [{id, model_kind, verdict, score, technique}]}`.
A non-benign detection at or above the alert threshold also raises an alert.

### Signed commands

A command the backend issues is delivered as:

```json
{"id": 12, "kind": "terminate", "target": "pid:1234", "args": {},
 "signed_payload": "<base64 canonical JSON>", "signature": "<base64 Ed25519>"}
```

The agent **must** verify `signature` against the backend's Ed25519 public key over the exact
`signed_payload` bytes before acting. The signed body is canonical JSON (sorted keys, no whitespace)
with fields `args, endpoint_id, issued_at, kind, nonce, target`; the `nonce` and `issued_at` make each
command unique so a captured command cannot be replayed. Command kinds: `terminate`, `quarantine`,
`isolate`, `delete`, `restore`.

## Dashboard-facing (operator session)

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/endpoints` | All protected endpoints and their status. |
| GET | `/api/v1/alerts` | Recent alerts with detection verdict, score and ATT&CK technique. |
| GET | `/api/v1/incidents` | Incidents, newest first. |
| GET | `/api/v1/incidents/{id}` | One incident with its action timeline and recovery jobs. |
| POST | `/api/v1/incidents/{id}/approve` | Approve an incident's actions that are awaiting approval. |
| POST | `/api/v1/alerts/{id}/restore` | Operator restore: every file the endpoint wrote from 35 s before the alert's detection on goes back to its newest vault version from before then, as signed restore commands. Opens an `operator restore` incident so it is audited and hash-verified; 503 without a vault or signing key. |
| POST | `/api/v1/assistant/incidents/{id}/explain` | Plain-English explanation of an incident from the local model. Text only. |
| POST | `/api/v1/assistant/incidents/{id}/chat` | Follow-up question about an incident. Text only. |
| GET | `/api/v1/mode` | Current response mode (`autonomous` \| `semi_auto` \| `manual`). |
| POST | `/api/v1/mode` | Switch the response mode. |

Response modes are an escalation ladder, decided per action by one rule: **everything reversible
happens immediately, only irreversible destruction waits for a human.** So `autonomous` issues
everything, `manual` holds everything, and `semi_auto` stops the attack and restores files
unattended while holding back only `delete`. The per-action table lives in
`backend/src/revenant_backend/services/policy.py`, which is the single place that decides.
| WS | `/ws/updates` | Live detection/incident updates for the dashboard. |

## Monitoring (operator session, read-only)

Served by `routers/monitor.py` for the console's dashboards, Threat View, Log & Report, Recovery
and System pages. Every route is a `GET`, gated by the operator token, and none of them can issue a
command, change a setting or edit a row.

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/v1/system/status` | Laptop host, platform, uptime, CPU / memory / disk (stdlib only; `null` where a platform offers no reading) and row counts per evidence table. |
| GET | `/api/v1/stats/timeline?minutes=60` | Per-bucket counts of events, threat and benign detections, alerts, actions and commands. 1-minute buckets up to 3 h, then 5-minute; `minutes` 5–1440. |
| GET | `/api/v1/stats/threats` | Top threats grouped by verdict, technique and model (count, max score, last seen, endpoints) and top endpoints. Benign verdicts are counted, never ranked as threats. |
| GET | `/api/v1/policy/table` | The mode × action table **computed by calling `services/policy.py`** for every pair, plus each action's hit count in the audit log. The console never keeps its own copy. |
| GET | `/api/v1/detections?limit&verdict&min_score` | Every model verdict, benign included, newest first. |
| GET | `/api/v1/events?limit&type` | Raw telemetry as reported. Payloads are attacker-influenced text and are rendered as text only. |
| GET | `/api/v1/command-log?limit&status` | The signed command channel with issue / delivery / ack times. **Argument values are withheld** (only their names are listed): a restore carries the file's bytes. |
| GET | `/api/v1/recovery-jobs?limit` | Each recovery run with per-file clean version, hashes and a `verified` flag. |
| GET | `/api/v1/vault/inventory?limit` | Per-file vault metadata from the backend's own record of pushed versions (versions, latest SHA-256, size, first/last backup). No bytes. |

## Certificate & key rotation

Certificates and the signing key are generated by `infra/gen-certs/gen-certs.sh` into `infra/certs/`
(gitignored). See [`infra/README.md`](../infra/README.md) for the layout.

- **Agent client cert** — re-issue with `AGENT_ID=<cn> make gen-certs` (reuses the existing CA), copy
  `agent/agent.crt` + `agent/agent.key` to the PC, and remove the old certificate. The backend maps the
  new CN to the endpoint on first contact.
- **Backend server cert** — re-issue with `BACKEND_HOSTS="DNS:localhost,IP:<laptop-ip>" make gen-certs`
  and restart the backend.
- **Command-signing key** — rotating it (`FORCE=1 make gen-certs` regenerates everything) invalidates
  previously issued commands; distribute the new `command-signing.pub` to the agent before issuing new
  commands. The private key never leaves the laptop.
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
