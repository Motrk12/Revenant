# Running and testing Revenant yourself: one laptop + a VMware VM

A step-by-step guide to running the whole system on your own, with no second computer. **Your
laptop is the management server** (backend, database, vault, AI models, console). **A Windows VM in
VMware Workstation on the same laptop is the protected PC** (the agent).

There are two parts. Do them in order:

- **Part A: the management server on its own.** No VM. It proves the backend, models, guardrails and console
  work. This takes about 20 minutes.
- **Part B: the VM as the protected PC.** It proves the real security boundaries: mutual TLS, the
  agent's certificate, and the write-only vault. This takes about an hour the first time.

> **Safety rule (CLAUDE.md).** Only the project's own harmless simulators are ever used, guarded by
> `SANDBOX=1` and confined to their sandbox folder. Anything that damages files runs **inside the
> offline VM only**, never on the management server itself. No real malware, ever.

---

## 0 · What works today

Read this first, so you know what success looks like.

| What you can test | Where | Status |
| --- | --- | --- |
| All automated tests (backend, vault, ML, simulators, agent, console) | management server | ✅ works |
| The operator console: every page, with real data | management server | ✅ works |
| The guardrails: lsass.exe spared, command burst capped at 25 | management server | ✅ works (no files touched) |
| The VM agent connects over **mutual TLS** and appears in the console | VM → management server | ✅ works |
| A connection **without** the agent certificate is refused | VM → management server | ✅ works |
| The vault is **write-only** for the PC: push succeeds; list, read and delete refused | VM → management server | ✅ works |
| Live detection of activity *on the VM* reaching the console | VM → management server | ⚠️ works, with limits: see §5.1 |

The last row works but is weaker than the measured end-to-end scenario, because the behaviour
model learned from whole-disk traces and the agent watches one folder. Quote the full
detect → stop → restore loop from `docs/evaluation.md`, and §5.1 for what the live agent does.

---

## 1 · One-time setup on the management server

**Install:** Python 3.11, Node.js 20+, the .NET 8 SDK, Docker Desktop, Git for Windows (it provides
Git Bash), and VMware Workstation.

Then, in PowerShell from the project folder (`D:\Software Project`):

```powershell
.\tasks.ps1 setup
```

This creates `infra\.env` with fresh random secrets (the database password and the two vault
tokens). It also builds the Python environment, installs the console and restores the agent.

If PowerShell refuses to run scripts:

```powershell
powershell -ExecutionPolicy Bypass -File .\tasks.ps1 setup
```

**Check the trained models are there.** You should see three folders, `behaviour`, `network` and
`static`:

```powershell
Get-ChildItem ml\artifacts
```

**Build the console**, so the backend can serve it at http://localhost:8000:

```powershell
cd dashboard; npm run build; cd ..
```

### Quickest way to just open the console: `Revenant.exe`

```powershell
.\tasks.ps1 launcher     # builds dist\launcher\Revenant.exe (copy it to your Desktop if you like)
```

Double-click **Revenant.exe**. It starts the vault and the backend natively (no Docker), then opens
http://localhost:8000. Close its window and everything stops. It keeps its own SQLite database in
`%LOCALAPPDATA%\Revenant`, separate from the Docker stack's. Details are in `launcher/README.md`.
Part A below uses the Docker stack instead, because the guardrail scenario needs the development
header, which the launcher never turns on.

---

## 2 · Part A: the management server on its own

### A1 · Run the automated tests

```powershell
.\tasks.ps1 test
```

This runs lint, then every Python suite, the .NET agent tests, the console tests and a console
build. Everything should pass. If the agent tests fail because no .NET SDK is installed, run them in
a container instead:

```powershell
docker run --rm -v "${PWD}:/src" -w /src/agent mcr.microsoft.com/dotnet/sdk:8.0 dotnet test -p:EnableWindowsTargeting=true
```

### A2 · Start the stack with the development header on

In Part A the scenario script stands in for the agent, so it needs the development identity header.
That header is only safe on `127.0.0.1`. Part B turns it off again.

Start Docker Desktop first, then:

```powershell
$env:REVENANT_DEV_TRUST_CN_HEADER = "1"
.\tasks.ps1 run-backend
```

Leave that window running. It starts PostgreSQL, the vault and the backend. Open
**http://localhost:8000** in your browser and you should see the console.

The console will show **Mutual TLS: NOT enforced (dev header)**. That is correct for Part A, and it
is the console telling the truth.

### A3 · Run the guardrail scenario

In a **second** PowerShell window:

```powershell
.\tasks.ps1 e2e-guardrails
```

This sends harmless JSON events only. No process is inspected or run, and no file is touched. It
checks two things:

1. **A near-certain detection naming `lsass.exe`.** The system must refuse to terminate it.
2. **A burst of detections asking for 40 commands.** The rate limit must cap it at exactly **25**.

It prints PASS or FAIL for each.

### A4 · Check what you just did in the console

Open these pages, in this order:

| Page | What you should see |
| --- | --- |
| **Dashboard → Status** | Gauges moving every 5 s, all three models loaded, the topology diagram, incidents |
| **Dashboard → Security** | *Guardrail blocks* > 0, the **Guardrails** widget showing one critical process spared and the rate-limited count, response latency |
| **Threat View → Top threats** | The detection; click it and the drawer lists every matching detection |
| **Policy & Objects → Policy table** | Six rules, the current mode highlighted, *Hits* counting real audit entries |
| **Log & Report → Audit trail** | A `skip_terminate_critical` row for `lsass.exe`, and *chain verified* |
| **Log & Report → Command log** | Exactly 25 commands from the burst, each acknowledged |
| **Policy & Objects → Response policy** | Click *Semi-automatic*, and a yellow **Apply / Revert** bar appears; nothing changes until you press Apply |

Also try:
- the **Search menu** box in the top bar: type `vault` and press Enter
- the **bell**, which shows serious alerts and anything waiting for approval
- **☰**, which collapses the menu to icons

### A5 · Stop

Press Ctrl+C in the `run-backend` window, then:

```powershell
docker compose -f infra/docker-compose.yml down
```

> **Do not** add `-v` unless you want to wipe the database and the vault. `-v` deletes the evidence
> (incidents, the audit chain and the backed-up file versions).

---

## 3 · Part B: the VM as the protected PC

### B1 · Prepare the VM

1. Create a **Windows 10 or 11** VM in VMware Workstation and install VMware Tools.
2. **VM → Settings → Network Adapter → Host-only (VMnet1)**, and remove any NAT or Bridged adapter.
   Host-only means the VM can reach your management server and nothing else: no internet, no home network. That
   is what "offline VM" means here.
3. Inside the VM, create the folder the agent will protect, with a few test files you don't mind
   losing:

   ```powershell
   New-Item -ItemType Directory C:\ProtectedData
   1..5 | ForEach-Object { "test document $_" | Set-Content "C:\ProtectedData\doc$_.txt" }
   ```

### B2 · Find the management server's host-only address

On the **management server**:

```powershell
Get-NetIPAddress -AddressFamily IPv4 | Where-Object InterfaceAlias -match 'VMnet1|Host-Only'
```

It is usually `192.168.188.1`. The rest of this guide uses that address, so substitute your own if
it differs. **Check it from the VM** before going further:

```powershell
Test-NetConnection 192.168.188.1 -Port 8443    # run this again after B5; it must say TcpTestSucceeded : True
```

### B3 · Issue certificates that name that address

The agent refuses a backend whose certificate does not name the address it dialled. In **Git Bash**
on the management server:

```bash
BACKEND_HOSTS="DNS:localhost,IP:127.0.0.1,IP:192.168.188.1" AGENT_ID=agent-pc01 FORCE=1 bash infra/gen-certs/gen-certs.sh
```

`FORCE=1` makes a brand-new CA. That's fine now, but every older agent bundle stops working, so you
build a new one in B6.

### B4 · Open the management server's firewall to the host-only network only

In PowerShell **as Administrator**:

```powershell
New-NetFirewallRule -DisplayName "Revenant agent API (VM)" -Direction Inbound -LocalPort 8443 -Protocol TCP -Action Allow -Profile Any -RemoteAddress 192.168.188.0/24
New-NetFirewallRule -DisplayName "Revenant vault (VM)" -Direction Inbound -LocalPort 8100 -Protocol TCP -Action Allow -Profile Any -RemoteAddress 192.168.188.0/24
```

Windows usually treats VMnet1 as a *Public* network. A rule that only covers *Private* is the most
common reason the agent sees nothing.

### B5 · Start the stack with the header OFF, and the mutual-TLS listener

**Window 1: the stack.** The dev header is off, and the vault is also published on the host-only
address so the VM can push versions (`infra/docker-compose.vm.yml`):

```powershell
$env:REVENANT_DEV_TRUST_CN_HEADER = "0"
$env:VM_HOST_IP = "192.168.188.1"
docker compose -f infra/docker-compose.yml -f infra/docker-compose.vm.yml up --build
```

**Window 2: the mutual-TLS listener** the agent connects to, on port 8443. It runs natively and
reads its settings from these variables:

```powershell
$cfg = Get-Content infra\.env | Where-Object { $_ -match '^[A-Z_]+=' } | ConvertFrom-StringData
$env:REVENANT_DATABASE_URL = "postgresql+psycopg://revenant:$($cfg.POSTGRES_PASSWORD)@127.0.0.1:5432/revenant"
$env:REVENANT_VAULT_URL = "https://127.0.0.1:8100"   # the vault serves TLS (docker-compose.vm.yml)
$env:REVENANT_VAULT_BACKEND_TOKEN = $cfg.VAULT_BACKEND_TOKEN
$env:REVENANT_DEV_TRUST_CN_HEADER = "false"
.\tasks.ps1 run-agent-api
```

It must print `client cert : REQUIRED`. It **refuses to start** if the dev header is on, which is
deliberate.

Open **http://localhost:8000**. **System → Status** must now say **Mutual TLS: enforced**.

### B6 · Build the agent bundle and copy it into the VM

On the management server:

```powershell
.\tasks.ps1 agent-bundle        # when asked for the IP, type 192.168.188.1
```

This produces `dist\agent-bundle\`, which contains:
- a self-contained agent (the VM needs no .NET installed)
- the **three** certificate files the PC is allowed to have (`agent.pfx`, `ca.crt`,
  `command-signing.pub`)
- an `appsettings.json` pointed at the management server, with **SandboxMode ON**

It deliberately does **not** contain the CA key, the command-signing private key or the vault's
backend token.

Copy `dist\agent-bundle` into the VM using a VMware shared folder (**VM → Settings → Options →
Shared Folders**) or drag-and-drop. Put it at `C:\revenant-agent`.

### B7 · Start the agent in the VM, then take a snapshot

Inside the VM, in PowerShell:

```powershell
cd C:\revenant-agent\agent
.\Revenant.Agent.exe
```

It logs `Revenant agent starting (sandbox=True); watching 1 folder(s)`. With SandboxMode on, it logs
commands but performs none of them.

**Take a VM snapshot now** (connected, nothing tested yet). Reverting it is the quickest way to
start over.

### B8 · Test the security boundaries

**1. The agent appears, over real mutual TLS.** In the console, **Dashboard → Status → Endpoints**
lists the VM, named after its certificate. The topology widget shows the PC ↔ management server link with
*mTLS enforced*.

**2. A connection without the certificate is refused at the handshake.** In the VM:

```powershell
curl.exe -k https://192.168.188.1:8443/health
```

Expected: a TLS or handshake **error**, not a reply. A peer without a certificate signed by your CA
cannot even start a conversation.

**3. The vault is write-only for the PC.** This is the core idea of the project, and you can prove
it by hand. In the VM:

The vault speaks TLS, checked against the CA the agent bundle carries (`curl.exe` is used because it
can be pointed at that CA; `--ssl-no-revoke` because a local CA publishes no revocation list):

```powershell
$vault = "https://192.168.188.1:8100"
$ca = "C:\revenant-agent\agent\certs\ca.crt"
$token = (Get-Content C:\revenant-agent\agent\appsettings.json -Raw | ConvertFrom-Json).Agent.VaultToken
$id = (Get-Content C:\revenant-agent\agent\status.json -Raw | ConvertFrom-Json).endpoint_id   # this PC's number on the server
$bytes = [Text.Encoding]::UTF8.GetBytes("vault write-only test")
$sha = -join ([Security.Cryptography.SHA256]::Create().ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') })
[IO.File]::WriteAllBytes("$env:TEMP\vault-test.txt", $bytes)
$auth = "Authorization: Bearer $token"

# PUSH: allowed. Prints the new version as JSON.
curl.exe -s --ssl-no-revoke --cacert $ca -H $auth -H "Content-Type: application/octet-stream" --data-binary "@$env:TEMP\vault-test.txt" "$vault/v1/versions/stream?endpoint_id=$id&path=C%3A%2FProtectedData%2Fvault-test.txt&sha256=$sha"

# The same for another PC: must print 401. The key is good for this PC's backups only.
curl.exe -s -o NUL -w "%{http_code}`n" --ssl-no-revoke --cacert $ca -H $auth -H "Content-Type: application/octet-stream" --data-binary "@$env:TEMP\vault-test.txt" "$vault/v1/versions/stream?endpoint_id=$($id + 1)&path=C%3A%2FProtectedData%2Fvault-test.txt&sha256=$sha"

# LIST, READ, DELETE: each must print 403.
curl.exe -s -o NUL -w "%{http_code}`n" --ssl-no-revoke --cacert $ca -H $auth "$vault/v1/versions?endpoint_id=$id&path=C%3A%2FProtectedData%2Fvault-test.txt"
curl.exe -s -o NUL -w "%{http_code}`n" --ssl-no-revoke --cacert $ca -H $auth "$vault/v1/versions/1/content"
curl.exe -s -o NUL -w "%{http_code}`n" --ssl-no-revoke --cacert $ca -H $auth -X DELETE "$vault/v1/versions/1"

# And plain HTTP gets no answer at all (curl exits non-zero).
curl.exe -s -m 5 http://192.168.188.1:8100/health; "exit code $LASTEXITCODE"
```

One **401**, three **403**s and a failed plain-HTTP request are the pass. Ransomware running on the PC
holds exactly this key, and it can add versions but can never see, read or destroy the backups; nobody
watching the host-only network sees the file contents or the token.

### B9 · Stop

- **VM:** press Ctrl+C in the agent window, or revert to the snapshot.
- **Management server:** press Ctrl+C in both windows, then run
  `docker compose -f infra/docker-compose.yml -f infra/docker-compose.vm.yml down`.

---

## 4 · Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `run-agent-api` refuses to start | The dev header is on in that window. Set `$env:REVENANT_DEV_TRUST_CN_HEADER = "false"`. |
| Agent log: the server certificate cannot be verified | The certificate doesn't name `192.168.188.1`. Redo B3, then rebuild and recopy the bundle (B6). |
| `Test-NetConnection … 8443` fails from the VM | The firewall (B4) or the VM isn't on Host-only. Also confirm window 2 is running. |
| The vault push times out from the VM | The stack wasn't started with `docker-compose.vm.yml` (B5), or the 8100 firewall rule is missing. |
| The vault container exits: `refusing to serve file contents over plain HTTP` | Its certificate is missing: run `gen-certs` (B3) before `up`. |
| The backend logs a certificate error reaching `https://vault:8100` | The certificate predates `DNS:vault`. Re-run `gen-certs` (it keeps the CA, so the agent bundle stays valid) and restart the stack. |
| The console says *Mutual TLS: NOT enforced* in Part B | Window 1 still has the dev header on. Stop it and restart with `REVENANT_DEV_TRUST_CN_HEADER = "0"`. |
| The console keeps returning to the sign-in screen | The session ended: the backend restarted, or 12 hours passed. Sign in again with the operator token (`OPERATOR_TOKEN` in `infra\.env`). |
| `dist\agent-bundle` is missing files | Run `gen-certs` (B3) before `agent-bundle`. |

---

## 5 · Known limitations: state these honestly

### 5.1 What the live agent's detections can and cannot do

The agent sends the model the 30 × 4 sequence it was trained on, built the way the RanSAP features
were (4 KB blocks, per-block entropy). It does not send anything while the folder is nearly idle, so
an endpoint only appears under **Top endpoints** once something writes to it in volume.

Measured with the simulator's write pattern (`docs/evaluation.md`, "The behaviour model on agent
data"):
- a run under about 30 files, or one that is over within a few seconds, is too short for the model;
  the server's encryption rule (docs/api.md) catches it once five known files turned random-looking;
- with small test files (2–8 KB) the simulator scores 0.75–0.80: an **alert**, below the 0.85
  response threshold; here too the encryption rule is what makes the system respond;
- with 40 KB test files it scores 0.85–0.94 and the system **responds**;
- heavy legitimate writing into the protected folder (copying photos, downloading, build output)
  also scores 0.86–0.92. Keep the protected folder for test files only, and make the test files
  before the agent has been running for a while: a file that was never backed up cannot be restored.

Until then, quote the detect → stop → restore loop from `docs/evaluation.md`. That is the measured
end-to-end scenario: median 0.476 s, 80/80 files verified.

### 5.2 The response mode (fixed)

In Part B two backend processes share one database: the console's on port 8000 and the mutual-TLS
listener on 8443. The response mode used to live in each process's memory, so switching it in the
console did not change how the 8443 listener responded. It is now stored in the database: a switch
applies to both at once and survives a restart.

### 5.3 Everything else

These are already documented in `docs/two-machine-setup.md` §6 and `docs/evaluation.md`:
- The vault speaks TLS but not mutual TLS: a push is authorised by the PC's own write-only key, not by
  the agent's certificate.
- The console's API uses sign-in sessions over plain HTTP, not mutual TLS.
- A disconnected PC is refused by the server's database, not by a revocation list: the TLS handshake
  still succeeds, and every request after it is answered with 403.
- Timings measured on one laptop are a lower bound, not real-network numbers.
- One endpoint only.

---

## 6 · What to show an examiner, in five minutes

1. **Part A3 → A4:** the guardrail run, then the Audit trail row `skip_terminate_critical · lsass.exe`
   and the Command log capped at 25.
2. **Part B8.1:** the VM in the console with *Mutual TLS: enforced*.
3. **Part B8.2:** a connection without the certificate refused at the handshake.
4. **Part B8.3:** the three 403s. The PC can write its backups but never read or delete them.
5. **Policy table:** one rule decides every response, computed from the backend's own policy code.
