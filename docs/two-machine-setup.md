# Running Revenant on two real machines

How to take the system off one laptop and run it the way it is designed: a **protected Windows PC**
with the agent, and a **management server** that holds the AI, the backups and the authority to act.

Everything before this ran on one machine over loopback with the development identity header on.
This guide turns that off and uses the real boundary — mutual TLS with a client certificate.

> **Run the PC side inside an offline VM.** With `SandboxMode` off the agent really does terminate
> processes and delete files on the machine it runs on. `CLAUDE.md` requires simulators only, inside
> an isolated VM, and nothing in this guide changes that.

---

## 1 · What goes where

| | **Management server** ("the admin") | **PC** (protected endpoint) |
| --- | --- | --- |
| Runs | PostgreSQL, vault, backend, dashboard, the ONNX models | the .NET agent only |
| Decides | everything — detection, response, recovery | nothing; it reports and obeys |
| Holds | CA key, backend key, **Ed25519 signing key**, vault **backend** token | `agent.pfx`, `ca.crt`, `command-signing.pub`, its own **write-only** vault key |
| Ports it opens | 8443 (agent API, mTLS) · 8100 (vault) · 8000 (dashboard) | none |

The asymmetry is the design. The PC can push a new file version and it can obey a signed command.
It cannot list the backups, read them, delete them, or issue a command — because it never receives
the credentials that would let it.

---

## The easy path: `Revenant.exe` and the agent window

Most of this guide sets the two machines up by hand, which is worth reading once to see what the
pieces are. For an ordinary run there is a shorter way that needs no USB stick and no terminal:

1. On the management server: `.\tasks.ps1 agent-download` once (builds the downloadable agent), then
   double-click `Revenant.exe`. The console is open to your network and the agent listener runs
   on 8443 by default; it prints the management server's address and the operator token. Open the firewall
   for ports 8000, 8443 and 8100 on your LAN (§2.4).
2. On the protected PC: browse to `http://<server-ip>:8000`, click **Download the agent**, extract
   the folder (for example to `C:\Revenant`).
3. On the management server console (signed in as network admin): **System → Endpoints → Enroll an
   endpoint**. It shows a one-time code.
4. On the PC, open `RevenantAgent.exe`. It finds the management server on the network by itself; type the code
   and press **Connect and start protection**. The agent generates its own key pair, the management server
   signs it, and the agent is installed as a Windows service that starts with Windows. The same
   window shows whether the PC is protected, and switches between Simulation and Active mode.

The private key never leaves the PC; only a short-lived code crosses the network.

**Connecting a PC again** keeps its history and its backups. A PC that still has its agent installed
proves with its old key that it is the same one, whatever code it is given. After a fresh Windows, or
when the agent's folder is gone, nothing on the PC can prove that: make the code for the known PC
instead (**Connect again** in the list under System → Endpoints). The old connection works until the
new one is first used, then never again.

**Disconnecting a PC** (same list) makes the server refuse its reports and new versions of its files at
once. Use it for a PC that was sold, stolen or replaced. Nothing stored is deleted, and a new code
connects it again.

**When the management server's address changes** (home routers do this), the agent notices that the server
stopped answering, broadcasts a question on UDP 8444, and follows the answer that carries *its own*
CA's fingerprint, saving the new address. Nothing is trusted because of that answer: the agent
authenticates the server by its certificate (signed by the pinned CA, issued for server use, named
`revenant-backend`) and checks every command's Ed25519 signature, so the backend certificate no
longer needs to list every address the management server is given. A DHCP reservation in the router still
saves the half-minute it takes to notice.

The manual steps below remain the reference, and are what the VM guide
(`docs/single-laptop-vm-guide.md`) uses for the guardrail scenario.

---

## 2 · On the management server

### 2.1 Find the address the PC will dial

```powershell
ipconfig | Select-String "IPv4"
```

Use the LAN address your router gave this machine, e.g. `192.168.1.3`. Everything below assumes it;
substitute your own.

### 2.2 Issue the certificates, naming that address

The agent authenticates the backend by CA, server usage and the name `revenant-backend`, not by
address, so the address list is for other TLS clients (a browser, `curl`); listing the management server's
current address keeps those happy.

```bash
BACKEND_HOSTS="DNS:localhost,IP:127.0.0.1,IP:192.168.1.3" AGENT_ID=agent-pc01 FORCE=1 \
  bash infra/gen-certs/gen-certs.sh
```

`FORCE=1` regenerates the CA too, so **every machine must then be given the new files**. Leave it
off to keep the existing CA and only re-issue the leaf certificates.

This writes into `infra/certs/` (gitignored):

| File | Stays on the management server? | Why |
| --- | --- | --- |
| `ca/ca.key` | **yes, always** | signs certificates; whoever holds it can mint an agent identity |
| `backend/backend.key` | **yes** | the backend's own TLS identity |
| `signing/command-signing.key` | **yes** | signs commands; this key *is* the authority to act |
| `agent/agent.pfx` | copy to the PC | the agent's client certificate and key, bundled for .NET |
| `agent/ca.crt` | copy to the PC | lets the agent verify it is talking to *your* backend |
| `agent/command-signing.pub` | copy to the PC | lets the agent verify commands; public half only |

Copy those three to the PC **on a USB stick, not over the network** — you have no secure channel
until the certificates are in place, which is the thing you are setting up.

### 2.3 Start the services

```powershell
.\tasks.ps1 run-backend      # PostgreSQL + vault + the dashboard's HTTP API
.\tasks.ps1 run-agent-api    # the mutual-TLS listener on 8443 — what the agent connects to
.\tasks.ps1 run-dashboard    # the console
```

`run-agent-api` **refuses to start** if `REVENANT_DEV_TRUST_CN_HEADER` is on, because that setting
lets any caller claim an endpoint identity with a header and would make the certificate pointless.
Make sure your environment has:

```powershell
$env:REVENANT_DEV_TRUST_CN_HEADER = "false"
```

It prints what it is enforcing when it starts:

```
mutual TLS listener on https://0.0.0.0:8443
  server cert : infra\certs\backend\backend.crt
  trusted CA  : infra\certs\ca\ca.crt (only certificates this CA signed are accepted)
  client cert : REQUIRED — a peer without one cannot complete the handshake
```

### 2.4 Open the firewall

Windows will silently drop the agent's connections otherwise, which looks exactly like a hung agent.

```powershell
New-NetFirewallRule -DisplayName "Revenant agent API" -Direction Inbound -LocalPort 8443 -Protocol TCP -Action Allow
New-NetFirewallRule -DisplayName "Revenant vault"     -Direction Inbound -LocalPort 8100 -Protocol TCP -Action Allow
# The console and the agent download, from other machines (Revenant.exe does this by default):
New-NetFirewallRule -DisplayName "Revenant dashboard" -Direction Inbound -LocalPort 8000 -Protocol TCP -Action Allow
# Agents re-finding the management server after its address changes. Not needed when Windows already allows
# python.exe on this network (it asks the first time Python listens):
New-NetFirewallRule -DisplayName "Revenant discovery" -Direction Inbound -LocalPort 8444 -Protocol UDP -Action Allow
```

Scope them to your LAN (`-RemoteAddress 192.168.1.0/24`) rather than leaving them open to anything
the machine can reach.

---

## 2.5 · Option: a VM on this server instead of a second physical machine

A Windows VM in VMware Workstation on the management server is a legitimate way to run this, and it is the
safer one — the agent terminates processes and deletes files for real, and a VM gives you a snapshot
to roll back to.

**Use the host-only adapter.** In the VM's settings, Network Adapter → *Host-only (VMnet1)*, and
remove or disable any NAT/Bridged adapter. Host-only means the VM can reach this server and nothing
else: no internet, no access to the rest of the house network. That is what "offline VM" means here.

It also changes the address the agent dials. On host-only the management server is **not** `192.168.1.3` — that
is the physical LAN, which the VM cannot see. The management server answers on its VMnet1 address:

```powershell
Get-NetIPAddress -AddressFamily IPv4 | Where-Object InterfaceAlias -match 'VMnet|Host-Only'
```

Typically `192.168.188.1` for VMnet1. Issue the certificate for that address (listing several is
fine, so one certificate serves both the VM test now and a real second machine later):

```bash
BACKEND_HOSTS="DNS:localhost,IP:127.0.0.1,IP:192.168.188.1,IP:192.168.1.3" FORCE=1   bash infra/gen-certs/gen-certs.sh
.\tasks.ps1 agent-bundle        # then give it the VMnet1 address
```

**The firewall rules must cover the host-only network.** Windows usually classifies VMnet1 as a
*Public* network, and the default rules are least permissive there — this is the most common reason
the agent sees nothing while everything looks healthy on the management server:

```powershell
New-NetFirewallRule -DisplayName "Revenant agent API (VM)" -Direction Inbound -LocalPort 8443 `
  -Protocol TCP -Action Allow -Profile Any -RemoteAddress 192.168.188.0/24
New-NetFirewallRule -DisplayName "Revenant vault (VM)" -Direction Inbound -LocalPort 8100 `
  -Protocol TCP -Action Allow -Profile Any -RemoteAddress 192.168.188.0/24
```

**Getting the bundle in** without a network: a VMware shared folder, drag-and-drop with VMware Tools
installed, or mount `dist/agent-bundle` as an ISO. Any of these is fine in a lab; the "USB stick, not
the network" rule is about not sending certificates across an untrusted network, and a shared folder
from the host is not one.

**Take a snapshot before the first simulator run**, with the agent installed and connected but
nothing attacked yet. Rolling back is much faster than rebuilding, and you will want to run the
scenario more than once.

**One honest limitation for the report.** A VM on the same laptop is two operating systems with real
network separation and real mutual TLS — the security boundary is genuine. It is *not* two physical
machines on a switch, so the latency figures it produces are still not the real-network numbers. Say
"host-only VM" rather than "two machines" when quoting them, or run the final timing pass against a
second physical PC.

## 3 · On the PC

Put the three copied files in `certs/` beside the agent, then edit `appsettings.json`:

```json
{
  "Agent": {
    "ProtectedFolders": ["C:\\ProtectedData"],
    "BackendUrl": "https://192.168.1.3:8443",
    "VaultUrl":   "https://192.168.1.3:8100",
    "ClientCertPath": "certs/agent.pfx",
    "ClientCertPassword": "",
    "CaCertPath": "certs/ca.crt",
    "CommandPublicKeyPath": "certs/command-signing.pub",
    "VaultToken": "<VAULT_AGENT_TOKEN from the management server's infra/.env>",
    "SandboxMode": false
  }
}
```

Four things to get right:

- **`BackendUrl` must match a name in the certificate.** Use the IP you put in `BACKEND_HOSTS`.
- **`VaultToken` is the `VAULT_AGENT_TOKEN`**, never `VAULT_BACKEND_TOKEN`. The agent token can only
  push. Giving the PC the backend token would let a compromised machine read and destroy its own
  backups — the one thing the vault design exists to prevent. The agent token is only for the start:
  the server sends the PC a key of its own with the answer to its first report, and the agent saves
  that one here.
- **`SandboxMode: false`** makes the agent act for real. Leave it `true` until you are in the VM and
  ready.
- **`ProtectedFolders`** is what gets backed up and restored. Point it at a test folder with files
  you do not mind losing.

Then run it:

```powershell
cd agent\src\Revenant.Agent
dotnet run -c Release
```

---

## 4 · Checks, in order

Work down this list; each one tells you something different.

| # | Check | Expected |
| --- | --- | --- |
| 1 | Management server: `curl.exe https://127.0.0.1:8443/health` with no client certificate | **fails at the handshake** — that is the boundary working |
| 2 | PC: agent log on start | connects, no certificate errors |
| 3 | Management server dashboard → **Status** | the PC appears under *Connected endpoints*, `last seen` ticking |
| 4 | Dashboard → **Status → Security** | *Mutual TLS: enforced* (not "dev header") |
| 5 | PC: change a file in a protected folder | a version appears; **Self-healing** counts it |
| 6 | PC: run a simulator in the VM | a detection appears, an incident opens |
| 7 | Dashboard → **Logs → Audit trail** | the response steps, chain verified |
| 8 | PC: the damaged files | restored, and **hash-verified** in the dashboard |

If check 3 never happens but check 1 passes, the agent is reaching TLS and being refused afterwards —
go to the 403 entry below.

---

## 5 · When it does not work

**`403 no client certificate identity (mutual TLS required)`** — the handshake succeeded but the
backend saw no identity. This is the failure mode the project hit: uvicorn does not implement the
ASGI TLS extension, so the verified certificate never reached the application. `run-agent-api` fixes
it by wrapping uvicorn's protocol
([`security/uvicorn_tls.py`](../backend/src/revenant_backend/security/uvicorn_tls.py)). If you see
this, you are almost certainly running plain `uvicorn revenant_backend.main:app` instead of
`run-agent-api`.

**The agent says the PC was disconnected, or connected again since** — the server knows the certificate
and refuses it on purpose (also `403`). Make a new code for this PC under System → Endpoints. If it was
connected again from another folder, that newer installation is the one to use.

**The agent cannot verify the server** — `BackendUrl` is not in the certificate. Re-run `gen-certs`
with that address in `BACKEND_HOSTS` and redeploy `ca.crt`.

**`Failed to import cert file` / no certificate loaded** — the agent needs `agent.pfx`, a PKCS#12
bundle. The `.crt` and `.key` pair will not load. `gen-certs` produces the `.pfx`; copy that one.

**Connection times out with no log on the management server** — firewall. See 2.4.

**Everything works but nothing is ever restored** — `REVENANT_VAULT_URL` is unset on the management server, so
the backend has no vault client and recovery never starts. The dashboard's **Tools → Diagnostics**
says so directly.

---

## 6 · Known limitations — state these in the report

**The vault is TLS, but not mutual TLS.** Whenever another machine can reach it, the vault serves
HTTPS with the backend's certificate (`revenant_vault.serve` refuses a network address without one),
and the agent pins it to the project CA exactly as it pins the agent API, so file contents and the
write-only key never cross the LAN in the clear once the PC is connected. An agent enrolled before
this saved an `http://` vault address; it upgrades that to `https://` by itself. A push is authorised
by a bearer key, not by a client certificate, but every PC has its own: it adds versions to that PC's
backups only, and it stops working when the PC is disconnected or connected again.

**The shared vault key of earlier versions.** Before 0.3 all PCs had the same key, and with it one PC
could file versions under another PC's id (new versions only; it could never list, read, overwrite or
delete). An updated agent is given a key of its own with the answer to its next report. The shared key
works as long as a connected PC still needs it, and the console names those PCs; it stops working by
itself when the last one is updated or disconnected.

**The dashboard is plain HTTP, not mutual TLS.** Everyone signs in (the operator token for the
network admin, or an endpoint account), but the session cookie and the sign-in itself cross the LAN
unencrypted, and so does the vault key in the answer to an enrollment. With `REVENANT_OPERATOR_TOKEN`
empty there is no sign-in at all, so never expose a backend without one; `Revenant.exe --lan` always sets it.

**Revocation happens on the server, not in the certificate.** Disconnecting a PC, or connecting it
again, makes the server refuse the certificate it had, although that would be valid for 397 days. The
TLS handshake itself still succeeds; every request after it is answered with `403`. The list of refused
PCs is in the database, so a new, empty database forgets it. Re-running `gen-certs` with `FORCE=1`
rotates the CA and invalidates every certificate at once.

**A certificate made by hand counts until it is replaced.** For a PC set up with `gen-certs`, the server
accepts any certificate of its CA with that name. From the first time it is connected with a code, only
the newest one counts.

---

## 7 · What this run is for

Two numbers in [`evaluation.md`](evaluation.md) can only be produced here:

1. **Real latency.** Every timing so far was measured over loopback on one machine, which makes them
   a floor rather than a result. Delivery and acknowledgement will be higher across a switch and
   with the agent's real poll interval.
2. **The Microsoft Defender comparison** (§5 of that document), which needs Defender running on a
   real protected Windows machine.
