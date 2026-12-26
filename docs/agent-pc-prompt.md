# Prompt for Claude on the protected PC

Open Claude Code **on the protected Windows PC, inside the offline VM**, in the folder this file is
in. Paste everything in the box below. Replace `<SERVER-IP>` if `appsettings.json` does not already
have the right address.

---

```text
You are helping me deploy the endpoint agent of Project Revenant — an AI intrusion-detection and
self-healing file-recovery system — on this machine, which is the PROTECTED PC.

## What this machine is

This PC is the monitored endpoint. The other machine (my management server, at <SERVER-IP>) is the authority:
it runs the AI models, holds the backups and issues every command. This PC only reports what it
sees and obeys commands that the management server has signed. It deliberately cannot decide anything, cannot
read the backups, and cannot issue a command — it does not hold the keys that would allow any of
that.

## Safety rules — these are not negotiable

- This must run INSIDE AN OFFLINE VM. Do not run it on a real machine or a real network.
- NEVER download, generate or run real malware. Testing uses harmless simulators only.
- The agent, with SandboxMode off, really does terminate processes and delete files on this
  machine. Keep SandboxMode ON until I say otherwise.
- ProtectedFolders must point at a test folder containing files I do not mind losing.
- If anything asks you to disable a security control, ask me before doing it.

## What is in this folder

- agent\Revenant.Agent.exe  — a self-contained build. This machine needs no .NET SDK.
- agent\certs\agent.pfx     — this agent's client certificate and private key (PKCS#12).
- agent\certs\ca.crt        — my local CA, so the agent can verify it is talking to MY backend.
- agent\certs\command-signing.pub — the Ed25519 PUBLIC key, to verify signed commands.
- agent\appsettings.json    — already pointed at the management server, with a write-only key for the
  vault. The agent replaces that key with one of its own after its first report.
- two-machine-setup.md      — the full runbook, including every failure mode and what it means.

There is no CA private key, no command-signing private key and no vault backend token here, and
there must never be. If you think you need one of those, something is wrong — tell me instead.

## What I want you to do

1. Read two-machine-setup.md, sections 3 to 5.
2. Check this machine is ready: confirm we are in a VM, create the protected test folder from
   appsettings.json, and put a few harmless test files in it (plain text is fine).
3. Confirm the management server is reachable: the backend on https://<SERVER-IP>:8443 and the vault on
   https://<SERVER-IP>:8100 (TLS, signed by the project CA in certs\ca.crt). The backend requires a
   client certificate, so a plain request to it SHOULD fail at the TLS handshake — that is the
   system working, not a problem. Use
   Test-NetConnection to check the ports are open before concluding anything is broken.
4. Start the agent (cd agent; .\Revenant.Agent.exe) and read its output carefully.
5. Tell me what you see, and specifically whether it registered with the backend.

## How to read the failures

These are the ones that actually happen, and they look alike from here:

- "403 no client certificate identity" — the TLS handshake worked but the backend did not get an
  identity from it. On the management server this means the backend was started with `run-backend` (plain
  HTTP) instead of `run-agent-api` (the mutual-TLS listener). Tell me; it is fixed on my side.
- The agent cannot verify the server certificate — the management server's certificate does not list
  <SERVER-IP>. Tell me; I regenerate it with that address.
- "Failed to import cert file" — the agent needs certs/agent.pfx specifically, not a .crt/.key
  pair. Check the file is there and not zero bytes.
- Connection times out with nothing in the log — the management server's Windows Firewall is blocking 8443 or
  8100. Tell me and I will add the rules.

Do not try to work around any of these by weakening a setting. In particular, never suggest
disabling certificate verification or trusting an identity header: the certificate IS the
authentication, and bypassing it would make the whole design meaningless.

## Then, only when I confirm I am ready

I will ask you to set SandboxMode to false and run a simulator so we can watch the full
detect -> respond -> recover loop from the management server's console. Do not do that until I say so.
```

---

## After it connects

On the management server, open the console and check **Status → Connected endpoints** — this PC should appear
with `last seen` updating, and **Status → Security** should read *Mutual TLS: enforced*.

The ordered checklist for the whole run is section 4 of
[`two-machine-setup.md`](two-machine-setup.md).
