# agent

Windows endpoint agent (C# / .NET 8 worker service, `net8.0-windows`) that runs on the **protected
PC**. It observes and obeys; it never decides.

- **File monitoring** of configured protected folders (FileSystemWatcher, recursive), with SHA-256
  and normalised write entropy, and behavioural features per window
  (`Monitoring/FeatureExtractor.cs`).
- **Pre-change versioning** — pushes the current bytes of a changed file to the vault
  (`Communication/VaultClient.cs`). **Write-only**: the client has no list/read/delete method.
- **Process monitoring** (WMI) recording image, parent and command line, feeding the
  recovery-inhibit detection (`vssadmin`/`wbadmin`/`wmic shadowcopy` — MITRE T1490).
- **Event streaming** to the backend over mutual TLS (`Communication/BackendClient.cs`), buffered to a
  disk spool while the backend is unreachable and resent.
- **Signed-command execution** — terminate / quarantine / isolate / delete / restore — only after the
  backend's Ed25519 signature verifies (`Security/SignedCommandVerifier.cs`,
  `Execution/CommandExecutor.cs`). `SandboxMode` turns every action into a dry-run.

Schema and config: [`docs/agent.md`](../docs/agent.md).

**Status: Prompt 1 implemented.** The service monitors, versions, streams and executes signed
commands. Unit tests cover the feature extractor and the signed-command verifier (accept valid,
reject tampered, reject wrong key).

```powershell
dotnet build agent
dotnet test agent     # 12 tests: feature extraction + signed-command verification
dotnet run --project agent/src/Revenant.Agent   # console mode; runs as a Windows service when installed
```

Deploy on the protected PC with `SandboxMode` off and the `certs/` populated from `infra/gen-certs`
(agent.pfx, ca.crt, command-signing.pub) plus the vault write-only token.

**Full deployment runbook: [`docs/two-machine-setup.md`](../docs/two-machine-setup.md)** — issuing
certificates that name the laptop's LAN address, what must never leave the laptop, firewall rules,
an ordered checklist, and the failure modes with what each one means. The backend side is started
with `make run-agent-api` (the mutual-TLS listener on 8443); plain `run-backend` serves HTTP and the
agent cannot authenticate against it.
