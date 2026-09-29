# agent

Windows endpoint agent (C# / .NET 8 worker service, `net8.0-windows`) that runs on the **protected
PC**. It observes and obeys; it never decides.

Planned (Prompt 1):

- **File monitoring** of configured protected folders (FileSystemWatcher, de-bounced), SHA-256 and
  behavioural features (write/rename/delete rates, distinct extensions, write entropy,
  recovery-inhibit commands such as `vssadmin` / `wbadmin`).
- **Pre-change versioning** — pushes the current bytes of a protected file to the vault before it is
  modified or deleted. Write-only: the agent can never list, read or delete vault versions.
- **Process monitoring** (WMI/ETW) and lightweight **flow stats**.
- **Event streaming** to the backend over mutual TLS, buffered to disk while the backend is
  unreachable.
- **Signed-command execution** — terminate, quarantine, isolate, delete, restore — only after
  verifying the backend's Ed25519 signature; every command is acknowledged with its result.

**Status: skeleton.** The service starts, logs, and does nothing else.

```powershell
dotnet build agent
dotnet run --project agent/src/Revenant.Agent   # console mode; runs as a Windows service when installed
```
