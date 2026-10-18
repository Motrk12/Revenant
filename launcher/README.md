# launcher: `Revenant.exe`

A one-click launcher for the **laptop side**. Double-click `Revenant.exe` and it:

1. finds the project folder (and the trained models, the built console and `infra\.env`)
2. applies the database migrations
3. starts the **vault** and the **backend** from the project's own Python environment, with no
   Docker needed
4. waits until both pass their health checks
5. opens **http://localhost:8000** in your browser

Close the window, or press Ctrl+C, and everything stops. The services run inside a Windows job
object, so they die with the launcher even if its window is closed or it crashes. Nothing is left
running in the background, holding ports or the database.

## Build

```powershell
.\tasks.ps1 launcher            # or: make launcher
```

This produces `dist\launcher\Revenant.exe` (about 190 KB; it needs the .NET 8 runtime, which the
SDK installs). The project path is baked in at build time, so you can **copy the exe to your
Desktop** and it still finds the project.

First-time prerequisite: run `.\tasks.ps1 setup` once, which creates `.venv`. If `infra\.env` is
missing, the launcher creates it with fresh random secrets, the same way `setup` does. If the
console isn't built yet, the launcher runs `npm run build` once.

## Options

| Option | Effect |
| --- | --- |
| *(none)* | Start, then open the console |
| `--no-browser` | Start without opening the browser |
| `--lan` | Open the dashboard to your network: other devices browse to `http://<this laptop's IP>:8000` and sign in. The launcher prints the address. Allow TCP 8000 in the firewall for your LAN only. |
| `--with-agent-api` | Also start the mutual-TLS listener on 8443 for the agent, in a VM or on a second PC (needs `gen-certs` first). The vault then listens on all interfaces, so keep the firewall rules scoped to the agent's network (`docs/two-machine-setup.md`, 2.4). |
| `--repo <path>` | Use this project folder |
| `--data <path>` | Keep the database and vault here |
| `--port <n>` | Backend / console port (default 8000) |

Run it a second time while it is already running and it just opens the console. Asking for
`--with-agent-api` while a copy without it is running is refused: close that window first. If port 8000 or
8100 is taken by something else (for example the Docker stack), it says so and stops.

## What it runs, and what it does not

| | Launcher (`Revenant.exe`) | Docker stack (`tasks.ps1 run-backend`) |
| --- | --- | --- |
| Database | SQLite, `%LOCALAPPDATA%\Revenant\revenant.db` | PostgreSQL |
| Vault data | `%LOCALAPPDATA%\Revenant\vault` | Docker volume |
| Logs | `%LOCALAPPDATA%\Revenant\logs\*.log` | `docker compose logs` |
| Binds to | `127.0.0.1` only, unless `--lan` (dashboard) or `--with-agent-api` (vault and 8443) | `127.0.0.1` only |
| Dev identity header | always **off** | your choice (`REVENANT_DEV_TRUST_CN_HEADER`) |
| Sign-in | always: the operator token (`OPERATOR_TOKEN` in `infra\.env`, created if missing and printed at start-up), or an endpoint account | open unless `REVENANT_OPERATOR_TOKEN` is set |
| Reachable from | this laptop; the network too with `--lan` | this laptop |

The two use separate data. Incidents recorded through Docker do not appear in the launcher's
console, and the other way round.

The launcher is a convenience for running and demonstrating the system on one laptop. PostgreSQL
through Docker is still the reference deployment (`CLAUDE.md`). The launcher never runs a
simulator or touches any file outside its data folder.

## Tests

```powershell
cd launcher
dotnet test Revenant.Launcher.sln
```

`launcher\global.json` pins the .NET 8 SDK; the newer .NET 10 SDK no longer runs this test setup
through `dotnet test`.
