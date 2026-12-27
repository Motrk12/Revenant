# launcher: `Revenant.exe`

A one-click launcher for the **management server side**. Double-click `Revenant.exe` and it:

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
| *(none)* | Start, then open the console. The console is open to your network (other devices browse to `http://<this server's IP>:8000`; the launcher prints the address) and the mutual-TLS listener for agents runs on 8443, with LAN discovery on UDP 8444 so agents re-find this server when its address changes (needs `gen-certs` first). Allow TCP 8000, 8100 and 8443 in the firewall for your LAN only (`docs/two-machine-setup.md`, 2.4). |
| `--local-only` | Keep everything on `127.0.0.1`: no console on the network, no agent listener |
| `--no-browser` | Start without opening the browser |
| `--respond-threshold 0.75` | Respond automatically from this score (default 0.85). `RESPOND_THRESHOLD=0.75` in `infra\.env` sets it for every start, so a double-click keeps it |
| `--lan`, `--with-agent-api` | Accepted for older shortcuts; both are on by default now |
| `--repo <path>` | Use this project folder |
| `--move-data <path>` | Move the database, the vault and the logs to this new folder and use it from then on (see below) |
| `--data <path>` | Use this data folder, for this start only |
| `--port <n>` | Backend / console port (default 8000) |

Run it a second time while it is already running and it just opens the console. Asking for
`--with-agent-api` while a copy without it is running is refused: close that window first. If port 8000 or
8100 is taken by something else (for example the Docker stack), it says so and stops.

## The data folder

Everything Revenant keeps is in one folder, `%LOCALAPPDATA%\Revenant` unless you choose another. The
vault grows with every version of every protected file, and stops taking new ones when its disk has less
than 1 GB free. To move it to a larger disk, close Revenant and run:

```powershell
.\dist\launcher\Revenant.exe --move-data D:\Revenant
```

It copies the folder, reads every file back and compares it, writes `DATA_DIR=D:\Revenant` into
`infra\.env`, and then deletes the old folder (`--keep-old` keeps it). If anything goes wrong before that,
nothing has changed. Only you, administrators and Windows can open the new folder.

When the folder in `DATA_DIR` is missing, for example because its disk is not connected, Revenant does not
start: beginning with an empty folder would look as if every backup were gone.

Another drive letter is not always another disk. A second partition gives room, but a broken disk takes
both; that needs a second copy on another device.

## Show it on Discord

While Revenant runs, your Discord profile can show it the way it shows a game. This is off until you set
it up:

1. Open <https://discord.com/developers/applications>, choose **New Application** and give it the name
   that your profile should show, for example `Revenant Management Server`. Its icon can be
   `docs/brand/revenant-discord-icon.png`.
2. Copy the **Application ID** from its **General Information** page. It is a number and no secret.
3. Add this line to `infra\.env` with your number, and start Revenant again:

   ```
   DISCORD_APP_ID=123456789012345678
   ```

Discord has to run on the same computer, as the program and not in a browser. It shows the name of the
application, the line "Intrusion detection and file recovery" and how long Revenant has been running.
Nothing about your PCs, addresses or incidents is passed on. Whether other people see it is decided in
Discord, in the activity settings. Delete the line to switch it off.

## What it runs, and what it does not

| | Launcher (`Revenant.exe`) | Docker stack (`tasks.ps1 run-backend`) |
| --- | --- | --- |
| Database | SQLite, `revenant.db` in the data folder | PostgreSQL |
| Vault data | `vault` in the data folder | Docker volume |
| Logs | `logs\*.log` in the data folder | `docker compose logs` |
| Binds to | all interfaces (console 8000, vault 8100, agent API 8443), or `127.0.0.1` only with `--local-only` | `127.0.0.1` only |
| Dev identity header | always **off** | your choice (`REVENANT_DEV_TRUST_CN_HEADER`) |
| Sign-in | always: the operator token (`OPERATOR_TOKEN` in `infra\.env`, created if missing and printed at start-up), or an endpoint account | open unless `REVENANT_OPERATOR_TOKEN` is set |
| Reachable from | the network (this server only with `--local-only`) | this server |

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
