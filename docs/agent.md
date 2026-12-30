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
| `VaultToken` | this PC's **write-only** key for the vault; the agent saves a new one here when the server sends it |
| `BatchIntervalSeconds` | event flush cadence |
| `SpoolDirectory`, `SpoolLimitMegabytes` | where reports wait for a server that cannot be reached, and how much room they may take (200 MB). Beyond that the oldest lose what the PC was doing then, never which files were backed up. A report the server refuses is set aside in `spool\refused`. |
| `SandboxMode` | when true, commands are logged but not performed (safe dry-run) |

## Events (agent → backend, `POST /api/v1/events`)

A batch carries `hostname`, `os_version`, `agent_version`, an `events` array and a `features` array,
and when there is something to say `found` and `backup` (see *Backups* below and `docs/api.md`).

| Event `type` | `payload` |
| --- | --- |
| `file` | `{ path, kind }` where kind ∈ created/modified/renamed/deleted; a rename also has `old_path` |
| `file_version` | `{ path, sha256, size_bytes, high_entropy_ratio, format }` — metadata for a version pushed to the vault: the share of its 4 KB blocks that look random, and the file format its first bytes show (`zip`, `pdf`, `jpeg`, …; empty when they match none). After a rename also `previous_path` |
| `process` | `{ image, pid, parent_pid, command_line }` |

Feature samples: `{ "kind": "behaviour", "values": [[...], ...] }`: the last 30 one-second windows,
oldest first, each `[write_ops_log, write_bytes_log, mean_write_entropy, high_entropy_write_ratio]`,
computed as `ml/src/revenant_ml/datasets/ransap.py` computes them from RanSAP (per
`BehaviourSequence`). A write operation in RanSAP is one 4 KB block, so a file write counts as its
number of 4 KB blocks, bytes written are blocks × 4096, and entropy is normalised Shannon entropy (0–1)
of each block. Identical content reported twice for a path within 2 s is counted once.

**Renames.** Ransomware rewrites a file and renames it at once, often before the agent can read it.
When a file appears under a new name, the agent therefore reads it there: the content is backed up
under the new name, and if it was written in the last 30 seconds and not read before, it counts as a
write in the sequence above.

**Suspect process.** Every batch carries `suspect`: the process that wrote the most beyond its usual
rate since the files in the sequence began to change, or `null` when nobody can be named. If no
process stands out that way, the total written counts instead, because an attacker may have been
encrypting other folders at the same pace before. A process is named only if it wrote at least half
of the bytes that landed in the folder and at least 1.5 times as much as the next one; otherwise the
next cycle decides with more evidence. A process that has exited since still counts, with what it was
last seen to have written, so the blame does not fall on whoever is still running. Never named are the agent itself, Windows' system process,
and the management server when it runs on the same PC (`LocalServer`).

The sequence is sent every batch while the last 30 seconds are active enough, and not at all below
a mean `write_ops_log` of 1.0: the model learned from whole-disk traces and scores nearly idle
sequences arbitrarily. See `docs/evaluation.md`, "The behaviour model on agent data".

**Network flows.** With `CaptureNetwork` on (it needs administrator rights) the agent also sends one
`{ "kind": "network", "values": [83 numbers], "source_ip": ... }` for each finished conversation of
this PC, measured as CICFlowMeter does it (`FlowFeatureExtractor`). `source_ip` is the other end if it
began the conversation, `null` if this PC did, and `127.0.0.1` if this PC did with its own address on the
network (from 0.3.2). A flow is finished when the connection closes, after
15 seconds of silence, or after two minutes. An established connection this PC opened may be silent for
the whole two minutes; for one that came from outside the 15 seconds stay, so an attack is not
reported later. For an hour the agent remembers who began a conversation, so what still comes of it is
counted to the same side.

Not reported, because to the network model each of these looks like one probe of a port scan
(`docs/evaluation.md`, "What it takes to act on a verdict"):

- packets for every device on the network: multicast and broadcast;
- what follows the end of a connection, such as its last acknowledgement;
- the rest of a connection this PC opened, when its beginning was not seen or was reported before.

The rest of a connection to one of this PC's own services is reported: a flood can be made of such
packets, and the server recognises one by their number.

**Attacks started on the PC itself.** One aimed at the PC's own address (`192.168.1.4` on `192.168.1.4`) is
seen, and a flood or a scan of a hundred connections in five seconds raises an alert. It is never answered:
there is no address to block. One aimed at `localhost` or `127.0.0.1` stays inside Windows and is not seen,
because the sensor listens on the network addresses only.

**What Windows Firewall hides.** It also decides what a program sees that only watches packets. Without a
rule for the agent, the sensor gets everything the PC sends and no TCP packet it receives, so a port scan
or a flood from another device goes unseen. While the sensor runs there is therefore a rule named
`RevenantSensor`, which lets `Revenant.Agent.exe` receive. It is for that program only. The agent listens
on no TCP port, and over UDP it only asks where the server is and checks each answer
against its own certificate, so the rule makes nothing else on the PC reachable. Block rules win over it: a
blocked attacker stays blocked and an isolated PC isolated. The rule is taken out when the agent stops or
network monitoring is turned off.

The agent checks that it works (`IncomingCheck.cs`). After twenty connections of the PC's own that were
answered, though no answer was seen, it adds the rule again and says so in its log. If that does not help,
for example because an antivirus has a firewall of its own, the Revenant Agent window says that network
attacks go unseen.

## Backups

**Changed files.** The watcher hands every created, changed or renamed file to four workers, which
push its content to the vault and report a `file_version` event once the vault has it. A push that
fails is tried again until it works; a file that changes several times meanwhile is pushed once, as it
is then.

**Files that were already there.** When the agent starts, and every six hours after that, it goes
through the protected folders and compares each file's size and date with its own list of what is
stored (`stored-files.jsonl`, next to the program; the agent cannot ask the vault). What is missing is
copied one file at a time, the most recently used first and files over 50 MB last, and only while no
changed file is waiting. That covers the files from before protection began and those that changed
while the agent was not running. They are reported in `found`, not as events, because nothing has
happened to them: the encryption rule does not count them.

Not copied: temporary Office files (`~$…`), files that are both hidden and system, the recycle bin,
the agent's own folder, the data folder of a server on the same PC (the server names it in its answers;
kept as `ServerDataFolder`), and what lies behind links and junctions. Files that exist only in the cloud
(OneDrive placeholders) are counted and shown, but not downloaded. A file changed in the last minute is
left to the watcher and looked at again a minute later.

**Waiting.** The first backup stops before the vault's disk is full: it needs twice the free space
that the backup of a changed file needs, so the room that is left goes to files in use. While the vault
is away or full, the agent waits and says so in `backup`, which the console and the Revenant Agent
window show.

**A new server or vault.** The answer to every report names the database and the vault the backups are
in (`backup_set`). When that name changes, the earlier backups are gone and the agent copies everything
again. A PC on which nothing happens reports once a minute, so this does not go unnoticed.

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
| `terminate` | `pid:<n>` | kill the process (and its tree); refused for the management server's own processes, and the processes above them, when the server runs on this PC |
| `quarantine` | file path | move the file to the quarantine folder; refused for installed software (Windows, Program Files), for interpreters such as `python.exe` or `powershell.exe` (a script attacker is stopped, and the interpreter stays), for the management server's own programs and for Revenant's own files |
| `isolate` | hostname | cut the PC off from everything except the management server, with Windows Firewall |
| `block_ip` | IP address | block that address in both directions, with Windows Firewall; refused for what the PC needs itself |
| `delete` | file path | delete the file; only in a protected folder |
| `restore` | file path | only in a protected folder: download the clean version (`GET /api/v1/commands/{id}/content`), check it against the signed `args.sha256`, and only then write it into the file; the ack's `result` is the SHA-256 the agent wrote, which the backend verifies against the clean version. Three at a time, beside the other commands. A file saved again since the attack is left alone (`changed_since`) |

`POST /api/v1/commands/ack` reports `{ command_id, success, result }` for each command. What was done
is noted in `done-commands.json` first, so a command that is sent again because its answer got lost is
answered, not carried out twice.

### What an order cannot do

The signature proves who gave an order, not that it is harmless: the paths and addresses in it come from
what this PC reported, and an attacker on the PC or the network had a say in that. So the agent has
limits of its own. A refused order is answered with the reason, which the console shows.

**Files.** `restore` and `delete` work only in folders that are protected on this PC, or were at some
time since this agent has kept a list of them (`protected-folders.json`), because their versions can still
be restored. For any other file, add its folder in the Revenant Agent window first. Never touched are the
agent's own folder, the data of a server on the same PC, device paths (`\\.\PhysicalDrive0`) and streams hidden
in a file (`a.txt:b`).

The agent has every right on the PC, and a link could lead it into a Windows folder. So it compares
where a protected folder really is with where it was when it was chosen, follows no link inside it, and
holds the folder open while it writes or deletes, so that it cannot be swapped meanwhile
(`PathGuard.cs`). A protected folder that now leads elsewhere is refused until it is taken out of the
settings and added again. `quarantine` works on programs anywhere, and decides by where the file
really is.

**Addresses.** `block_ip` is refused for the PC's own addresses, broadcast and multicast, the router, the
DNS and DHCP servers in use, and the management server. The sender of a packet can be made up, so an
attacker could otherwise have the PC cut itself off (`LocalNetwork.cs`).

**Isolation** leaves three things possible: everything to and from the management server; on the local
network, asking for an address (DHCP, UDP port 67), or the PC would lose it after some hours; and asking
where the server is (UDP port 8444). DNS and the internet are blocked. A program on the PC could still
use those two ports to reach a computer on the same network. When the server or the network gets other
addresses, the agent renews the rules, also after a restart (`isolated.json`, `Firewall.cs`). To end the
isolation by hand, as administrator:

```powershell
netsh advfirewall firewall delete rule name=RevenantIsolation
```

The agent notices and leaves it that way.

## Updating

`RevenantAgent.exe` from a new download, opened from its own folder, finds the installed service and
offers to update it: it stops the service, replaces the program files and starts it again. The settings,
the certificate, the waiting reports and the list of stored files stay. All new files are on the disk
before the first old one is renamed, and if one cannot be replaced, all are put back
(`AgentUpdate.cs`). The download holds no `appsettings.json`, so extracting it over an installed agent
does not undo its settings either.

## Trust & safety

- All backend traffic is mutual TLS: the agent presents its client certificate and pins the backend to
  the local CA.
- The vault client is **write-only** — it can push a new version but has no list/read/delete method,
  so ransomware on the PC cannot reach the backups. Its key belongs to this PC and adds versions to this
  PC's backups only.
- A PC that is connected again signs the request with the key it had before, so that it keeps its
  history and its backups. The old key is looked for in the folder that is being connected and in the one
  the installed service runs from (`Enrollment/PreviousInstallation.cs`).
- When the server does not accept the PC any more (`403`), the window says why and offers **Connect
  again…**. The agent then asks only once a minute, and keeps its reports until it is connected again.
- In `SandboxMode` the agent performs no destructive action, for safe testing in the offline VM.

### The agent's own folder

The service runs with every right on the PC. A program that could write to its folder could have its own
code run with those rights, and one that could read it had the PC's key. So the folder is closed when the
service is installed, when it is started from the window, after an update, and each time the service
starts (`FolderLock.cs`): it belongs to the administrators, takes no permissions from the folder around
it, and only Windows (SYSTEM) and administrators may read or write what is in it. Everybody may see the
file names and start `RevenantAgent.exe`, which asks for administrator rights. Settings, certificate,
waiting reports, logs and quarantined files are not readable for others. Opening them in Explorer or
Notepad needs administrator rights, and so does deleting the folder. An agent started by hand in a terminal
changes no permissions.

The lock is not set where it would do harm or cannot work. Then protection starts all the same, and the
window (after installing) and the log say why:

- the program lies directly in a shared folder such as Downloads or the desktop, or among other files;
- the drive has no permissions (FAT, exFAT) or is a network drive;
- there is a link to another place in the folder.

What the lock cannot do:

- **Folders around it.** Whoever may rename a folder the agent's folder lies in can put another one in its
  place while the service is not running, for example just after Windows started. That is so for
  everything below a user's own folder, such as Downloads, and is reported. In `C:\Revenant` or in
  Program Files it is not possible.
- **The time before.** It does not check whether the program was changed before the first lock. If the PC
  may have been infected then, delete the folder and use a new download.
- **Administrators.** A program that already runs with administrator rights can change everything,
  including this.
