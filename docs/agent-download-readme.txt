Revenant agent — set up this PC

This folder is the agent PROGRAM only. It holds no certificate and no token; those
are granted when the PC connects, in exchange for a one-time code.

1. Extract this folder somewhere it can stay, for example C:\Revenant.
   (Do not run it from inside the zip, and do not leave it in Downloads or on the
   desktop: other programs could replace it there.)

2. Open RevenantAgent.exe and allow it to make changes (it installs a Windows service).

3. The window finds the Revenant server on your network by itself. On the management
   server, open the console -> System -> Endpoints -> "Enroll an endpoint" and
   type the code it shows. Pick the folder to protect and press
   "Connect and start protection".

Revenant then copies the files in that folder to the management server. The window and
the console show how far it is; you can keep working meanwhile.

That's all. The agent now runs in the background, starts with Windows, and finds the
server again by itself if the management server's address changes. Open RevenantAgent.exe
any time to see whether this PC is protected, change the protected folders, or switch
the response mode.

The agent starts in Simulation mode: it reports threats and logs what it WOULD do,
but changes nothing on this PC. Switch to Active mode in the window only when you want
Revenant to stop programs, quarantine files, isolate the PC and restore files here.

While it runs, a rule in Windows Firewall lets the agent itself see what arrives, so that it
notices attacks from other devices. No other program can be reached through it.

The folder is closed to other programs once protection starts. To look into it or to
delete it, Windows asks for administrator rights.

UPDATING an agent that is already on this PC: extract the new folder next to the old one,
open RevenantAgent.exe in the NEW folder and press "Update". It replaces the program
and keeps the connection, the protected folders and the settings. You can delete the
new folder afterwards.

CONNECTING THIS PC AGAIN keeps its history and its backups on the server. If Windows
was installed anew or the old agent folder is gone, ask for a code that is made for this
PC (console -> System -> Endpoints -> "Connect again").

Without the window: .\Revenant.Agent.exe --enroll <code> --server http://<server-ip>:8000
then .\Revenant.Agent.exe (see docs/two-machine-setup.md).
