Revenant agent — set up this PC

This folder is the agent PROGRAM only. It holds no certificate and no token; those
are granted when the PC connects, in exchange for a one-time code.

1. Extract this folder somewhere it can stay, for example C:\Revenant.
   (Do not run it from inside the zip.)

2. Open RevenantAgent.exe and allow it to make changes (it installs a Windows service).

3. The window finds the Revenant server on your network by itself. On the management
   server, open the console -> System -> Endpoints -> "Enroll a new endpoint" and
   type the code it shows. Pick the folder to protect and press
   "Connect and start protection".

That's all. The agent now runs in the background, starts with Windows, and finds the
server again by itself if the management server's address changes. Open RevenantAgent.exe
any time to see whether this PC is protected, change the protected folders, or switch
the response mode.

The agent starts in Simulation mode: it reports threats and logs what it WOULD do,
but changes nothing on this PC. Switch to Active mode in the window only when you want
Revenant to stop programs, quarantine files, isolate the PC and restore files here.

Without the window: .\Revenant.Agent.exe --enroll <code> --server http://<server-ip>:8000
then .\Revenant.Agent.exe (see docs/two-machine-setup.md).
