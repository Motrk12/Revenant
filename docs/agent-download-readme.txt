Revenant agent — set up this endpoint

This folder is the agent PROGRAM only. It holds no certificate and no token; those
are granted during enrollment, in exchange for a one-time code.

1. Your network admin creates an enrollment code on the laptop:
   dashboard -> System -> Endpoints -> "Enroll a new endpoint".

2. In PowerShell, in this folder, run the command the admin gives you, for example:
     .\Revenant.Agent.exe --enroll <code> --server http://<laptop-ip>:8000
   This generates THIS machine's own key pair, asks the laptop to sign it, and writes
   certs\ and appsettings.json here. The private key never leaves this machine.

3. Start the agent:
     .\Revenant.Agent.exe

The agent starts in sandbox mode: it reports and logs what it WOULD do, but does not
terminate processes or delete files. Turn that off (SandboxMode:false in appsettings.json)
only inside the offline test VM or on a disposable machine — never on a PC whose files matter.
