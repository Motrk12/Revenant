# Project Revenant task runner for Windows PowerShell. Mirrors the Makefile targets.
#   .\tasks.ps1 setup | run-backend | run-dashboard | gen-certs | test | test-docker
# If script execution is disabled on this machine, run it as:
#   powershell -ExecutionPolicy Bypass -File .\tasks.ps1 <target>
param(
    [Parameter(Position = 0)]
    [ValidateSet('help', 'setup', 'run-backend', 'run-agent-api', 'run-dashboard', 'gen-certs', 'agent-bundle', 'test', 'test-docker', 'e2e', 'e2e-guardrails', 'demo-dos', 'demo-portscan', 'train', 'eval', 'launcher', 'agent-download')]
    [string]$Task = 'help'
)

$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

$Compose = @('compose', '-f', 'infra/docker-compose.yml')
$VenvPy = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'

function Invoke-Checked {
    param([string]$Exe, [string[]]$Arguments)
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Exe $($Arguments -join ' ') failed with exit code $LASTEXITCODE" }
}

function New-Secret {
    $bytes = New-Object byte[] 24
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    -join ($bytes | ForEach-Object { $_.ToString('x2') })
}

function Invoke-NetworkDemo {
    # Replay a recorded network-flow fixture at the local backend over mutual TLS, as the agent-pc01
    # certificate, pausing between flows so a live audience watches each detection arrive. The
    # commands it triggers queue for the agent-pc01 endpoint (no live agent), so this machine's own
    # network is never isolated during the demo.
    param([string]$Fixture)
    $certs = Join-Path $PSScriptRoot 'infra\certs'
    $fixturePath = Join-Path $PSScriptRoot "sim\fixtures\$Fixture"
    foreach ($needed in @((Join-Path $certs 'agent\agent.crt'), $fixturePath)) {
        if (-not (Test-Path $needed)) { throw "missing $needed - run gen-certs, and make sure Revenant.exe is running" }
    }
    $env:SANDBOX = '1'
    Write-Host "Replaying $Fixture at https://127.0.0.1:8443 - watch the console's Incidents page." -ForegroundColor Cyan
    Invoke-Checked $VenvPy @(
        '-m', 'revenant_sim.flow_replayer', $fixturePath,
        '--backend-url', 'https://127.0.0.1:8443',
        '--cert', (Join-Path $certs 'agent\agent.crt'),
        '--key', (Join-Path $certs 'agent\agent.key'),
        '--ca', (Join-Path $certs 'ca\ca.crt'),
        '--delay', '1.5')
}

function New-EnvFile {
    $envFile = Join-Path $PSScriptRoot 'infra\.env'
    if (Test-Path $envFile) { return }
    # Fill every empty KEY= in .env.example with its own random hex secret.
    $content = (Get-Content (Join-Path $PSScriptRoot 'infra\.env.example') -Raw) `
        -replace '(?m)^([A-Z_]+)=$', { "$($_.Groups[1].Value)=$(New-Secret)" }
    [IO.File]::WriteAllText($envFile, $content)  # UTF-8 without BOM, which docker compose expects
    Write-Host "created infra\.env"
}

function Get-EnvValue {
    param([string]$Key)
    $envFile = Join-Path $PSScriptRoot 'infra\.env'
    $line = Select-String -Path $envFile -Pattern "^$Key=(.*)$" | Select-Object -First 1
    if (-not $line) { throw "$Key not found in infra\.env" }
    $line.Matches[0].Groups[1].Value
}

function Get-GitBash {
    $git = (Get-Command git -ErrorAction Stop).Source
    $bash = Join-Path (Split-Path (Split-Path $git)) 'bin\bash.exe'
    if (-not (Test-Path $bash)) { throw "Git Bash not found at $bash" }
    $bash
}

switch ($Task) {
    'help' { Write-Host 'targets: setup run-backend run-agent-api run-dashboard gen-certs agent-bundle test test-docker e2e e2e-guardrails train eval launcher' }
    'setup' {
        New-EnvFile
        Invoke-Checked 'py' @('-3.11', '-m', 'venv', '.venv')
        Invoke-Checked $VenvPy @('-m', 'pip', 'install', '--upgrade', 'pip')
        Invoke-Checked $VenvPy @('-m', 'pip', 'install', '-e', 'backend[dev]', '-e', 'vault[dev]', '-e', 'ml[dev]', '-e', 'sim[dev]')
        Push-Location dashboard; try { Invoke-Checked 'npm' @('ci') } finally { Pop-Location }
        Invoke-Checked 'dotnet' @('restore', 'agent')
    }
    'run-backend' {
        New-EnvFile
        Invoke-Checked 'docker' ($Compose + @('up', '--build'))
    }
    'run-dashboard' {
        Push-Location dashboard; try { Invoke-Checked 'npm' @('run', 'dev') } finally { Pop-Location }
    }
    'gen-certs' {
        Invoke-Checked (Get-GitBash) @('infra/gen-certs/gen-certs.sh')
    }
    'agent-bundle' {
        # Everything the protected PC needs, in one folder to carry on a USB stick: a self-contained
        # agent build, the three certificate files it is allowed to have, a configured
        # appsettings.json and the prompt for Claude on that machine. Pass the management server's LAN IP:
        #   .\tasks.ps1 agent-bundle   (then enter the IP), or call the script directly.
        $ip = Read-Host "management server's LAN IP the agent will dial (e.g. 192.168.1.3)"
        Invoke-Checked 'powershell' @('-ExecutionPolicy','Bypass','-File','infra\make-agent-bundle.ps1','-ServerIp',$ip)
    }
    'test' {
        Invoke-Checked $VenvPy @('-m', 'ruff', 'check', 'backend', 'vault', 'ml', 'sim')
        Invoke-Checked $VenvPy @('-m', 'pytest', 'backend')
        Invoke-Checked $VenvPy @('-m', 'pytest', 'vault')
        Invoke-Checked $VenvPy @('-m', 'pytest', 'ml')
        Invoke-Checked $VenvPy @('-m', 'pytest', 'sim')
        # From inside each folder: its global.json pins the .NET 8 SDK, and only applies there.
        foreach ($solution in 'agent', 'launcher') {
            Push-Location $solution; try { Invoke-Checked 'dotnet' @('test') } finally { Pop-Location }
        }
        Push-Location dashboard
        try {
            Invoke-Checked 'npm' @('run', 'lint')
            Invoke-Checked 'npm' @('run', 'test')
            Invoke-Checked 'npm' @('run', 'build')
        } finally { Pop-Location }
    }
    'test-docker' {
        # Python suites inside the dev container (no local Python 3.11 needed).
        New-EnvFile
        Invoke-Checked 'docker' ($Compose + @('run', '--rm', '--build', 'dev', 'sh', '-c', 'pytest backend && pytest vault && pytest ml && pytest sim'))
    }
    'e2e' {
        # One-command end-to-end scenario: ransomware -> detected -> stopped -> files restored.
        # OFFLINE VM ONLY. Needs the stack up (run-backend) and exported models (train SMOKE=1),
        # brought up with REVENANT_DEV_TRUST_CN_HEADER=1 so the scenario can stand in for the agent.
        New-EnvFile
        $env:SANDBOX = '1'
        Invoke-Checked $VenvPy @('-m', 'revenant_sim.scenario', '--vault-token', (Get-EnvValue 'VAULT_AGENT_TOKEN'))
    }
    'run-agent-api' {
        # The mutual-TLS listener the agent on the other machine connects to (port 8443). Serves the
        # same app as run-backend, but the TLS handshake is the authentication boundary: a peer
        # without a certificate our CA signed cannot connect at all. Needs gen-certs first, and
        # refuses to start while REVENANT_DEV_TRUST_CN_HEADER is on. See docs/two-machine-setup.md.
        Invoke-Checked $VenvPy @('-m', 'revenant_backend.serve')
    }
    'e2e-guardrails' {
        # Prove the guardrails fire rather than only asserting them: a confident detection naming a
        # critical Windows process must issue no terminate, and a sustained burst must hit the
        # per-endpoint rate limit. Needs the backend only - no vault, so no token.
        $env:SANDBOX = '1'
        Invoke-Checked $VenvPy @('-m', 'revenant_sim.scenario', '--mode', 'guardrails')
    }
    'demo-dos' {
        # Live demo: replay recorded CIC-IDS2017 DoS flows at the running backend so the network
        # model classifies them and the console shows a DoS incident + signed response, in real
        # time. Recorded feature vectors only, never live attack traffic. Needs Revenant.exe running.
        Invoke-NetworkDemo 'dos_flows.json'
    }
    'demo-portscan' {
        # Same, with a port-scan fixture: the model detects portscan (T1046) and blocks the source.
        Invoke-NetworkDemo 'portscan_flows.json'
    }
    'train' {
        # Pass SMOKE=1 in the environment for synthetic data (no dataset downloads).
        $extra = if ($env:SMOKE) { @('--smoke') } else { @() }
        Invoke-Checked $VenvPy (@('-m', 'revenant_ml.train') + $extra)
    }
    'eval' {
        Invoke-Checked $VenvPy @('-m', 'revenant_ml.evaluate')
    }
    'launcher' {
        # Build dist\launcher\Revenant.exe: double-click it to run the management server side natively (no
        # Docker) and open the console. The project path is baked in, so the exe can be copied to
        # the Desktop. See launcher\README.md.
        Invoke-Checked 'dotnet' @('publish', 'launcher\src\Revenant.Launcher\Revenant.Launcher.csproj',
            '-c', 'Release', '-r', 'win-x64', '--self-contained', 'false',
            '-p:PublishSingleFile=true', '-p:DebugType=none', "-p:RepoRoot=$PSScriptRoot", '-o', 'dist\launcher')
    }
    'agent-download' {
        # Build dist\agent-download\revenant-agent.zip: the agent PROGRAM only, no secrets, so a new
        # endpoint can download it from the sign-in page. The certificate and vault token come
        # separately, through enrollment. Revenant.exe offers this zip when it exists.
        $out = Join-Path $PSScriptRoot 'dist\agent-download'
        $program = Join-Path $out 'revenant-agent'
        if (Test-Path $program) { Remove-Item $program -Recurse -Force }
        Invoke-Checked 'dotnet' @('publish', 'agent\src\Revenant.Agent\Revenant.Agent.csproj',
            '-c', 'Release', '-r', 'win-x64', '--self-contained', 'true', '-o', $program)
        # RevenantAgent.exe, the window that connects the PC and runs the agent as a service. Same
        # runtime, same folder: the two share its files.
        Invoke-Checked 'dotnet' @('publish', 'agent\src\Revenant.Agent.App\Revenant.Agent.App.csproj',
            '-c', 'Release', '-r', 'win-x64', '--self-contained', 'true', '-o', $program)
        # Enrollment writes appsettings.json. The repo's default one would only overwrite the settings of
        # an agent that somebody extracts this over. Make sure nothing secret rode along either.
        Remove-Item (Join-Path $program 'appsettings.json') -Force
        Remove-Item (Join-Path $program 'certs') -Recurse -Force -ErrorAction SilentlyContinue
        Copy-Item (Join-Path $PSScriptRoot 'docs\agent-download-readme.txt') (Join-Path $program 'README.txt') -Force
        $zip = Join-Path $out 'revenant-agent.zip'
        if (Test-Path $zip) { Remove-Item $zip -Force }
        Compress-Archive -Path $program -DestinationPath $zip
        Write-Host ("Built {0} ({1:N0} MB). Revenant.exe offers it on the sign-in page." -f $zip, ((Get-Item $zip).Length / 1MB))
    }
}
