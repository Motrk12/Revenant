# Build everything the protected PC needs, into one folder to carry across on a USB stick.
#
#   .\infra\make-agent-bundle.ps1 -ServerIp 192.168.1.3
#
# Produces dist/agent-bundle/ containing a self-contained agent build (the PC needs no .NET SDK),
# the three certificate files it is allowed to have, a configured appsettings.json, and the prompt
# to hand Claude on that machine.
#
# What this deliberately does NOT include: ca.key, backend.key, command-signing.key, or the vault's
# BACKEND token. Those are the management server's authority to issue commands and to read the backups. A
# compromised PC holding any of them would defeat the design — see docs/two-machine-setup.md.

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ServerIp,
    [int]$BackendPort = 8443,
    [int]$VaultPort = 8100,
    [string]$ProtectedFolder = "C:\ProtectedData",
    [string]$OutDir = "dist\agent-bundle",
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo

$certs = Join-Path $repo "infra\certs"
$required = @(
    "agent\agent.pfx",
    "agent\ca.crt",
    "agent\command-signing.pub"
)
foreach ($f in $required) {
    if (-not (Test-Path (Join-Path $certs $f))) {
        throw "missing $f - run gen-certs first, with BACKEND_HOSTS naming $ServerIp. See docs/two-machine-setup.md"
    }
}

# The backend certificate must name the address the agent will dial, or the agent rejects it.
$backendCrt = Join-Path $certs "backend\backend.crt"
# Read with .NET rather than openssl, which is usually not on PATH outside Git Bash.
$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $backendCrt
$sans = $cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | ForEach-Object { $_.Format($false) }
if ($sans -notmatch "(^|[\s,=])$([regex]::Escape($ServerIp))(,|$)") {
    Write-Warning "The backend certificate does not list ${ServerIp}:"
    Write-Warning "  $($sans -join ' ')"
    Write-Warning "The agent WILL refuse to connect. Regenerate with:"
    Write-Warning "  BACKEND_HOSTS=`"DNS:localhost,IP:127.0.0.1,IP:$ServerIp`" FORCE=1 bash infra/gen-certs/gen-certs.sh"
}

$envFile = Join-Path $repo "infra\.env"
if (-not (Test-Path $envFile)) { throw "infra\.env is missing - run setup first" }
$agentToken = (Get-Content $envFile | Where-Object { $_ -match '^VAULT_AGENT_TOKEN=' }) -replace '^VAULT_AGENT_TOKEN=', ''
if (-not $agentToken) { throw "VAULT_AGENT_TOKEN is not set in infra\.env" }

$out = Join-Path $repo $OutDir
if (-not $SkipBuild) {
    Write-Host "==> publishing a self-contained agent (the PC needs no .NET SDK)"
    & dotnet publish "agent\src\Revenant.Agent\Revenant.Agent.csproj" `
        -c Release -r win-x64 --self-contained true -o (Join-Path $out "agent") | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed" }
}

Write-Host "==> copying the three files the PC is allowed to have"
$certOut = Join-Path $out "agent\certs"
New-Item -ItemType Directory -Force -Path $certOut | Out-Null
foreach ($f in $required) { Copy-Item (Join-Path $certs $f) $certOut -Force }

Write-Host "==> writing appsettings.json for $ServerIp"
$settings = [ordered]@{
    Logging = [ordered]@{ LogLevel = [ordered]@{ Default = "Information"; "Microsoft.Hosting.Lifetime" = "Information" } }
    Agent   = [ordered]@{
        ProtectedFolders      = @($ProtectedFolder)
        BackendUrl            = "https://${ServerIp}:${BackendPort}"
        VaultUrl              = "http://${ServerIp}:${VaultPort}"
        EndpointId            = 0
        ClientCertPath        = "certs/agent.pfx"
        ClientCertPassword    = ""
        CaCertPath            = "certs/ca.crt"
        CommandPublicKeyPath  = "certs/command-signing.pub"
        VaultToken            = $agentToken
        BatchIntervalSeconds  = 5
        # Left ON in the bundle on purpose. The operator turns it off deliberately, inside the VM,
        # once everything else is verified - with it off the agent really terminates and deletes.
        SandboxMode           = $true
        SpoolDirectory        = "spool"
    }
}
$settings | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $out "agent\appsettings.json") -Encoding utf8

Copy-Item (Join-Path $repo "docs\agent-pc-prompt.md") $out -Force
Copy-Item (Join-Path $repo "docs\two-machine-setup.md") $out -Force

$size = "{0:N0} MB" -f ((Get-ChildItem $out -Recurse | Measure-Object Length -Sum).Sum / 1MB)
Write-Host ""
Write-Host "Bundle ready: $out  ($size)"
Write-Host "  agent\Revenant.Agent.exe   self-contained build"
Write-Host "  agent\certs\               agent.pfx, ca.crt, command-signing.pub"
Write-Host "  agent\appsettings.json     pointed at ${ServerIp}, SandboxMode ON"
Write-Host "  agent-pc-prompt.md         paste this into Claude on the PC"
Write-Host "  two-machine-setup.md       the full runbook"
Write-Host ""
Write-Host "It contains the vault's WRITE-ONLY token. Carry it on a USB stick, not over the network."
Write-Host "Run the PC side inside the offline VM."
