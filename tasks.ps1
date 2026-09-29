# Project Revenant task runner for Windows PowerShell. Mirrors the Makefile targets.
#   .\tasks.ps1 setup | run-backend | run-dashboard | gen-certs | test | test-docker
# If script execution is disabled on this machine, run it as:
#   powershell -ExecutionPolicy Bypass -File .\tasks.ps1 <target>
param(
    [Parameter(Position = 0)]
    [ValidateSet('help', 'setup', 'run-backend', 'run-dashboard', 'gen-certs', 'test', 'test-docker', 'train', 'eval')]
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

function New-EnvFile {
    $envFile = Join-Path $PSScriptRoot 'infra\.env'
    if (Test-Path $envFile) { return }
    $bytes = New-Object byte[] 24
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $password = -join ($bytes | ForEach-Object { $_.ToString('x2') })
    $content = (Get-Content (Join-Path $PSScriptRoot 'infra\.env.example') -Raw) -replace '(?m)^POSTGRES_PASSWORD=.*$', "POSTGRES_PASSWORD=$password"
    [IO.File]::WriteAllText($envFile, $content)  # UTF-8 without BOM, which docker compose expects
    Write-Host "created infra\.env"
}

function Get-GitBash {
    $git = (Get-Command git -ErrorAction Stop).Source
    $bash = Join-Path (Split-Path (Split-Path $git)) 'bin\bash.exe'
    if (-not (Test-Path $bash)) { throw "Git Bash not found at $bash" }
    $bash
}

switch ($Task) {
    'help' { Write-Host 'targets: setup run-backend run-dashboard gen-certs test test-docker' }
    'setup' {
        New-EnvFile
        Invoke-Checked 'py' @('-3.11', '-m', 'venv', '.venv')
        Invoke-Checked $VenvPy @('-m', 'pip', 'install', '--upgrade', 'pip')
        Invoke-Checked $VenvPy @('-m', 'pip', 'install', '-e', 'backend[dev]', '-e', 'vault[dev]', '-e', 'ml[dev]')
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
    'test' {
        Invoke-Checked $VenvPy @('-m', 'pytest', 'backend')
        Invoke-Checked $VenvPy @('-m', 'pytest', 'vault')
        Invoke-Checked $VenvPy @('-m', 'pytest', 'ml')
        Invoke-Checked 'dotnet' @('test', 'agent')
        Push-Location dashboard; try { Invoke-Checked 'npm' @('run', 'build') } finally { Pop-Location }
    }
    'test-docker' {
        # Python suites inside the dev container (no local Python 3.11 needed).
        New-EnvFile
        Invoke-Checked 'docker' ($Compose + @('run', '--rm', '--build', 'dev', 'sh', '-c', 'pytest backend && pytest vault && pytest ml'))
    }
    'train' {
        # Pass SMOKE=1 in the environment for synthetic data (no dataset downloads).
        $extra = if ($env:SMOKE) { @('--smoke') } else { @() }
        Invoke-Checked $VenvPy (@('-m', 'revenant_ml.train') + $extra)
    }
    'eval' {
        Invoke-Checked $VenvPy @('-m', 'revenant_ml.evaluate')
    }
}
