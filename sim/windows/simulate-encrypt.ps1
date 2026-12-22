# A harmless ransomware-*behaviour* simulator for the protected Windows endpoint.
#
# It overwrites files in ONE folder with random bytes and renames them, which is what the storage
# layer sees during a ransomware run: sustained, high-volume, high-entropy writes. That is what the
# behaviour model is trained to recognise.
#
# It is NOT malware and contains none. It does not spread, persist, touch the registry, contact the
# network, or look at anything outside the folder you point it at. It is the PowerShell equivalent
# of sim/src/revenant_sim/encryptor.py, for a Windows endpoint with no Python installed.
#
#   $env:SANDBOX = "1"
#   .\simulate-encrypt.ps1 -Folder C:\ProtectedData
#
# Guards, matching the Python simulators:
#   - refuses to run unless SANDBOX=1
#   - refuses any folder outside an allow-list of obviously-disposable test paths
#   - makes a copy of each original first, so you can verify a restore even without the vault
#
# OFFLINE VM ONLY. Never run this on a machine whose files matter.

[CmdletBinding()]
param(
    [string]$Folder = "C:\ProtectedData",
    [int]$DelayMs = 120,
    [switch]$Revert
)

$ErrorActionPreference = 'Stop'

if ($env:SANDBOX -ne "1") {
    Write-Error "refusing to run: set `$env:SANDBOX = `"1`" first. This rewrites files."
    exit 2
}

# Confinement. A typo here would destroy real data, so the check is a positive allow-list rather
# than a blocklist of dangerous paths.
$resolved = [System.IO.Path]::GetFullPath($Folder)
$allowed = @("C:\ProtectedData", "C:\RevenantTest", "C:\Sandbox", "$env:USERPROFILE\RevenantTest")
if (-not ($allowed | Where-Object { $resolved -eq $_ -or $resolved.StartsWith("$_\") })) {
    Write-Error "refusing to touch '$resolved'. Allowed: $($allowed -join ', ')"
    exit 2
}
if (-not (Test-Path $resolved)) { Write-Error "no such folder: $resolved"; exit 2 }

$backup = Join-Path $resolved ".original"

if ($Revert) {
    if (-not (Test-Path $backup)) { Write-Error "nothing to revert: $backup does not exist"; exit 1 }
    Get-ChildItem $resolved -Filter *.locked -File | Remove-Item -Force
    Get-ChildItem $backup -File | ForEach-Object { Copy-Item $_.FullName (Join-Path $resolved $_.Name) -Force }
    Write-Host "reverted from $backup"
    exit 0
}

New-Item -ItemType Directory -Force -Path $backup | Out-Null
$targets = Get-ChildItem $resolved -File | Where-Object { $_.Extension -ne ".locked" }
if (-not $targets) { Write-Error "no files to work on in $resolved - put some test files there first"; exit 1 }

Write-Host "SIMULATION - rewriting $($targets.Count) file(s) in $resolved with random bytes"
Write-Host "originals copied to $backup (revert with -Revert)"
Write-Host ""

$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
foreach ($f in $targets) {
    Copy-Item $f.FullName (Join-Path $backup $f.Name) -Force

    # Random bytes are maximum-entropy, which is the signal: an encrypted file is indistinguishable
    # from random, and that is what separates this from ordinary file activity.
    $bytes = New-Object byte[] ([Math]::Max($f.Length, 65536))
    $rng.GetBytes($bytes)
    [System.IO.File]::WriteAllBytes($f.FullName, $bytes)
    Rename-Item $f.FullName "$($f.Name).locked"

    Write-Host ("  {0,-28} {1,8:N0} bytes -> .locked" -f $f.Name, $bytes.Length)
    Start-Sleep -Milliseconds $DelayMs
}

Write-Host ""
Write-Host "Done. The agent should now be reporting high-entropy writes to the backend."
Write-Host "Watch the console on the management server: a detection, then an incident, then recovery."
