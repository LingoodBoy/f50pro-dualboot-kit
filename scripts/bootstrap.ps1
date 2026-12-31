<#
.SYNOPSIS
    One-click Windows host bootstrap for f50pro-dualboot-kit with selectable release packs.
    Creates an isolated Python .venv, installs pyserial/paramiko/pytest,
    fetches & SHA-256-verifies selected Release packs, and generates an ADB RSA keypair if absent.
#>
[CmdletBinding()]
param(
    [string]$HostPlatform = "auto",
    [string]$Profile = "all",
    [string[]]$Packs,
    [switch]$SkipOpenClash,
    [switch]$ListPacks,
    [switch]$Interactive,
    [switch]$InstallWinUsbHint
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location -LiteralPath $Root

function Invoke-Checked {
    param(
        [Parameter(Mandatory = $true)][string]$Exe,
        [Parameter(Mandatory = $true)][string[]]$ArgList
    )
    & $Exe @ArgList
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed with exit code ${LASTEXITCODE}: $Exe $($ArgList -join ' ')"
    }
}

$Python = $null
foreach ($name in @('py.exe', 'python.exe')) {
    foreach ($candidate in @(Get-Command $name -CommandType Application -All -ErrorAction SilentlyContinue)) {
        try {
            # Avoid starting the Microsoft Store through an unconfigured execution alias.
            if ($candidate.Source -like '*\Microsoft\WindowsApps\python.exe' -and (Get-Item -LiteralPath $candidate.Source).Length -eq 0) { continue }
            & $candidate.Source -c 'import sys; sys.exit(sys.version_info < (3, 11, 4))'
            if ($LASTEXITCODE -eq 0) { $Python = $candidate.Source; break }
        } catch { continue }
    }
    if ($Python) { break }
}
if (-not $Python) { throw "Python 3.11.4+ not found in PATH." }

if ($ListPacks) {
    & $Python "$Root\scripts\fetch_assets.py" --list-packs
    exit $LASTEXITCODE
}

if (-not (Test-Path -LiteralPath "$Root\.venv\Scripts\python.exe")) {
    Invoke-Checked -Exe $Python -ArgList @('-m', 'venv', "$Root\.venv")
}
$VenvPy = "$Root\.venv\Scripts\python.exe"
$RequirementsFile = Join-Path $Root "requirements-host.txt"
Invoke-Checked -Exe $VenvPy -ArgList @('-c', 'import sys; sys.exit(sys.version_info < (3, 11, 4))')
& $VenvPy -c 'import importlib.util as u, sys; sys.exit(not all(u.find_spec(m) for m in (''paramiko'', ''serial'', ''pytest'')))'
if ($LASTEXITCODE -ne 0) {
    Invoke-Checked -Exe $VenvPy -ArgList @('-m', 'pip', 'install', '-r', $RequirementsFile)
}
Invoke-Checked -Exe $VenvPy -ArgList @('-c', 'import paramiko, serial, pytest')

$FetchArgs = @("$Root\scripts\fetch_assets.py")
if ($Interactive) {
    $FetchArgs += '--interactive'
} else {
    $FetchArgs += @('--host-platform', $HostPlatform, '--profile', $Profile)
    if ($Packs -and $Packs.Count -gt 0) {
        $FetchArgs += '--packs'
        $FetchArgs += $Packs
    }
    if ($SkipOpenClash) { $FetchArgs += '--no-openclash' }
}
Invoke-Checked -Exe $VenvPy -ArgList $FetchArgs

$AdbPriv = Join-Path $env:USERPROFILE ".android\adbkey"
$AdbPub = Join-Path $env:USERPROFILE ".android\adbkey.pub"
if (-not (Test-Path -LiteralPath $AdbPub -PathType Leaf) -or (Get-Item -LiteralPath $AdbPub).Length -eq 0) {
    New-Item -ItemType Directory -Force -Path (Split-Path $AdbPub) | Out-Null
    $AdbExe = "$Root\build\runtime-tools\host-tools-win64\platform-tools\adb.exe"
    if (-not (Test-Path -LiteralPath $AdbExe)) {
        $Cmd = Get-Command adb -ErrorAction SilentlyContinue
        if ($Cmd) { $AdbExe = $Cmd.Source }
    }
    if ($AdbExe -and (Test-Path -LiteralPath $AdbExe)) {
        if (Test-Path -LiteralPath $AdbPriv) {
            # Derive missing .pub from existing private key without overwriting previously authorized identity.
            $PublicKey = & $AdbExe pubkey $AdbPriv
            if ($LASTEXITCODE -ne 0 -or -not $PublicKey) { throw "Failed to derive $AdbPub from existing $AdbPriv" }
            Set-Content -LiteralPath $AdbPub -Value $PublicKey -Encoding Ascii
        } else {
            Invoke-Checked -Exe $AdbExe -ArgList @('keygen', $AdbPriv)
        }
    }
}

if ($InstallWinUsbHint) {
    Write-Host "Recommended (runs --force --all AND verifies 1782:4D00 & 1782:4D03 in Windows Driver Store + live binding, run as Administrator):"
    Write-Host "  .\scripts\install_unisoc_drivers.bat"
    Write-Host "Note: running qmk_driver_installer.exe --force --all unisoc_drivers.txt directly only invokes the raw installer; always verify Driver Store registration and live WinUSB binding (use Zadig if a serial driver claims 1782:4D00)."
}
Write-Host "Bootstrap completed (host dependencies & SHA-256 verified packs staged; physical USB communication is not yet tested). Next: run .\scripts\install_unisoc_drivers.bat (Admin, first time), then .\.venv\Scripts\python.exe scripts\kit.py preflight"
