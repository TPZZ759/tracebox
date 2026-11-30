#Requires -Version 5.1
<#
.SYNOPSIS
    Installs, registers, or uninstalls the native Rust tracebox v1.0 Desktop & Tray app.
.DESCRIPTION
    Idempotently:
      1. Registers HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Tracebox
         pointing to "<repo>\rust-app\target\release\tracebox.exe" --minimized
      2. Creates Start Menu and Desktop shortcuts ("tracebox.lnk")
      3. Launches tracebox minimized into Windows Hidden Icons (unless -NoLaunch is set)

    Use -Uninstall to cleanly remove the HKCU Run entry and shortcuts.
.EXAMPLE
    .\scripts\install-tray-autostart.ps1
.EXAMPLE
    .\scripts\install-tray-autostart.ps1 -NoLaunch
.EXAMPLE
    .\scripts\install-tray-autostart.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [switch]$NoLaunch,
    [switch]$Uninstall,
    [switch]$CreateDesktopShortcut
)

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectRoot = Split-Path -Parent $ScriptDir
$ExePath = Join-Path $ProjectRoot "rust-app\target\release\tracebox.exe"

$RunKeyPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$RunValueName = "Tracebox"
$StartMenuShortcut = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\tracebox.lnk"
$DesktopDir = [Environment]::GetFolderPath("Desktop")
$DesktopShortcut = Join-Path $DesktopDir "tracebox.lnk"

function New-AppShortcut {
    param(
        [Parameter(Mandatory = $true)][string]$ShortcutPath,
        [Parameter(Mandatory = $true)][string]$TargetPath,
        [Parameter(Mandatory = $true)][string]$WorkingDir,
        [string]$Description = "tracebox v1.0 - Frontier Kernel EDR & Mullvad VPN"
    )
    $parent = Split-Path -Parent $ShortcutPath
    if (-not (Test-Path $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }
    $shell = New-Object -ComObject WScript.Shell
    $shortcut = $shell.CreateShortcut($ShortcutPath)
    $shortcut.TargetPath = $TargetPath
    $shortcut.WorkingDirectory = $WorkingDir
    $shortcut.Description = $Description
    $shortcut.IconLocation = "$TargetPath,0"
    $shortcut.Save()
}

if ($Uninstall) {
    Write-Host "=== Uninstalling tracebox v1.0 Autostart & Shortcuts ===" -ForegroundColor Yellow

    if (Test-Path $RunKeyPath) {
        $existing = Get-ItemProperty -Path $RunKeyPath -Name $RunValueName -ErrorAction SilentlyContinue
        if ($null -ne $existing) {
            Remove-ItemProperty -Path $RunKeyPath -Name $RunValueName -ErrorAction Stop
            Write-Host "  [OK] Removed HKCU Run\$RunValueName" -ForegroundColor Green
        } else {
            Write-Host "  [SKIP] HKCU Run\$RunValueName not present" -ForegroundColor DarkGray
        }
    }

    foreach ($lnk in @($StartMenuShortcut, $DesktopShortcut)) {
        if (Test-Path $lnk) {
            Remove-Item -Path $lnk -Force -ErrorAction Stop
            Write-Host "  [OK] Removed shortcut: $lnk" -ForegroundColor Green
        } else {
            Write-Host "  [SKIP] Shortcut not present: $lnk" -ForegroundColor DarkGray
        }
    }

    Write-Host "Uninstall complete. (If tracebox.exe is running in Hidden Icons, right-click -> Quit tracebox.)" -ForegroundColor Green
    exit 0
}

Write-Host "=== Installing tracebox v1.0 Native Rust Tray App ===" -ForegroundColor Green

if (-not (Test-Path $ExePath)) {
    throw "Release binary not found at '$ExePath'. Build it first with: Set-Location '$ProjectRoot\rust-app'; cargo build --release"
}

# 1. Register HKCU Run autostart (--minimized into Windows Hidden Icons)
if (-not (Test-Path $RunKeyPath)) {
    New-Item -Path $RunKeyPath -Force | Out-Null
}
$RunCommand = "`"$ExePath`" --minimized"
Set-ItemProperty -Path $RunKeyPath -Name $RunValueName -Value $RunCommand -Type String
Write-Host "  [OK] Registered HKCU Run\$RunValueName = $RunCommand" -ForegroundColor Green

# 2. Create Start Menu shortcut (and optional Desktop shortcut when -CreateDesktopShortcut is passed)
New-AppShortcut -ShortcutPath $StartMenuShortcut -TargetPath $ExePath -WorkingDir $ProjectRoot
Write-Host "  [OK] Start Menu shortcut : $StartMenuShortcut" -ForegroundColor Green

if ($CreateDesktopShortcut) {
    New-AppShortcut -ShortcutPath $DesktopShortcut -TargetPath $ExePath -WorkingDir $ProjectRoot
    Write-Host "  [OK] Desktop shortcut    : $DesktopShortcut" -ForegroundColor Green
}

# 3. Launch minimized to Hidden Icons unless -NoLaunch is specified
if (-not $NoLaunch) {
    Start-Process -FilePath $ExePath -ArgumentList "--minimized" -WorkingDirectory $ProjectRoot
    Write-Host "  [OK] Launched tracebox minimized to Windows Hidden Icons tray." -ForegroundColor Green
} else {
    Write-Host "  [INFO] -NoLaunch specified; binary was not started." -ForegroundColor DarkGray
}
