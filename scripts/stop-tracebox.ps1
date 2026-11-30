#Requires -Version 5.1
<#
.SYNOPSIS
    Completely stops ALL tracebox processes and removes ALL reboot/startup triggers.
.DESCRIPTION
    Run elevated via stop-tracebox.cmd (single UAC click):
      1. Stops and UNREGISTERS Tracebox-GuardDog, Tracebox-Launch, and
         Tracebox-SecTail scheduled tasks so NOTHING can start on reboot or logon.
      2. Stops elevated tracebox.exe and any security-tail-daemon.ps1 / guarddog-check.ps1 worker.
      3. Removes any HKCU/HKLM Run autostart entries and Startup folder shortcuts for tracebox.
      4. Ensures Mullvad is disconnected with auto-connect off, lockdown off, default DNS, LAN allow.
    To re-enable everything later, simply run setup-hardening.cmd again.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Continue"

$identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "[ERROR] Please run stop-tracebox.cmd as Administrator." -ForegroundColor Red
    exit 1
}

Write-Host "=================================================================" -ForegroundColor White
Write-Host "  tracebox - Full Shutdown & Reboot Autostart Removal" -ForegroundColor White
Write-Host "=================================================================" -ForegroundColor White

# 1. Stop and UNREGISTER all tracebox scheduled tasks (prevents GuardDog relaunch & reboot start!)
$taskNames = @("Tracebox-GuardDog", "Tracebox-Launch", "Tracebox-SecTail")
foreach ($t in $taskNames) {
    $task = Get-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
    if ($task) {
        Stop-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue
        Disable-ScheduledTask -TaskName $t -ErrorAction SilentlyContinue | Out-Null
        Unregister-ScheduledTask -TaskName $t -Confirm:$false -ErrorAction SilentlyContinue
        Write-Host "  [REMOVED] Stopped & unregistered scheduled task: $t" -ForegroundColor Green
    } else {
        Write-Host "  [OK]      Scheduled task already removed: $t" -ForegroundColor Gray
    }
}

# 2. Stop elevated tracebox.exe and any background tailer/watchdog PowerShell workers
$traceboxProcs = Get-Process -Name "tracebox" -ErrorAction SilentlyContinue
if ($traceboxProcs) {
    $traceboxProcs | Stop-Process -Force -ErrorAction SilentlyContinue
    Write-Host "  [STOPPED] tracebox.exe ($($traceboxProcs.Id -join ', '))" -ForegroundColor Green
} else {
    Write-Host "  [OK]      tracebox.exe is already stopped" -ForegroundColor Gray
}

$tailProcs = Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like "*security-tail-daemon.ps1*" -or $_.CommandLine -like "*guarddog-check.ps1*" }
foreach ($tp in $tailProcs) {
    Stop-Process -Id $tp.ProcessId -Force -ErrorAction SilentlyContinue
    Write-Host "  [STOPPED] Background PowerShell worker (PID $($tp.ProcessId))" -ForegroundColor Green
}

# 3. Clear any Registry Run/RunOnce keys (HKCU & HKLM) and Startup folder shortcuts
foreach ($runKey in @(
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
)) {
    if (Test-Path $runKey) {
        $props = Get-ItemProperty -Path $runKey -ErrorAction SilentlyContinue
        foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -notlike "PS*" -and ($p.Name -match "Tracebox" -or "$($p.Value)" -match "tracebox\.exe")) {
                Remove-ItemProperty -Path $runKey -Name $p.Name -ErrorAction SilentlyContinue
                Write-Host "  [REMOVED] Registry startup entry: $runKey\$($p.Name)" -ForegroundColor Green
            }
        }
    }
}

foreach ($dir in @(
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup",
    "C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"
)) {
    if (Test-Path $dir) {
        Get-ChildItem -Path $dir -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -match "tracebox" } |
            ForEach-Object {
                Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
                Write-Host "  [REMOVED] Startup shortcut: $($_.FullName)" -ForegroundColor Green
            }
    }
}

# 4. Ensure Mullvad stays disconnected & will NOT auto-connect on reboot
$mv = "C:\Program Files\Mullvad VPN\resources\mullvad.exe"
if (Test-Path -LiteralPath $mv) {
    & $mv disconnect | Out-Null
    & $mv auto-connect set off | Out-Null
    & $mv lockdown-mode set off | Out-Null
    & $mv dns set default | Out-Null
    & $mv lan set allow | Out-Null
    Write-Host "  [OFF]     Mullvad disconnected (auto-connect=off, lockdown=off, dns=default, lan=allow)" -ForegroundColor Green
}

# 5. Live Verification Summary
Write-Host "`n=== VERIFICATION ===" -ForegroundColor Cyan
$remTasks = Get-ScheduledTask -TaskName "Tracebox*" -ErrorAction SilentlyContinue
$remProcs = Get-Process -Name "tracebox" -ErrorAction SilentlyContinue
Write-Host ("  Remaining tracebox Scheduled Tasks : {0}" -f ($remTasks | Measure-Object).Count) -ForegroundColor White
Write-Host ("  Running tracebox.exe      : {0}" -f ($remProcs | Measure-Object).Count) -ForegroundColor White
if (Test-Path -LiteralPath $mv) {
    $ac = (& $mv auto-connect get 2>$null) -join " "
    Write-Host "  Mullvad Auto-Connect            : $ac" -ForegroundColor White
}

Write-Host "`nDONE: Nothing from tracebox or Mullvad will start up on restart." -ForegroundColor Green
Write-Host "To turn it back on anytime later, run setup-hardening.cmd." -ForegroundColor Gray
exit 0
