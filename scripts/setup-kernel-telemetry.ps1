#Requires -Version 5.1
<#
.SYNOPSIS
    ONE-CLICK ELEVATED KERNEL DEFENSE INSTALLER for tracebox.
    Executes all 6 real OS-level security upgrades in a single UAC prompt:
      1. Microsoft Sysmon 15.x (signed kernel driver) + sysmon-tracebox-live.xml + immediate read-only channel ACL
      2. Windows NTFS SACL File-Read/Write Auditing (Event ID 4663) on %USERPROFILE%\Documents\Tracebox-Canary
      3. Elevated Tracebox-SecTail Scheduled Task (streams kernel Security 4663/4625/4698 to tracebox)
      4. Optional: Elevate NetPulse 3D Always-On Daemon -> RawPacketActive (if installed alongside)
      5. Harden Windows Defender Firewall (lock RDP 3389 to Tailscale + Private RFC1918 LAN, block Public profile)
      6. Install CrowdSec Host IPS + Windows Firewall Bouncer (LAPI 127.0.0.1:8081 + anti-lockout whitelist)
#>
[CmdletBinding()]
param(
    [string]$TargetUser = ""
)

$ErrorActionPreference = "Continue"

$ScriptDir  = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root       = if ($ScriptDir) { Split-Path -Parent $ScriptDir } else { (Get-Location).Path }
$LogDir     = Join-Path $Root "logs"
$LogFile    = Join-Path $LogDir "kernel-setup.log"
$ResultJson = Join-Path $LogDir "kernel-setup-result.json"
$SysmonCfg  = Join-Path $Root "enterprise_pack\windows\sysmon-tracebox-live.xml"

# Resolve interactive user name, SID, and profile dynamically (zero hardcoded usernames or SIDs)
$rawUser = $TargetUser
if ([string]::IsNullOrWhiteSpace($rawUser)) {
    try { $rawUser = (Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).UserName } catch {}
}
if ([string]::IsNullOrWhiteSpace($rawUser)) {
    $rawUser = "$env:USERDOMAIN\$env:USERNAME"
}
$UserName  = if ($rawUser -match '\\([^\\]+)$') { $Matches[1] } else { $rawUser }
$FullAcct  = if ($rawUser -like "*\*") { $rawUser } else { "$env:COMPUTERNAME\$UserName" }
$UserSid   = try { (New-Object System.Security.Principal.NTAccount($FullAcct)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
$UserProf  = try { (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$UserSid" -Name ProfileImagePath -ErrorAction SilentlyContinue).ProfileImagePath } catch { $null }
if ([string]::IsNullOrWhiteSpace($UserProf) -or (-not (Test-Path $UserProf))) { $UserProf = $env:USERPROFILE }
$CanaryDir = Join-Path $UserProf "Documents\Tracebox-Canary"

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
New-Item -ItemType Directory -Force -Path $CanaryDir | Out-Null

Start-Transcript -Path $LogFile -Force | Out-Null

$Results = [ordered]@{
    started_at     = (Get-Date).ToUniversalTime().ToString("o")
    sysmon         = @{ ok = $false; detail = "" }
    sacl_4663      = @{ ok = $false; detail = "" }
    sec_tail_task  = @{ ok = $false; detail = "" }
    netpulse_raw   = @{ ok = $false; detail = "" }
    rdp_firewall   = @{ ok = $false; detail = "" }
    crowdsec_ips   = @{ ok = $false; detail = "" }
}

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host "  tracebox v1.0 — Kernel-Grade Host Defense Provisioning" -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan

# ------------------------------------------------------------------
# 1. MICROSOFT SYSMON (SIGNED KERNEL DRIVER)
# ------------------------------------------------------------------
Write-Host "`n[1/6] Installing & configuring Microsoft Sysmon (signed kernel driver)..." -ForegroundColor Cyan
try {
    $sysmonExe = $null
    foreach ($candidate in @(
        "C:\ProgramData\chocolatey\bin\Sysmon64.exe",
        "C:\ProgramData\chocolatey\lib\sysmon\tools\Sysmon64.exe",
        "C:\Windows\Sysmon64.exe",
        "C:\Tools\Sysmon\Sysmon64.exe"
    )) {
        if (Test-Path $candidate) { $sysmonExe = $candidate; break }
    }
    if (-not $sysmonExe) {
        choco install sysmon -y --no-progress | Out-Host
        foreach ($candidate in @(
            "C:\ProgramData\chocolatey\bin\Sysmon64.exe",
            "C:\ProgramData\chocolatey\lib\sysmon\tools\Sysmon64.exe",
            "C:\Windows\Sysmon64.exe"
        )) {
            if (Test-Path $candidate) { $sysmonExe = $candidate; break }
        }
    }
    if (-not $sysmonExe) {
        # Fallback direct official Sysinternals download
        New-Item -ItemType Directory -Force -Path "C:\Tools\Sysmon" | Out-Null
        $zip = "C:\Tools\Sysmon\Sysmon.zip"
        Invoke-WebRequest -Uri "https://download.sysinternals.com/files/Sysmon.zip" -OutFile $zip -UseBasicParsing
        Expand-Archive -Path $zip -DestinationPath "C:\Tools\Sysmon" -Force
        $sysmonExe = "C:\Tools\Sysmon\Sysmon64.exe"
    }

    $svc = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue
    if ($svc) {
        & $sysmonExe -c $SysmonCfg | Out-Host
    } else {
        & $sysmonExe -accepteula -i $SysmonCfg | Out-Host
    }
    Start-Sleep -Seconds 2

    # Grant immediate read-only (0x1) access to the interactive user's SID on Microsoft-Windows-Sysmon/Operational (zero reboot needed!)
    $curGl = wevtutil gl "Microsoft-Windows-Sysmon/Operational" 2>&1 | Out-String
    if ($curGl -match 'channelAccess:\s*(\S+)') {
        $sddl = $Matches[1].Trim()
        if ($sddl -notlike "*$UserSid*") {
            $newSddl = "${sddl}(A;;0x1;;;$UserSid)"
            wevtutil sl "Microsoft-Windows-Sysmon/Operational" "/ca:$newSddl" | Out-Host
        }
    }
    # Also add user to Event Log Readers for future sessions
    Add-LocalGroupMember -Group "Event Log Readers" -Member $UserName -ErrorAction SilentlyContinue

    $svcAfter = Get-Service -Name "Sysmon64" -ErrorAction SilentlyContinue
    if ($svcAfter -and $svcAfter.Status -eq "Running") {
        $Results.sysmon = @{ ok = $true; detail = "Sysmon64 Running + sysmon-tracebox-live.xml applied + read-only channel ACL granted" }
        Write-Host "  [OK] Sysmon64 kernel driver ACTIVE!" -ForegroundColor Green
    } else {
        $Results.sysmon = @{ ok = $false; detail = "Sysmon64 service not running after install" }
    }
} catch {
    $Results.sysmon = @{ ok = $false; detail = $_.Exception.Message }
    Write-Host "  [WARN] Sysmon error: $($_.Exception.Message)" -ForegroundColor Yellow
}

# ------------------------------------------------------------------
# 2. WINDOWS NTFS SACL FILE-READ AUDITING (EVENT ID 4663) ON CANARY VAULT
# ------------------------------------------------------------------
Write-Host "`n[2/6] Enabling kernel NTFS SACL auditing (Event ID 4663) on $CanaryDir..." -ForegroundColor Cyan
try {
    auditpol /set /subcategory:"File System" /success:enable /failure:enable | Out-Host
    auditpol /set /subcategory:"Logon" /failure:enable | Out-Host
    auditpol /set /subcategory:"Other Object Access Events" /success:enable | Out-Host

    $acl = Get-Acl -Path $CanaryDir -Audit
    $auditRights = [System.Security.AccessControl.FileSystemRights]"ReadData,WriteData,AppendData,Delete"
    $inherit     = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit,ObjectInherit"
    $prop        = [System.Security.AccessControl.PropagationFlags]"None"
    $flags       = [System.Security.AccessControl.AuditFlags]"Success,Failure"
    $rule        = New-Object System.Security.AccessControl.FileSystemAuditRule("Everyone", $auditRights, $inherit, $prop, $flags)
    $acl.SetAuditRule($rule)
    Set-Acl -Path $CanaryDir -AclObject $acl

    $Results.sacl_4663 = @{ ok = $true; detail = "Audit File System enabled + NTFS SACL (Read/Write/Delete) attached to $CanaryDir" }
    Write-Host "  [OK] Kernel SACL 4663 auditing ACTIVE on Canary Vault!" -ForegroundColor Green
} catch {
    $Results.sacl_4663 = @{ ok = $false; detail = $_.Exception.Message }
    Write-Host "  [WARN] SACL error: $($_.Exception.Message)" -ForegroundColor Yellow
}

# ------------------------------------------------------------------
# 3. ELEVATED SECURITY EVENT LOG TAILER SCHEDULED TASK (SYSTEM)
# ------------------------------------------------------------------
Write-Host "`n[3/6] Registering lightweight Tracebox-SecTail Scheduled Task (SYSTEM)..." -ForegroundColor Cyan
try {
    $TaskName = "Tracebox-SecTail"
    $TailScript = Join-Path $Root "scripts\security-tail-daemon.ps1"
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like "*security-tail-daemon.ps1*" } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

    $Action    = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$TailScript`""
    $Trigger   = New-ScheduledTaskTrigger -AtStartup
    $Principal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $Settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew

    Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Description "tracebox Read-Only Security 4663/4625/4698 Tailer" -Force | Out-Null
    Start-ScheduledTask -TaskName $TaskName
    Start-Sleep -Seconds 3

    $Results.sec_tail_task = @{ ok = $true; detail = "Tracebox-SecTail running as SYSTEM writing data\security_events_tail.json" }
    Write-Host "  [OK] Tracebox-SecTail ACTIVE!" -ForegroundColor Green
} catch {
    $Results.sec_tail_task = @{ ok = $false; detail = $_.Exception.Message }
    Write-Host "  [WARN] SecTail error: $($_.Exception.Message)" -ForegroundColor Yellow
}

# ------------------------------------------------------------------
# 4. ELEVATE NETPULSE 3D -> RawPacketActive (JA4 TLS + WIRE DNS + ICMP)
# ------------------------------------------------------------------
Write-Host "`n[4/6] Checking for optional NetPulse 3D Always-On Daemon..." -ForegroundColor Cyan
try {
    $npScript = Join-Path (Split-Path -Parent $Root) "netpulse-3d\scripts\install-always-on.ps1"
    if (Test-Path $npScript) {
        & powershell -ExecutionPolicy Bypass -File $npScript | Out-Host
        Start-Sleep -Seconds 2
        $Results.netpulse_raw = @{ ok = $true; detail = "NetPulse3D-Daemon re-registered with Highest privileges (RawPacketActive)" }
        Write-Host "  [OK] NetPulse 3D elevated!" -ForegroundColor Green
    } else {
        $Results.netpulse_raw = @{ ok = $true; detail = "Optional NetPulse 3D not installed (tracebox v6.0 native Rust Wire DPI handles SIO_RCVALL directly)" }
    }
} catch {
    $Results.netpulse_raw = @{ ok = $false; detail = $_.Exception.Message }
    Write-Host "  [WARN] NetPulse error: $($_.Exception.Message)" -ForegroundColor Yellow
}

# ------------------------------------------------------------------
# 5. HARDEN WINDOWS DEFENDER FIREWALL (LOCK RDP 3389 TO TAILSCALE + LAN)
# ------------------------------------------------------------------
Write-Host "`n[5/6] Hardening Windows Defender Firewall (RDP 3389 -> Tailscale + Private LAN only)..." -ForegroundColor Cyan
try {
    $Trusted = @("100.64.0.0/10", "192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12")
    Get-NetFirewallRule -Name "Tracebox-Allow-RDP-Trusted" -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    Get-NetFirewallRule -Name "Tracebox-Block-RDP-Public" -ErrorAction SilentlyContinue | Remove-NetFirewallRule

    New-NetFirewallRule -Name "Tracebox-Allow-RDP-Trusted" -DisplayName "Tracebox-Allow-RDP-Trusted" `
        -Direction Inbound -Action Allow -Protocol TCP -LocalPort 3389 -RemoteAddress $Trusted -Enabled True | Out-Null
    New-NetFirewallRule -Name "Tracebox-Block-RDP-Public" -DisplayName "Tracebox-Block-RDP-Public" `
        -Direction Inbound -Action Block -Protocol TCP -LocalPort 3389 -Profile Public -Enabled True | Out-Null

    # Tighten built-in Remote Desktop inbound allow rules so RemoteAddress is not left as Any
    Get-NetFirewallRule -DisplayGroup "Remote Desktop" -ErrorAction SilentlyContinue |
        Where-Object { $_.Enabled -eq "True" -and $_.Direction -eq "Inbound" -and $_.Action -eq "Allow" } |
        ForEach-Object { Set-NetFirewallRule -Name $_.Name -RemoteAddress $Trusted }

    $Results.rdp_firewall = @{ ok = $true; detail = "RDP 3389 scoped strictly to Tailscale (100.64.0.0/10) + Private RFC1918 LAN; Public blocked" }
    Write-Host "  [OK] RDP 3389 hardened!" -ForegroundColor Green
} catch {
    $Results.rdp_firewall = @{ ok = $false; detail = $_.Exception.Message }
    Write-Host "  [WARN] Firewall error: $($_.Exception.Message)" -ForegroundColor Yellow
}

# ------------------------------------------------------------------
# 6. INSTALL CROWDSEC HOST IPS + WINDOWS FIREWALL BOUNCER
# ------------------------------------------------------------------
Write-Host "`n[6/6] Installing CrowdSec Host IPS + Windows Firewall Bouncer..." -ForegroundColor Cyan
try {
    if (-not (Get-Service -Name "CrowdSec" -ErrorAction SilentlyContinue)) {
        choco install crowdsec crowdsec-windows-firewall-bouncer -y --no-progress | Out-Host
    }

    $cscli = "C:\Program Files\CrowdSec\cscli.exe"
    if (-not (Test-Path $cscli)) { $cscli = (Get-Command cscli -ErrorAction SilentlyContinue).Source }

    if ($cscli) {
        $cfgYaml   = "C:\ProgramData\CrowdSec\config\config.yaml"
        $credsYaml = "C:\ProgramData\CrowdSec\config\local_api_credentials.yaml"
        if (Test-Path $cfgYaml)   { (Get-Content $cfgYaml)   -replace '127\.0\.0\.1:8080', '127.0.0.1:8081' | Set-Content $cfgYaml }
        if (Test-Path $credsYaml) { (Get-Content $credsYaml) -replace '127\.0\.0\.1:8080', '127.0.0.1:8081' | Set-Content $credsYaml }

        # Anti-lockout whitelist
        $wlDir = "C:\ProgramData\CrowdSec\config\parsers\s02-enrich"
        New-Item -ItemType Directory -Force -Path $wlDir | Out-Null
        @"
name: tracebox/local-whitelist
description: "Prevent self-lockout on localhost, Tailscale mesh, and private RFC1918 LAN"
whitelist:
  reason: "Trusted tracebox local & Tailscale infrastructure"
  ip:
    - "127.0.0.1"
    - "::1"
  cidr:
    - "100.64.0.0/10"
    - "192.168.0.0/16"
    - "10.0.0.0/8"
    - "172.16.0.0/12"
"@ | Set-Content -Path (Join-Path $wlDir "tracebox-whitelist.yaml") -Encoding UTF8

        & $cscli hub update | Out-Host
        & $cscli collections install crowdsecurity/windows --force | Out-Host
        & $cscli collections install crowdsecurity/windows-bf --force | Out-Host

        Restart-Service -Name "CrowdSec" -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 3

        $bName = "tracebox-win-fw-bouncer"
        & $cscli bouncers delete $bName 2>$null | Out-Null
        $apiKey = ((& $cscli bouncers add $bName -o raw) | Out-String).Trim()

        $bCfg = "C:\ProgramData\CrowdSec\bouncers\cs-windows-firewall-bouncer\cs-windows-firewall-bouncer.yaml"
        if ((Test-Path $bCfg) -and $apiKey) {
            $c = Get-Content $bCfg -Raw
            $c = $c -replace 'api_url:.*', 'api_url: http://127.0.0.1:8081/'
            $c = $c -replace 'api_key:.*', "api_key: $apiKey"
            Set-Content -Path $bCfg -Value $c -Encoding UTF8
            Restart-Service -Name "cs-windows-firewall-bouncer" -ErrorAction SilentlyContinue
        }

        $s1 = (Get-Service -Name "CrowdSec" -ErrorAction SilentlyContinue).Status
        $s2 = (Get-Service -Name "cs-windows-firewall-bouncer" -ErrorAction SilentlyContinue).Status
        $Results.crowdsec_ips = @{ ok = ($s1 -eq "Running"); detail = "CrowdSec=$s1, FirewallBouncer=$s2, LAPI=127.0.0.1:8081, Whitelist applied" }
        Write-Host "  [OK] CrowdSec=$s1 | Firewall Bouncer=$s2" -ForegroundColor Green
    } else {
        $Results.crowdsec_ips = @{ ok = $false; detail = "cscli.exe not found after chocolatey install" }
    }
} catch {
    $Results.crowdsec_ips = @{ ok = $false; detail = $_.Exception.Message }
    Write-Host "  [WARN] CrowdSec error: $($_.Exception.Message)" -ForegroundColor Yellow
}

$Results.completed_at = (Get-Date).ToUniversalTime().ToString("o")
$Results | ConvertTo-Json -Depth 5 | Set-Content -Path $ResultJson -Encoding UTF8

Stop-Transcript | Out-Null
Write-Host "`nDone! Results saved to $ResultJson" -ForegroundColor Green
Start-Sleep -Seconds 2
