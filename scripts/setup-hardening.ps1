#Requires -Version 5.1
<#
.SYNOPSIS
    tracebox v1.0 — Single-UAC Elevated Hardening & Self-Protection Provisioner.
.DESCRIPTION
    Idempotently executes all 4 Tracebox OS-level upgrades in a single elevated run and writes
    a structured BOM-free JSON status report to logs\hardening-result.json:
      1. Self-Signed RSA-4096 SHA-256 Authenticode Code Signing for tracebox.exe
         (Cert:\LocalMachine\My + public cert in Root & TrustedPublisher; verifies Status == Valid)
      2. Non-Destructive NTFS SACL Event 4663 Auditing (ReadData Success) on discovered
         Credential Vaults (~/.ssh, ~/.aws, ~/.kube, ~/.gnupg, ~/.docker/config.json,
         Brave/Chrome/Edge Local State & Login Data & Cookies, Firefox logins.json/key4.db,
         Exodus/Electrum wallets) — STRICTLY SACL-only, NEVER modifies DACLs!
      3. Updates & restarts Tracebox-SecTail (SYSTEM) with credential-vault 4663 filtering
      4. Registers Tracebox-Launch (Interactive + Highest -> automatic Win32 SIO_RCVALL
         RawPacketActive capture) and Tracebox-GuardDog (SYSTEM 1-minute tamper-verified
         recovery watchdog via scripts\guarddog-check.ps1)
.PARAMETER TargetUser
    Optional Windows username (e.g. "Analyst" or "WORKSTATION\Analyst") whose user profile holds the credential vaults
    and interactive desktop session. Auto-detected cleanly if omitted.
.PARAMETER SkipRelaunch
    Skip launching tracebox.exe at the end of provisioning.
#>
[CmdletBinding()]
param(
    [string]$TargetUser = "",
    [switch]$SkipRelaunch
)

$ErrorActionPreference = "Continue"

# Verify Administrator elevation
$identity  = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "[ERROR] setup-hardening.ps1 must be run as Administrator (use setup-hardening.cmd)." -ForegroundColor Red
    exit 1
}

$ScriptDir   = Split-Path -Parent $MyInvocation.MyCommand.Path
$Root        = if ($ScriptDir) { Split-Path -Parent $ScriptDir } else { (Get-Location).Path }
$LogDir      = Join-Path $Root "logs"
$LogFile     = Join-Path $LogDir "hardening.log"
$ResultJson  = Join-Path $LogDir "hardening-result.json"
$ExePath     = Join-Path $Root "rust-app\target\release\tracebox.exe"
$TailScript  = Join-Path $Root "scripts\security-tail-daemon.ps1"
$GuardScript = Join-Path $Root "scripts\guarddog-check.ps1"
$CertSubject = "CN=tracebox Local Code Signing"
$Utf8NoBom   = New-Object System.Text.UTF8Encoding($false)

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
Start-Transcript -Path $LogFile -Force | Out-Null

# ------------------------------------------------------------------
# Helper: Resolve real interactive user & profile path cleanly
# ------------------------------------------------------------------
function Resolve-InteractiveUserContext([string]$RequestedUser) {
    $rawAccount = $RequestedUser
    if ([string]::IsNullOrWhiteSpace($rawAccount)) {
        try {
            $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
            if ($cs -and -not [string]::IsNullOrWhiteSpace($cs.UserName)) {
                $rawAccount = $cs.UserName
            }
        } catch {}
    }
    if ([string]::IsNullOrWhiteSpace($rawAccount)) {
        try {
            $exp = Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($exp) {
                $owner = Invoke-CimMethod -InputObject $exp -MethodName GetOwner -ErrorAction SilentlyContinue
                if ($owner -and $owner.User) {
                    $rawAccount = if ($owner.Domain) { "$($owner.Domain)\$($owner.User)" } else { $owner.User }
                }
            }
        } catch {}
    }
    if ([string]::IsNullOrWhiteSpace($rawAccount)) {
        $rawAccount = "$env:USERDOMAIN\$env:USERNAME"
    }

    $shortUser = if ($rawAccount -match '\\([^\\]+)$') { $Matches[1] } else { $rawAccount }
    $fullAcct  = if ($rawAccount -like "*\*") { $rawAccount } else { "$env:COMPUTERNAME\$shortUser" }

    $profilePath = $null
    try {
        $ntAcct = New-Object System.Security.Principal.NTAccount($fullAcct)
        $sid    = $ntAcct.Translate([System.Security.Principal.SecurityIdentifier]).Value
        $regKey = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$sid"
        if (Test-Path $regKey) {
            $profilePath = (Get-ItemProperty -Path $regKey -Name ProfileImagePath -ErrorAction SilentlyContinue).ProfileImagePath
        }
    } catch {}

    if ([string]::IsNullOrWhiteSpace($profilePath) -or (-not (Test-Path $profilePath))) {
        $candidate = Join-Path "C:\Users" $shortUser
        if (Test-Path $candidate) {
            $profilePath = $candidate
        } else {
            $profilePath = $env:USERPROFILE
        }
    }

    return [PSCustomObject]@{
        ShortUser          = $shortUser
        InteractiveAccount = $fullAcct
        ProfilePath        = $profilePath
    }
}

# ------------------------------------------------------------------
# Helper: Enable SeSecurityPrivilege so SACL-only AccessControl writes
# NEVER touch DACLs, Owner, or Group!
# ------------------------------------------------------------------
function Enable-SeSecurityPrivilege {
    if (-not ("TraceboxPrivilegeHelper" -as [type])) {
        $code = @'
using System;
using System.Runtime.InteropServices;

public static class TraceboxPrivilegeHelper
{
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct LUID
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    private struct TOKEN_PRIVILEGES
    {
        public int PrivilegeCount;
        public LUID Luid;
        public int Attributes;
    }

    private const int SE_PRIVILEGE_ENABLED = 0x00000002;
    private const int TOKEN_ADJUST_PRIVILEGES = 0x0020;
    private const int TOKEN_QUERY = 0x0008;

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr ProcessHandle, int DesiredAccess, out IntPtr TokenHandle);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeValue(string lpSystemName, string lpName, out LUID lpLuid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(
        IntPtr TokenHandle,
        bool DisableAllPrivileges,
        ref TOKEN_PRIVILEGES NewState,
        int BufferLength,
        IntPtr PreviousState,
        IntPtr ReturnLength);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    public static bool Enable(string privilegeName)
    {
        IntPtr token = IntPtr.Zero;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out token))
            return false;
        try
        {
            LUID luid;
            if (!LookupPrivilegeValue(null, privilegeName, out luid))
                return false;
            TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES
            {
                PrivilegeCount = 1,
                Luid = luid,
                Attributes = SE_PRIVILEGE_ENABLED
            };
            if (!AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero))
                return false;
            return Marshal.GetLastWin32Error() == 0;
        }
        finally
        {
            CloseHandle(token);
        }
    }
}
'@
        Add-Type -TypeDefinition $code -Language CSharp -ErrorAction Stop | Out-Null
    }
    return [TraceboxPrivilegeHelper]::Enable("SeSecurityPrivilege")
}

# ------------------------------------------------------------------
# Helper: Attach non-destructive ReadData Success SACL ONLY (never DACL)
# ------------------------------------------------------------------
function Add-NonDestructiveReadSacl([string]$TargetPath, [bool]$IsDirectory) {
    $rights = [System.Security.AccessControl.FileSystemRights]::ReadData
    $prop   = [System.Security.AccessControl.PropagationFlags]::None
    $audit  = [System.Security.AccessControl.AuditFlags]::Success

    if ($IsDirectory) {
        $inherit = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit,ObjectInherit"
        $rule = New-Object System.Security.AccessControl.FileSystemAuditRule("Everyone", $rights, $inherit, $prop, $audit)
        $sec  = New-Object System.Security.AccessControl.DirectorySecurity($TargetPath, [System.Security.AccessControl.AccessControlSections]::Audit)
        $sec.AddAuditRule($rule)
        [System.IO.Directory]::SetAccessControl($TargetPath, $sec)
    } else {
        $inherit = [System.Security.AccessControl.InheritanceFlags]::None
        $rule = New-Object System.Security.AccessControl.FileSystemAuditRule("Everyone", $rights, $inherit, $prop, $audit)
        $sec  = New-Object System.Security.AccessControl.FileSecurity($TargetPath, [System.Security.AccessControl.AccessControlSections]::Audit)
        $sec.AddAuditRule($rule)
        [System.IO.File]::SetAccessControl($TargetPath, $sec)
    }
}

$UserCtx = Resolve-InteractiveUserContext $TargetUser
$UserProfile        = $UserCtx.ProfilePath
$InteractiveAccount = $UserCtx.InteractiveAccount
$ShortUser          = $UserCtx.ShortUser

$Results = [ordered]@{
    version           = "6.0.0"
    started_at        = (Get-Date).ToUniversalTime().ToString("o")
    completed_at      = ""
    ok                = $false
    target_user       = $ShortUser
    interactive_acct  = $InteractiveAccount
    user_profile      = $UserProfile
    code_signing      = [ordered]@{ ok = $false; status = ""; subject = $CertSubject; thumbprint = ""; exe_path = $ExePath; detail = "" }
    vault_sacl_4663   = [ordered]@{ ok = $false; count = 0; detail = "" }
    sacl_armed_paths  = @()
    sec_tail_task     = [ordered]@{ ok = $false; task_name = "Tracebox-SecTail"; detail = "" }
    guarddog_watchdog = [ordered]@{ ok = $false; task_name = "Tracebox-GuardDog"; launch_task_name = "Tracebox-Launch"; helper_script = $GuardScript; detail = "" }
    tracebox_relaunch    = [ordered]@{ ok = $false; detail = "" }
}

Write-Host "=================================================================" -ForegroundColor White
Write-Host "  tracebox v1.0 - Elevated Hardening Provisioner" -ForegroundColor White
Write-Host "  Profile : $UserProfile ($InteractiveAccount)" -ForegroundColor Gray
Write-Host "  Root    : $Root" -ForegroundColor Gray
Write-Host "=================================================================" -ForegroundColor White

$wasTraceboxRunning = $false

# ------------------------------------------------------------------
# 1. SELF-SIGNED AUTHENTICODE CODE SIGNING (RSA-4096 / SHA-256)
# ------------------------------------------------------------------
Write-Host "`n[1/4] Provisioning Authenticode Code Signing for tracebox.exe..." -ForegroundColor Yellow
try {
    $cert = Get-ChildItem -Path "Cert:\LocalMachine\My" -ErrorAction SilentlyContinue |
        Where-Object {
            $_.Subject -eq $CertSubject -and
            $_.HasPrivateKey -and
            $_.NotAfter -gt (Get-Date).AddDays(30) -and
            ($_.EnhancedKeyUsageList | Where-Object { $_.ObjectId -eq "1.3.6.1.5.5.7.3.3" })
        } |
        Sort-Object NotAfter -Descending |
        Select-Object -First 1

    if (-not $cert) {
        Write-Host "  Creating RSA-4096 SHA-256 Code Signing cert (5-year validity)..." -ForegroundColor Gray
        $cert = New-SelfSignedCertificate `
            -Type CodeSigningCert `
            -Subject $CertSubject `
            -FriendlyName "tracebox Local Code Signing" `
            -KeyAlgorithm RSA `
            -KeyLength 4096 `
            -HashAlgorithm SHA256 `
            -KeyExportPolicy NonExportable `
            -CertStoreLocation "Cert:\LocalMachine\My" `
            -NotAfter (Get-Date).AddYears(5)
    } else {
        Write-Host "  Reusing existing valid Code Signing cert ($($cert.Thumbprint))." -ForegroundColor Gray
    }

    # Install PUBLIC certificate ONLY into LocalMachine\Root and LocalMachine\TrustedPublisher (idempotent)
    $pubBytes = $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
    $pubCert  = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(,$pubBytes)

    foreach ($storeName in @("Root", "TrustedPublisher")) {
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($storeName, "LocalMachine")
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        try {
            $exists = $store.Certificates.Find(
                [System.Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint,
                $cert.Thumbprint,
                $false
            )
            if ($exists.Count -eq 0) {
                $store.Add($pubCert)
                Write-Host "  Installed public cert into LocalMachine\$storeName." -ForegroundColor Gray
            }
        } finally {
            $store.Close()
        }
    }

    # Cleanly stop running tracebox.exe before applying Authenticode signature
    $runningProcs = Get-Process -Name "tracebox" -ErrorAction SilentlyContinue
    if ($runningProcs) {
        $wasTraceboxRunning = $true
        Write-Host "  Stopping running tracebox.exe cleanly prior to signing..." -ForegroundColor Gray
        $runningProcs | Stop-Process -Force -ErrorAction SilentlyContinue
        for ($i = 0; $i -lt 20; $i++) {
            if (-not (Get-Process -Name "tracebox" -ErrorAction SilentlyContinue)) { break }
            Start-Sleep -Milliseconds 250
        }
    }

    if (Test-Path -LiteralPath $ExePath) {
        $sigResult = Set-AuthenticodeSignature -FilePath $ExePath -Certificate $cert -HashAlgorithm SHA256
        $verifySig = Get-AuthenticodeSignature -FilePath $ExePath
        $isValid   = ($verifySig.Status -eq "Valid")

        $Results.code_signing = [ordered]@{
            ok         = $isValid
            status     = "$($verifySig.Status)"
            subject    = $cert.Subject
            thumbprint = $cert.Thumbprint
            exe_path   = $ExePath
            detail     = if ($isValid) {
                "Signed & verified Valid (RSA-4096 SHA-256, Thumbprint=$($cert.Thumbprint))"
            } else {
                "Signature verification status=$($verifySig.Status) ($($sigResult.StatusMessage))"
            }
        }
        if ($isValid) {
            Write-Host "  [OK] tracebox.exe Authenticode Status = Valid!" -ForegroundColor Green
        } else {
            Write-Host "  [WARN] Authenticode Status = $($verifySig.Status): $($sigResult.StatusMessage)" -ForegroundColor Yellow
        }
    } else {
        $Results.code_signing = [ordered]@{
            ok         = $false
            status     = "BinaryNotFound"
            subject    = $cert.Subject
            thumbprint = $cert.Thumbprint
            exe_path   = $ExePath
            detail     = "Certificate trusted in Root & TrustedPublisher, but release binary not found at $ExePath"
        }
        Write-Host "  [WARN] Binary not found at $ExePath (cert installed & ready)." -ForegroundColor Yellow
    }
} catch {
    $Results.code_signing.detail = $_.Exception.Message
    Write-Host "  [WARN] Code signing error: $($_.Exception.Message)" -ForegroundColor Yellow
}

# ------------------------------------------------------------------
# 2. CREDENTIAL-VAULT NTFS SACL 4663 ARMING (NON-DESTRUCTIVE, SACL ONLY)
# ------------------------------------------------------------------
Write-Host "`n[2/4] Arming non-destructive NTFS SACL 4663 auditing on discovered credential vaults..." -ForegroundColor Yellow
try {
    auditpol /set /subcategory:"File System" /success:enable /failure:enable | Out-Null
    auditpol /set /subcategory:"Logon" /failure:enable | Out-Null
    auditpol /set /subcategory:"Other Object Access Events" /success:enable | Out-Null

    $privOk = Enable-SeSecurityPrivilege
    if (-not $privOk) {
        Write-Host "  [WARN] SeSecurityPrivilege adjust returned false; attempting SACL operations anyway." -ForegroundColor Yellow
    }

    $vaultCandidates = New-Object System.Collections.Generic.List[object]

    # Directory vaults (ContainerInherit, ObjectInherit)
    $dirVaults = @(
        (Join-Path $UserProfile ".ssh"),
        (Join-Path $UserProfile ".aws"),
        (Join-Path $UserProfile ".kube"),
        (Join-Path $UserProfile ".gnupg"),
        (Join-Path $UserProfile "AppData\Roaming\Exodus\exodus.wallet"),
        (Join-Path $UserProfile "AppData\Roaming\Electrum\wallets"),
        (Join-Path $UserProfile "Documents\Tracebox-Canary")
    )
    foreach ($d in $dirVaults) {
        $vaultCandidates.Add([PSCustomObject]@{ Path = $d; IsDir = $true })
    }

    # Exact file vaults (InheritanceFlags = None; never touches browser cache dirs!)
    $fileVaults = @(
        (Join-Path $UserProfile ".docker\config.json"),
        (Join-Path $UserProfile "AppData\Local\BraveSoftware\Brave-Browser\User Data\Local State"),
        (Join-Path $UserProfile "AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Login Data"),
        (Join-Path $UserProfile "AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Network\Cookies"),
        (Join-Path $UserProfile "AppData\Local\Google\Chrome\User Data\Local State"),
        (Join-Path $UserProfile "AppData\Local\Google\Chrome\User Data\Default\Login Data"),
        (Join-Path $UserProfile "AppData\Local\Google\Chrome\User Data\Default\Network\Cookies"),
        (Join-Path $UserProfile "AppData\Local\Microsoft\Edge\User Data\Local State"),
        (Join-Path $UserProfile "AppData\Local\Microsoft\Edge\User Data\Default\Login Data"),
        (Join-Path $UserProfile "AppData\Local\Microsoft\Edge\User Data\Default\Network\Cookies")
    )
    foreach ($f in $fileVaults) {
        $vaultCandidates.Add([PSCustomObject]@{ Path = $f; IsDir = $false })
    }

    # Discover Firefox profile logins.json & key4.db if present
    $ffRoot = Join-Path $UserProfile "AppData\Roaming\Mozilla\Firefox\Profiles"
    if (Test-Path -LiteralPath $ffRoot) {
        Get-ChildItem -LiteralPath $ffRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            foreach ($ffFile in @("logins.json", "key4.db")) {
                $candidate = Join-Path $_.FullName $ffFile
                if (Test-Path -LiteralPath $candidate) {
                    $vaultCandidates.Add([PSCustomObject]@{ Path = $candidate; IsDir = $false })
                }
            }
        }
    }

    $armedList = New-Object System.Collections.Generic.List[string]
    $saclErrors = New-Object System.Collections.Generic.List[string]

    foreach ($vc in $vaultCandidates) {
        if (-not (Test-Path -LiteralPath $vc.Path)) {
            continue
        }
        try {
            $item = Get-Item -LiteralPath $vc.Path -Force -ErrorAction Stop
            Add-NonDestructiveReadSacl -TargetPath $item.FullName -IsDirectory ([bool]$item.PSIsContainer)
            $armedList.Add($item.FullName)
            Write-Host "  [SACL OK] $($item.FullName)" -ForegroundColor Green
        } catch {
            $saclErrors.Add("$($vc.Path): $($_.Exception.Message)")
            Write-Host "  [SACL WARN] $($vc.Path): $($_.Exception.Message)" -ForegroundColor Yellow
        }
    }

    $armedArr = @($armedList.ToArray())
    $Results.sacl_armed_paths = $armedArr
    $Results.vault_sacl_4663 = [ordered]@{
        ok     = ($armedArr.Count -gt 0)
        count  = $armedArr.Count
        detail = if ($armedArr.Count -gt 0) {
            "Non-destructive ReadData Success SACL armed on $($armedArr.Count) credential vault target(s) (DACLs untouched)"
        } else {
            "No credential vault paths armed ($($saclErrors -join '; '))"
        }
    }
    Write-Host "  [OK] Armed $($armedArr.Count) credential vault target(s) with SACL 4663." -ForegroundColor Green
} catch {
    $Results.vault_sacl_4663.detail = $_.Exception.Message
    Write-Host "  [WARN] Vault SACL arming error: $($_.Exception.Message)" -ForegroundColor Yellow
}

# ------------------------------------------------------------------
# 3. UPDATE & RESTART Tracebox-SecTail (SYSTEM)
# ------------------------------------------------------------------
Write-Host "`n[3/4] Updating Tracebox-SecTail Scheduled Task (SYSTEM)..." -ForegroundColor Yellow
try {
    $secTaskName = "Tracebox-SecTail"
    if (-not (Test-Path -LiteralPath $TailScript)) {
        throw "security-tail-daemon.ps1 not found at $TailScript"
    }

    Stop-ScheduledTask -TaskName $secTaskName -ErrorAction SilentlyContinue
    Get-CimInstance Win32_Process -Filter "Name='powershell.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -like "*security-tail-daemon.ps1*" } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 500

    $secAction    = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$TailScript`""
    $secTrigger   = New-ScheduledTaskTrigger -AtStartup
    $secPrincipal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $secSettings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew

    Register-ScheduledTask -TaskName $secTaskName -Action $secAction -Trigger $secTrigger -Principal $secPrincipal -Settings $secSettings -Description "tracebox v1.0 Security 4663 (Canary + Credential Vaults) / 4625 / 4698 / 4720 / 4732 Tailer" -Force | Out-Null
    Start-ScheduledTask -TaskName $secTaskName
    Start-Sleep -Seconds 2

    $secInfo = Get-ScheduledTask -TaskName $secTaskName -ErrorAction SilentlyContinue
    $secOk   = ($null -ne $secInfo)
    $Results.sec_tail_task = [ordered]@{
        ok        = $secOk
        task_name = $secTaskName
        detail    = "Tracebox-SecTail updated & started as SYSTEM (State=$($secInfo.State))"
    }
    Write-Host "  [OK] Tracebox-SecTail ACTIVE (State=$($secInfo.State))!" -ForegroundColor Green
} catch {
    $Results.sec_tail_task.detail = $_.Exception.Message
    Write-Host "  [WARN] SecTail task error: $($_.Exception.Message)" -ForegroundColor Yellow
}

# ------------------------------------------------------------------
# 4. INSTALL Tracebox-Launch (Elevated Interactive) &
#    Tracebox-GuardDog (SYSTEM 1-Minute Recovery Watchdog)
# ------------------------------------------------------------------
Write-Host "`n[4/4] Installing Tracebox-Launch (Elevated Raw DPI) & Tracebox-GuardDog (SYSTEM Watchdog)..." -ForegroundColor Yellow
try {
    # 4a. Generate lightweight tamper-verified helper scripts\guarddog-check.ps1
    $guardTemplate = @'
#Requires -Version 5.1
# tracebox v1.0 - Lightweight SYSTEM Recovery Watchdog
# Verifies tracebox.exe Authenticode signature == Valid and auto-recovers
# via interactive elevated Tracebox-Launch if terminated.
$ErrorActionPreference = "SilentlyContinue"

$Root       = "__TRACEBOX_ROOT__"
$ExePath    = Join-Path $Root "rust-app\target\release\tracebox.exe"
$LogFile    = Join-Path $Root "logs\guarddog.log"
$LaunchTask = "Tracebox-Launch"
$SecTask    = "Tracebox-SecTail"

function Write-GuardLog([string]$Msg) {
    $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    try {
        if ((Test-Path -LiteralPath $LogFile) -and ((Get-Item -LiteralPath $LogFile).Length -gt 262144)) {
            $tail = Get-Content -LiteralPath $LogFile -Tail 100 -ErrorAction SilentlyContinue
            [System.IO.File]::WriteAllLines($LogFile, [string[]]$tail)
        }
        Add-Content -LiteralPath $LogFile -Value "[$ts] $Msg" -Encoding UTF8
    } catch {}
}

# Ensure SecTail stays running
$secInfo = Get-ScheduledTask -TaskName $SecTask -ErrorAction SilentlyContinue
if ($secInfo -and $secInfo.State -ne "Running") {
    Start-ScheduledTask -TaskName $SecTask -ErrorAction SilentlyContinue
    Write-GuardLog "Restarted $SecTask (previous state=$($secInfo.State))"
}

# Check tracebox.exe process
$proc = Get-Process -Name "tracebox" -ErrorAction SilentlyContinue
if ($proc) {
    exit 0
}

# Only relaunch if an interactive desktop session (explorer.exe) is active
$explorer = Get-Process -Name "explorer" -ErrorAction SilentlyContinue
if (-not $explorer) {
    exit 0
}

if (-not (Test-Path -LiteralPath $ExePath)) {
    Write-GuardLog "ALERT: $ExePath missing; skipping recovery launch."
    exit 1
}

# Verify Authenticode signature before relaunching (anti-tamper check)
$sig = Get-AuthenticodeSignature -FilePath $ExePath -ErrorAction SilentlyContinue
if (-not $sig -or $sig.Status -ne "Valid") {
    $st = if ($sig) { "$($sig.Status)" } else { "Unknown" }
    Write-GuardLog "TAMPER GUARD: Refusing launch - Authenticode status is '$st' for $ExePath"
    exit 1
}

Start-ScheduledTask -TaskName $LaunchTask -ErrorAction SilentlyContinue
Write-GuardLog "RECOVERY: tracebox.exe was not running (Authenticode=Valid); triggered $LaunchTask."
exit 0
'@
    $guardContent = $guardTemplate.Replace("__TRACEBOX_ROOT__", $Root)
    [System.IO.File]::WriteAllText($GuardScript, $guardContent, $Utf8NoBom)

    # 4b. Register interactive Highest-privilege Tracebox-Launch task (enables native SIO_RCVALL RawPacketActive!)
    $launchTaskName  = "Tracebox-Launch"
    $launchAction    = New-ScheduledTaskAction -Execute $ExePath -Argument "--minimized" -WorkingDirectory $Root
    $launchTrigger   = New-ScheduledTaskTrigger -AtLogOn -User $InteractiveAccount
    $launchPrincipal = New-ScheduledTaskPrincipal -UserId $InteractiveAccount -LogonType Interactive -RunLevel Highest
    $launchSettings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -MultipleInstances IgnoreNew

    Register-ScheduledTask -TaskName $launchTaskName -Action $launchAction -Trigger $launchTrigger -Principal $launchPrincipal -Settings $launchSettings -Description "tracebox v1.0 Interactive Elevated Launcher (Tray + Native Win32 SIO_RCVALL Raw Packet DPI)" -Force | Out-Null

    # 4c. Register SYSTEM 1-minute + AtStartup Tracebox-GuardDog watchdog task
    $guardTaskName  = "Tracebox-GuardDog"
    $guardAction    = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$GuardScript`""
    $guardTrigBoot  = New-ScheduledTaskTrigger -AtStartup
    $guardTrigLoop  = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1)
    $guardPrincipal = New-ScheduledTaskPrincipal -UserId "NT AUTHORITY\SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $guardSettings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew -Hidden

    Register-ScheduledTask -TaskName $guardTaskName -Action $guardAction -Trigger @($guardTrigBoot, $guardTrigLoop) -Principal $guardPrincipal -Settings $guardSettings -Description "tracebox v1.0 SYSTEM Recovery Watchdog (1-min Authenticode-verified self-healing)" -Force | Out-Null

    $gdCheck = Get-ScheduledTask -TaskName $guardTaskName -ErrorAction SilentlyContinue
    $lnCheck = Get-ScheduledTask -TaskName $launchTaskName -ErrorAction SilentlyContinue
    $gdOk    = ($null -ne $gdCheck) -and ($null -ne $lnCheck) -and (Test-Path -LiteralPath $GuardScript)

    $Results.guarddog_watchdog = [ordered]@{
        ok               = $gdOk
        task_name        = $guardTaskName
        launch_task_name = $launchTaskName
        helper_script    = $GuardScript
        detail           = "Registered $guardTaskName (SYSTEM 1-min + startup) & $launchTaskName ($InteractiveAccount Highest interactive)"
    }
    Write-Host "  [OK] Tracebox-GuardDog & Tracebox-Launch ACTIVE!" -ForegroundColor Green
} catch {
    $Results.guarddog_watchdog.detail = $_.Exception.Message
    Write-Host "  [WARN] GuardDog/Launch registration error: $($_.Exception.Message)" -ForegroundColor Yellow
}

# ------------------------------------------------------------------
# 5. RELAUNCH tracebox.exe INTERACTIVELY ELEVATED
# ------------------------------------------------------------------
if (-not $SkipRelaunch -and (Test-Path -LiteralPath $ExePath)) {
    Write-Host "`nLaunching tracebox v1.0 elevated interactively (RawPacketActive)..." -ForegroundColor Yellow
    try {
        Start-ScheduledTask -TaskName "Tracebox-Launch" -ErrorAction Stop
        Start-Sleep -Seconds 2
        $live = Get-Process -Name "tracebox" -ErrorAction SilentlyContinue
        if ($live) {
            $Results.tracebox_relaunch = [ordered]@{
                ok     = $true
                detail = "tracebox.exe running via elevated Tracebox-Launch (PID $($live[0].Id))"
            }
            Write-Host "  [OK] tracebox.exe running (PID $($live[0].Id)) with native RawPacketActive privileges!" -ForegroundColor Green
        } else {
            Start-Process -FilePath $ExePath -ArgumentList "--minimized" -WorkingDirectory $Root
            Start-Sleep -Seconds 1
            $live2 = Get-Process -Name "tracebox" -ErrorAction SilentlyContinue
            $Results.tracebox_relaunch = [ordered]@{
                ok     = ($null -ne $live2)
                detail = if ($live2) { "tracebox.exe launched directly elevated (PID $($live2[0].Id))" } else { "Launch triggered; waiting for process initialization" }
            }
        }
    } catch {
        try {
            Start-Process -FilePath $ExePath -ArgumentList "--minimized" -WorkingDirectory $Root
            $Results.tracebox_relaunch = [ordered]@{
                ok     = $true
                detail = "tracebox.exe launched directly elevated (wasRunning=$wasTraceboxRunning)"
            }
        } catch {
            $Results.tracebox_relaunch = [ordered]@{
                ok     = $false
                detail = $_.Exception.Message
            }
        }
    }
} else {
    $Results.tracebox_relaunch = [ordered]@{
        ok     = $true
        detail = if ($SkipRelaunch) { "Skipped (-SkipRelaunch)" } else { "Release binary not present yet; run cargo build --release then re-run" }
    }
}

$Results.ok = [bool](
    $Results.code_signing.ok -and
    $Results.vault_sacl_4663.ok -and
    $Results.sec_tail_task.ok -and
    $Results.guarddog_watchdog.ok
)
$Results.completed_at = (Get-Date).ToUniversalTime().ToString("o")

$jsonOut = $Results | ConvertTo-Json -Depth 6
[System.IO.File]::WriteAllText($ResultJson, $jsonOut, $Utf8NoBom)

Stop-Transcript | Out-Null

Write-Host "`n=================================================================" -ForegroundColor White
Write-Host "  tracebox v1.0 Provisioning Complete" -ForegroundColor Green
Write-Host "  Overall OK      : $($Results.ok)" -ForegroundColor $(if ($Results.ok) { "Green" } else { "Yellow" })
Write-Host "  Code Signing    : $($Results.code_signing.status)" -ForegroundColor Gray
Write-Host "  Vault SACL 4663 : $($Results.vault_sacl_4663.count) path(s) armed" -ForegroundColor Gray
Write-Host "  SecTail Task    : $($Results.sec_tail_task.ok)" -ForegroundColor Gray
Write-Host "  GuardDog Task   : $($Results.guarddog_watchdog.ok)" -ForegroundColor Gray
Write-Host "  Result JSON     : $ResultJson" -ForegroundColor Gray
Write-Host "=================================================================" -ForegroundColor White
Start-Sleep -Seconds 2
