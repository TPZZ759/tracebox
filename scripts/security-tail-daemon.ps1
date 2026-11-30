#Requires -Version 5.1
<#
.SYNOPSIS
    Lightweight elevated Security Event Log tailer for tracebox v1.0.
    Tails ONLY high-signal Security Event IDs:
      - 4663: Kernel NTFS SACL file access on Tracebox-Canary AND real Credential Vaults
              (Login Data, Local State, \Cookies, \.ssh\, \.aws\, \.kube\, \.gnupg\,
               \.docker\config.json, logins.json, key4.db, exodus.wallet, electrum)
      - 4625: Failed logon / RDP brute-force attempts
      - 4698: New Scheduled Task created (persistence)
      - 4720 / 4732: Local user created / added to privileged group
    Writes a compact rolling JSON snapshot to data\security_events_tail.json every 3s
    so the tracebox engine reads kernel-verified Security events safely.
#>
$ErrorActionPreference = "SilentlyContinue"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot  = if ($ScriptDir) { Split-Path -Parent $ScriptDir } else { (Get-Location).Path }
$OutFile   = Join-Path $RepoRoot "data\security_events_tail.json"
$OutDir    = Split-Path -Parent $OutFile
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$QueryXml = @"
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">*[System[(EventID=4663 or EventID=4625 or EventID=4698 or EventID=4720 or EventID=4732)]]</Select>
  </Query>
</QueryList>
"@

# High-signal 4663 path patterns: Canary Vault + Browser/SSH/Cloud/Docker/GnuPG/Crypto Credential Vaults
$Watched4663Patterns = @(
    "*Tracebox-Canary*",
    "*Login Data*",
    "*Local State*",
    "*\Cookies*",
    "*\.ssh\*",
    "*\.ssh",
    "*\.aws\*",
    "*\.aws",
    "*\.kube\*",
    "*\.kube",
    "*\.gnupg\*",
    "*\.gnupg",
    "*\.docker\config.json*",
    "*logins.json*",
    "*key4.db*",
    "*exodus.wallet*",
    "*electrum*"
)

function Test-Watched4663ObjectPath([string]$objPath) {
    if ([string]::IsNullOrWhiteSpace($objPath)) {
        return $false
    }
    foreach ($pat in $Watched4663Patterns) {
        if ($objPath -like $pat) {
            return $true
        }
    }
    return $false
}

function Parse-SecurityEvent($ev) {
    $xml = [xml]$ev.ToXml()
    $dataMap = @{}
    foreach ($d in $xml.Event.EventData.Data) {
        if ($d.Name) { $dataMap[$d.Name] = $d.'#text' }
    }
    $id = $ev.Id
    $objName = $dataMap["ObjectName"]

    # For 4663, keep ONLY Tracebox-Canary and protected Credential Vault paths so OS noise never enters the feed
    if ($id -eq 4663 -and (-not (Test-Watched4663ObjectPath $objName))) {
        return $null
    }

    $pidHex = $dataMap["ProcessId"]
    $pidInt = $null
    if ($pidHex) {
        try { $pidInt = [Convert]::ToInt32($pidHex, 16) } catch { try { $pidInt = [int]$pidHex } catch {} }
    }

    $accessMask = $dataMap["AccessList"]
    $procName   = $dataMap["ProcessName"]
    $user       = if ($dataMap["SubjectUserName"]) { "$($dataMap['SubjectDomainName'])\$($dataMap['SubjectUserName'])" } else { $dataMap["TargetUserName"] }
    $srcIp      = $dataMap["IpAddress"]

    $risk = 45
    $mitre = "T1078"
    $summary = ($ev.Message -split "`r?`n")[0]
    if ($id -eq 4663) {
        if ($objName -like "*Tracebox-Canary*") {
            $risk = 98
            $mitre = "T1005"
            $summary = "KERNEL SACL FILE ACCESS on $objName by $procName (PID $pidInt, User $user) [$accessMask]"
        } else {
            $risk = 95
            $mitre = "T1555"
            $summary = "KERNEL SACL CREDENTIAL VAULT ACCESS on $objName by $procName (PID $pidInt, User $user) [$accessMask]"
        }
    } elseif ($id -eq 4625) {
        $risk = 75
        $mitre = "T1110"
        $summary = "FAILED LOGON for $($dataMap['TargetUserName']) from $srcIp (LogonType=$($dataMap['LogonType']))"
    } elseif ($id -eq 4698) {
        $risk = 72
        $mitre = "T1053.005"
        $summary = "SCHEDULED TASK CREATED: $($dataMap['TaskName']) by $user"
    } elseif ($id -in @(4720, 4732)) {
        $risk = 82
        $mitre = "T1136"
        $summary = "PRIVILEGE / ACCOUNT CHANGE (ID $id): Target=$($dataMap['TargetUserName']) by $user"
    }

    return [ordered]@{
        id           = "sec_$($ev.RecordId)"
        record_id    = $ev.RecordId
        event_id     = $id
        source       = "Security"
        level        = if ($risk -ge 80) { "CRITICAL" } else { "WARNING" }
        timestamp    = $ev.TimeCreated.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        pid          = $pidInt
        process_name = $procName
        object_name  = $objName
        access_list  = $accessMask
        user         = $user
        source_ip    = $srcIp
        message      = $summary
        risk_score   = $risk
        mitre_hint   = $mitre
    }
}

while ($true) {
    try {
        $raw = Get-WinEvent -FilterXml $QueryXml -MaxEvents 120 -ErrorAction SilentlyContinue
        $parsed = New-Object System.Collections.Generic.List[object]
        if ($raw) {
            foreach ($ev in $raw) {
                $item = Parse-SecurityEvent $ev
                if ($null -ne $item) { $parsed.Add($item) }
                if ($parsed.Count -ge 60) { break }
            }
        }
        $eventsArr = @($parsed.ToArray())
        $payload = [ordered]@{
            ts          = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
            collector   = "Tracebox-SecTail"
            sacl_active = $true
            count       = $eventsArr.Count
            events      = $eventsArr
        }
        $tmp = "$OutFile.tmp"
        $jsonText = $payload | ConvertTo-Json -Depth 6
        [System.IO.File]::WriteAllText($tmp, $jsonText, (New-Object System.Text.UTF8Encoding($false)))
        Move-Item -Path $tmp -Destination $OutFile -Force
    } catch {}
    Start-Sleep -Seconds 3
}
