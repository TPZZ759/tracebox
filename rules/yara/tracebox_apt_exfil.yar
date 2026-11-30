/*
 * tracebox v1.0 — Frontier APT, Credential Theft, Ransomware & Exfiltration YARA-X Ruleset
 * Engine: Rust yara-x
 * Author: tracebox
 */

rule Tracebox_Credential_Dump_LSASS_Comsvcs
{
    meta:
        description = "Detects LSASS credential dumping via comsvcs.dll MiniDump, Mimikatz sekurlsa, or MiniDumpWriteDump targeting LSASS"
        severity = "critical"
        mitre = "T1003.001"
        author = "tracebox"

    strings:
        $comsvcs = "comsvcs" ascii wide nocase
        $minidump = "MiniDump" ascii wide nocase
        $ord24 = "#24" ascii wide
        $lsass = "lsass" ascii wide nocase
        $sekurlsa1 = "sekurlsa::logonpasswords" ascii wide nocase
        $sekurlsa2 = "sekurlsa::minidump" ascii wide nocase
        $sekurlsa3 = "sekurlsa::wdigest" ascii wide nocase
        $sekurlsa4 = "sekurlsa::ekeys" ascii wide nocase
        $mwd = "MiniDumpWriteDump" ascii wide
        $procdump = "procdump" ascii wide nocase

    condition:
        any of ($sekurlsa*)
        or ($comsvcs and ($minidump or ($ord24 and $lsass)))
        or ($lsass and ($mwd or ($procdump and $minidump)))
}

rule Tracebox_PowerShell_AMSI_Bypass
{
    meta:
        description = "Detects PowerShell AMSI reflection tampering (AmsiUtils/amsiInitFailed) and in-memory AmsiScanBuffer patching"
        severity = "critical"
        mitre = "T1562.001"
        author = "tracebox"

    strings:
        $amsi_utils = "AmsiUtils" ascii wide nocase
        $amsi_init = "amsiInitFailed" ascii wide nocase
        $amsi_ctx = "amsiContext" ascii wide nocase
        $amsi_scan = "AmsiScanBuffer" ascii wide nocase
        $get_field = "GetField" ascii wide nocase
        $set_val = "SetValue" ascii wide nocase
        $vprot = "VirtualProtect" ascii wide nocase
        $marshal = "Marshal]::Copy" ascii wide nocase
        $wpm = "WriteProcessMemory" ascii wide nocase
        $patch_bytes = { B8 57 00 07 80 C3 }
        $patch_text = "0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3" ascii wide nocase

    condition:
        ($amsi_utils and ($amsi_init or $amsi_ctx or $get_field or $set_val))
        or ($amsi_init and ($get_field or $set_val))
        or ($amsi_scan and ($vprot or $marshal or $wpm or $patch_bytes or $patch_text))
}

rule Tracebox_Cloud_Exfil_Rclone_Config
{
    meta:
        description = "Detects rclone cloud exfiltration invocations and remote Mega/S3/Backblaze staging configurations"
        severity = "high"
        mitre = "T1567.002"
        author = "tracebox"

    strings:
        $rclone = "rclone" ascii wide nocase
        $op_copy = "copy " ascii wide nocase
        $op_sync = "sync " ascii wide nocase
        $op_move = "move " ascii wide nocase
        $flag1 = "--transfers" ascii wide nocase
        $flag2 = "--config" ascii wide nocase
        $flag3 = "--no-check-certificate" ascii wide nocase
        $flag4 = "--max-transfer" ascii wide nocase
        $flag5 = "--ignore-existing" ascii wide nocase
        $remote1 = "mega:" ascii wide nocase
        $remote2 = "s3:" ascii wide nocase
        $remote3 = "b2:" ascii wide nocase
        $remote4 = "exfil:" ascii wide nocase
        $cfg_mega = "type = mega" ascii wide nocase
        $cfg_s3 = "type = s3" ascii wide nocase
        $cfg_b2 = "type = b2" ascii wide nocase
        $cfg_pass = "pass =" ascii wide nocase
        $cfg_secret = "secret_access_key" ascii wide nocase

    condition:
        ($rclone and any of ($op_*) and (any of ($flag*) or any of ($remote*)))
        or (any of ($cfg_mega, $cfg_s3, $cfg_b2) and any of ($cfg_pass, $cfg_secret))
}

rule Tracebox_Ransomware_ShadowCopy_Wipe
{
    meta:
        description = "Detects ransomware inhibition of system recovery via vssadmin, wbadmin, wmic shadowcopy, or bcdedit"
        severity = "critical"
        mitre = "T1490"
        author = "tracebox"

    strings:
        $vss1 = "vssadmin" ascii wide nocase
        $vss2 = "delete shadows" ascii wide nocase
        $wb1 = "wbadmin" ascii wide nocase
        $wb2 = "delete catalog" ascii wide nocase
        $wb3 = "delete systemstatebackup" ascii wide nocase
        $bcd1 = "bcdedit" ascii wide nocase
        $bcd2 = "recoveryenabled no" ascii wide nocase
        $bcd3 = "bootstatuspolicy ignoreallfailures" ascii wide nocase
        $wmic = "wmic" ascii wide nocase
        $sc_obj = "shadowcopy" ascii wide nocase
        $sc_del = "delete" ascii wide nocase
        $ps_vss = "Win32_ShadowCopy" ascii wide nocase

    condition:
        ($vss1 and $vss2)
        or ($wb1 and ($wb2 or $wb3))
        or ($bcd1 and ($bcd2 or $bcd3))
        or ($sc_obj and $sc_del and ($wmic or $ps_vss))
}

rule Tracebox_Reverse_Shell_Payload
{
    meta:
        description = "Detects interactive reverse shell payloads across PowerShell TCPClient, Bash /dev/tcp, Python dup2, and Netcat"
        severity = "critical"
        mitre = "T1059"
        author = "tracebox"

    strings:
        $ps_tcp = "Net.Sockets.TCPClient" ascii wide nocase
        $ps_stream = "GetStream()" ascii wide nocase
        $ps_iex = "iex " ascii wide nocase
        $ps_invoke = "Invoke-Expression" ascii wide nocase
        $bash_i = "bash -i" ascii wide
        $bash_dev = "/dev/tcp/" ascii wide
        $py_sock = "socket.socket" ascii wide
        $py_dup2 = "os.dup2" ascii wide
        $py_sh = "/bin/sh" ascii wide
        $py_bash = "/bin/bash" ascii wide
        $py_cmd = "cmd.exe" ascii wide nocase
        $nc_sh = "nc -e /bin/" ascii wide
        $nc_cmd = "nc.exe -e cmd" ascii wide nocase
        $ncat_e = "ncat -e " ascii wide nocase

    condition:
        ($ps_tcp and $ps_stream and ($ps_iex or $ps_invoke))
        or ($bash_i and $bash_dev)
        or ($py_sock and $py_dup2 and ($py_sh or $py_bash or $py_cmd))
        or any of ($nc_sh, $nc_cmd, $ncat_e)
}

rule Tracebox_Reflective_DLL_Loader_Markers
{
    meta:
        description = "Detects Reflective DLL Injection loaders combining ReflectiveLoader markers with VirtualAlloc and remote thread APIs"
        severity = "critical"
        mitre = "T1620"
        author = "tracebox"

    strings:
        $refl1 = "ReflectiveLoader" ascii wide
        $refl2 = "BeaconReflectiveLoader" ascii wide
        $refl3 = "ReflectiveDll" ascii wide nocase
        $va1 = "VirtualAlloc" ascii wide
        $va2 = "VirtualAllocEx" ascii wide
        $va3 = "NtAllocateVirtualMemory" ascii wide
        $ct1 = "CreateRemoteThread" ascii wide
        $ct2 = "NtCreateThreadEx" ascii wide
        $ct3 = "RtlCreateUserThread" ascii wide
        $wpm = "WriteProcessMemory" ascii wide

    condition:
        any of ($refl*) and any of ($va*) and (any of ($ct*) or $wpm)
}

rule Tracebox_Canary_Vault_Exfil_Script
{
    meta:
        description = "Detects external scripts targeting Tracebox-Canary combined with network upload or archive staging primitives"
        severity = "critical"
        mitre = "T1005"
        author = "tracebox"

    strings:
        $canary = "Tracebox-Canary" ascii wide nocase
        $net1 = "urllib.request" ascii wide nocase
        $net2 = "requests.post" ascii wide nocase
        $net3 = "Invoke-WebRequest" ascii wide nocase
        $net4 = "Invoke-RestMethod" ascii wide nocase
        $net5 = "Net.WebClient" ascii wide nocase
        $net6 = "curl " ascii wide nocase
        $net7 = "rclone " ascii wide nocase
        $stg1 = "zipfile" ascii wide nocase
        $stg2 = "Compress-Archive" ascii wide nocase
        $stg3 = "shutil.make_archive" ascii wide nocase
        $stg4 = "base64.b64encode" ascii wide nocase
        $stg5 = "ToBase64String" ascii wide nocase
        $excl1 = "tracebox" ascii wide
        $excl2 = "LiveCanaryWatcher" ascii wide
        $excl3 = "DEFAULT_CANARY_DIR" ascii wide
        $excl4 = "from engine." ascii wide
        $excl5 = "tracebox_live_exfil_probe" ascii wide

    condition:
        $canary and (any of ($net*) or any of ($stg*)) and not any of ($excl*)
}

rule Tracebox_Encoded_Download_Cradle
{
    meta:
        description = "Detects fileless download cradles combining WebClient DownloadString/Data with IEX or Base64 execution"
        severity = "high"
        mitre = "T1105"
        author = "tracebox"

    strings:
        $dl1 = "DownloadString" ascii wide nocase
        $dl2 = "DownloadData" ascii wide nocase
        $dl3 = "Net.WebClient" ascii wide nocase
        $exec1 = "Invoke-Expression" ascii wide nocase
        $exec2 = "IEX(" ascii wide nocase
        $exec3 = "IEX (" ascii wide nocase
        $exec4 = "| IEX" ascii wide nocase
        $b64 = "FromBase64String" ascii wide nocase
        $enc = "-EncodedCommand" ascii wide nocase
        $http = "http://" ascii wide nocase
        $https = "https://" ascii wide nocase
        $tracebox1 = "SUSPICIOUS_CMD_FLAGS" ascii
        $tracebox2 = "_ENCODED_CMD_RE" ascii
        $tracebox3 = "def parse_sysmon_xml" ascii
        $tracebox4 = "def collect_event_logs" ascii
        $tracebox5 = "from engine.live_rules import" ascii

    condition:
        (
            (($dl1 or $dl2) and (any of ($exec*) or $b64 or $enc))
            or ($dl3 and $b64 and ($http or $https) and any of ($exec*))
        )
        and not any of ($tracebox*)
}

rule Tracebox_CobaltStrike_Sliver_Beacon_Strings
{
    meta:
        description = "Detects Cobalt Strike Beacon and Sliver C2 implant indicators, malleable pipe names, and x64 reflective stubs"
        severity = "critical"
        mitre = "T1071.001"
        author = "tracebox"

    strings:
        $cs1 = "%s as %s\\%s: %d" ascii
        $cs2 = "ReflectiveLoader" ascii
        $cs3 = "\\\\.\\pipe\\msagent_" ascii wide
        $cs4 = "\\\\.\\pipe\\postex_" ascii wide
        $cs5 = "beacon.dll" ascii wide nocase
        $cs6 = "beacon.x64.dll" ascii wide nocase
        $cs7 = "IEX (New-Object Net.Webclient).DownloadString('http://127.0.0.1:" ascii nocase
        $cs_stub = { FC 48 83 E4 F0 E8 C0 00 00 00 41 51 41 50 52 51 }
        $sliver1 = "sliverpb." ascii
        $sliver2 = "github.com/bishopfox/sliver/implant" ascii
        $sliver3 = "sliver-implant" ascii nocase

    condition:
        2 of ($cs1, $cs2, $cs3, $cs4, $cs5, $cs6, $cs7)
        or $cs_stub
        or any of ($cs3, $cs4, $cs6)
        or any of ($sliver*)
}

rule Tracebox_Suspicious_Temp_Archive_Staging
{
    meta:
        description = "Detects password-protected 7z/zip or PowerShell archive staging in Temp/Public directories targeting sensitive assets"
        severity = "high"
        mitre = "T1560.001"
        author = "tracebox"

    strings:
        $z1 = "7z.exe" ascii wide nocase
        $z2 = "7z a " ascii wide nocase
        $z3 = "7za a " ascii wide nocase
        $z4 = "Compress-Archive" ascii wide nocase
        $z5 = "zip -P " ascii wide
        $pwd1 = " -p" ascii wide
        $pwd2 = "-mhe=on" ascii wide nocase
        $stg1 = "\\Temp\\" ascii wide nocase
        $stg2 = "$env:TEMP" ascii wide nocase
        $stg3 = "%TEMP%" ascii wide nocase
        $stg4 = "\\Users\\Public\\" ascii wide nocase
        $tgt1 = "client" ascii wide nocase
        $tgt2 = "export" ascii wide nocase
        $tgt3 = "api_keys" ascii wide nocase
        $tgt4 = "keys" ascii wide nocase
        $tgt5 = "credentials" ascii wide nocase
        $tgt6 = "vault" ascii wide nocase
        $tgt7 = "secrets" ascii wide nocase

    condition:
        (any of ($z1, $z2, $z3) and ($pwd1 or $pwd2) and (any of ($stg*) or any of ($tgt*)))
        or (($z4 or $z5) and any of ($stg*) and any of ($tgt*))
}
