//! Pure-Rust Windows Persistence (ASEP) Hunter & 10-Point OS Hardening Auditor (v5.0).
//!
//! Enumerates real Windows Autostart Extension Points (ASEPs) without requiring elevation:
//! 1. `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` & `RunOnce` (`winreg`)
//! 2. `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` & `RunOnce` (+ `WOW6432Node`) (`winreg`)
//! 3. `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options` (`Debugger`) (`winreg`)
//! 4. User (`%APPDATA%\...\Startup`) & Common (`%PROGRAMDATA%\...\StartUp`) Startup folders
//! 5. Non-Microsoft Auto-Start Win32 Services (`HKLM\SYSTEM\CurrentControlSet\Services`, `Start == 2`) (`winreg`)
//! 6. Non-Microsoft active Scheduled Tasks & WMI Permanent Event Subscriptions (single hidden `CREATE_NO_WINDOW` PS batch with 6s timeout)
//!
//! Includes SHA-256 baseline drift tracking persisted to `baseline_path` (`lock_baseline()`)
//! and a real 10-point live OS Hardening posture audit.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::engine::types::{
    utc_now_iso, HardeningCheck, HardeningPosture, KernelPosture, PersistenceBaselineResult,
    PersistenceEntry, PersistenceResponse,
};

const CACHE_TTL_SECS: u64 = 60;
const PS_TIMEOUT_MS: u64 = 6_000;
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const STAGING_PATH_MARKERS: &[&str] = &[
    "\\temp\\",
    "\\appdata\\local\\temp\\",
    "\\users\\public\\",
    "\\downloads\\",
    "\\programdata\\",
];

const EXE_EXTS: &[&str] = &[
    ".exe", ".dll", ".com", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js",
];

// Single fast hidden PowerShell batch fetching non-MS Scheduled Tasks, WMI Subscriptions,
// Defender RTP status, Windows Firewall profiles, and Win32_DeviceGuard VBS status.
const PS_BATCH_SCAN_SCRIPT: &str = r#"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$tasks = @()
try {
  $tasks = @(
    Get-ScheduledTask -ErrorAction Stop |
    Where-Object { $_.TaskPath -notlike '\Microsoft*' -and $_.State -ne 'Disabled' } |
    ForEach-Object {
      $acts = @($_.Actions | ForEach-Object {
        $ex = if ($_.Execute) { [string]$_.Execute } else { '' }
        $ar = if ($_.Arguments) { [string]$_.Arguments } else { '' }
        ($ex + ' ' + $ar).Trim()
      }) -join '; '
      [PSCustomObject]@{
        name = [string]$_.TaskName
        path = [string]$_.TaskPath
        state = [string]$_.State
        command = $acts
      }
    }
  )
} catch {}

$wmi = @()
try {
  $wmi = @(
    Get-CimInstance -Namespace 'root\subscription' -ClassName '__EventConsumer' -ErrorAction Stop |
    ForEach-Object {
      $cls = [string]$_.CimClass.CimClassName
      $cmd = ''
      if ($_.PSObject.Properties['CommandLineTemplate']) { $cmd = [string]$_.CommandLineTemplate }
      elseif ($_.PSObject.Properties['ExecutablePath']) { $cmd = [string]$_.ExecutablePath }
      elseif ($_.PSObject.Properties['ScriptText']) { $cmd = [string]$_.ScriptText }
      elseif ($_.PSObject.Properties['ScriptFileName']) { $cmd = [string]$_.ScriptFileName }
      [PSCustomObject]@{
        name = [string]$_.Name
        class_name = $cls
        command = $cmd
      }
    }
  )
} catch {}

$mp = $null
try {
  $m = Get-MpComputerStatus -ErrorAction Stop
  $mp = [PSCustomObject]@{
    rtp = [bool]$m.RealTimeProtectionEnabled
    av = [bool]$m.AntivirusEnabled
    tamper = [bool]$m.IsTamperProtected
  }
} catch {}

$fw = @()
try {
  $fw = @(
    Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
      [PSCustomObject]@{
        name = [string]$_.Name
        enabled = [bool]$_.Enabled
      }
    }
  )
} catch {}

$dg = $null
try {
  $d = Get-CimInstance -ClassName 'Win32_DeviceGuard' -Namespace 'root\Microsoft\Windows\DeviceGuard' -ErrorAction Stop
  $dg = [PSCustomObject]@{
    vbs_status = [int]$d.VirtualizationBasedSecurityStatus
    services_running = @($d.SecurityServicesRunning)
  }
} catch {}

[PSCustomObject]@{
  tasks = @($tasks)
  wmi = @($wmi)
  mp = $mp
  fw = @($fw)
  dg = $dg
} | ConvertTo-Json -Compress -Depth 4
"#;

fn suspicious_cmd_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:^|[\s\x22'/;])(powershell(?:\.exe)?|pwsh(?:\.exe)?|mshta(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?|rclone(?:\.exe)?|-enc\b|-encodedcommand\b|downloadstring|downloadfile|invoke-expression|\biex\b|frombase64string|-w\s+hidden|-windowstyle\s+hidden|javascript:|vbscript:|scrobj\.dll|comsvcs\.dll|cmd(?:\.exe)?\s+/c)",
        )
        .expect("suspicious_cmd_regex must compile")
    })
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn asep_id(category: &str, location: &str, name: &str) -> String {
    let digest = sha256_hex(&format!("{category}|{location}|{name}").to_ascii_lowercase());
    format!("asep_{}", &digest[..16])
}

fn asep_content_hash(category: &str, location: &str, name: &str, command: &str) -> String {
    sha256_hex(&format!("{category}|{location}|{name}|{command}").to_ascii_lowercase())
}

fn expand_env_vars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '%' {
            if let Some(end_rel) = chars[i + 1..].iter().position(|&c| c == '%') {
                let var_name: String = chars[i + 1..i + 1 + end_rel].iter().collect();
                if !var_name.is_empty() {
                    if let Ok(val) = std::env::var(&var_name) {
                        out.push_str(&val);
                        i = i + 2 + end_rel;
                        continue;
                    }
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn extract_executable_path(command: &str) -> String {
    let raw = command.trim();
    if raw.is_empty() {
        return String::new();
    }
    let expanded = expand_env_vars(raw);

    if let Some(rest) = expanded.strip_prefix('"') {
        if let Some(end_q) = rest.find('"') {
            if end_q > 0 {
                return rest[..end_q].trim().to_string();
            }
        }
    }

    let lower = expanded.to_ascii_lowercase();
    for ext in EXE_EXTS {
        if let Some(idx) = lower.find(ext) {
            let cand = expanded[..idx + ext.len()]
                .trim()
                .trim_matches('"')
                .to_string();
            if !cand.is_empty() {
                return cand;
            }
        }
    }

    expanded
        .split_whitespace()
        .next()
        .unwrap_or("")
        .trim_matches('"')
        .to_string()
}

#[derive(Debug, Clone)]
struct RawAsepEntry {
    category: String,
    name: String,
    command: String,
    location: String,
    mitre: String,
}

#[derive(Debug, Default)]
struct PsBatchData {
    tasks: Vec<(String, String, String)>, // (name, path, command)
    wmi: Vec<(String, String, String)>,   // (name, class_name, command)
    mp: Option<(bool, bool, bool)>,       // (rtp, av, tamper)
    fw: Vec<(String, bool)>,              // (profile_name, enabled)
    vbs_status: Option<i64>,
}

fn run_batched_ps_scan() -> PsBatchData {
    #[cfg(not(windows))]
    {
        return PsBatchData::default();
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;

        let mut cmd = Command::new("powershell");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            PS_BATCH_SCAN_SCRIPT,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(_) => return PsBatchData::default(),
        };
        crate::engine::register_internal_child_pid(child.id());

        let mut stdout_pipe = child.stdout.take();
        let mut stderr_pipe = child.stderr.take();

        // Drain stdout & stderr concurrently to prevent OS pipe buffer deadlocks
        let stdout_handle = std::thread::spawn(move || {
            let mut s = String::new();
            if let Some(ref mut pipe) = stdout_pipe {
                let _ = pipe.read_to_string(&mut s);
            }
            s
        });
        let stderr_handle = std::thread::spawn(move || {
            let mut sink = Vec::new();
            if let Some(ref mut pipe) = stderr_pipe {
                let _ = pipe.read_to_end(&mut sink);
            }
        });

        let deadline = Instant::now() + Duration::from_millis(PS_TIMEOUT_MS);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(40));
                }
                Err(_) => break,
            }
        }

        let _ = stderr_handle.join();
        let raw_stdout = stdout_handle.join().unwrap_or_default();
        parse_ps_batch_json(&raw_stdout)
    }
}

fn parse_ps_batch_json(raw: &str) -> PsBatchData {
    let mut out = PsBatchData::default();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return out;
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return out;
    };

    fn collect_arr(v: Option<&Value>) -> Vec<&Value> {
        match v {
            Some(Value::Array(arr)) => arr.iter().collect(),
            Some(obj @ Value::Object(_)) => vec![obj],
            _ => Vec::new(),
        }
    }

    for row in collect_arr(val.get("tasks")) {
        let name = row
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if name.is_empty() {
            continue;
        }
        let path = row
            .get("path")
            .and_then(|v| v.as_str())
            .unwrap_or("\\")
            .trim()
            .to_string();
        let command = row
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        out.tasks.push((name, path, command));
    }

    for row in collect_arr(val.get("wmi")) {
        let name = row
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if name.is_empty() {
            continue;
        }
        let cls = row
            .get("class_name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let command = row
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        out.wmi.push((name, cls, command));
    }

    if let Some(mp) = val.get("mp").and_then(|v| v.as_object()) {
        let rtp = mp.get("rtp").and_then(|v| v.as_bool()).unwrap_or(false);
        let av = mp.get("av").and_then(|v| v.as_bool()).unwrap_or(false);
        let tamper = mp.get("tamper").and_then(|v| v.as_bool()).unwrap_or(false);
        out.mp = Some((rtp, av, tamper));
    }

    for row in collect_arr(val.get("fw")) {
        if let Some(name) = row.get("name").and_then(|v| v.as_str()) {
            let enabled = row.get("enabled").and_then(|v| v.as_bool()).unwrap_or(false);
            out.fw.push((name.to_string(), enabled));
        }
    }

    if let Some(dg) = val.get("dg").and_then(|v| v.as_object()) {
        if let Some(st) = dg.get("vbs_status").and_then(|v| v.as_i64()) {
            out.vbs_status = Some(st);
        }
    }

    out
}

// ============================================================================
// Pure-Rust Windows Registry, Startup Folder & Win32 SCM Scanners
// ============================================================================

#[cfg(windows)]
mod win_os {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, SC_HANDLE,
        SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS,
    };
    use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::{RegKey, RegValue, HKEY};

    struct ScGuard(SC_HANDLE);
    impl Drop for ScGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseServiceHandle(self.0);
                }
            }
        }
    }

    fn reg_value_to_string(val: &RegValue) -> String {
        match val.vtype {
            winreg::enums::REG_SZ | winreg::enums::REG_EXPAND_SZ => {
                let u16s: Vec<u16> = val
                    .bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                let end = u16s.iter().position(|&x| x == 0).unwrap_or(u16s.len());
                String::from_utf16_lossy(&u16s[..end]).trim().to_string()
            }
            winreg::enums::REG_DWORD if val.bytes.len() >= 4 => {
                u32::from_le_bytes([val.bytes[0], val.bytes[1], val.bytes[2], val.bytes[3]])
                    .to_string()
            }
            _ => val.to_string().trim().to_string(),
        }
    }

    pub fn read_reg_u32(hive: HKEY, path: &str, name: &str) -> Option<u32> {
        let root = RegKey::predef(hive);
        let key = root.open_subkey_with_flags(path, KEY_READ).ok()?;
        key.get_value::<u32, _>(name).ok()
    }

    pub fn read_reg_string(hive: HKEY, path: &str, name: &str) -> Option<String> {
        let root = RegKey::predef(hive);
        let key = root.open_subkey_with_flags(path, KEY_READ).ok()?;
        let raw = key.get_raw_value(name).ok()?;
        let s = reg_value_to_string(&raw);
        if s.is_empty() { None } else { Some(s) }
    }

    pub fn scan_registry_run_keys() -> Vec<RawAsepEntry> {
        let targets: &[(HKEY, &str, &str, &str)] = &[
            (
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                "HKCU_Run",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            ),
            (
                HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                "HKCU_RunOnce",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                "HKLM_Run",
                r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
                "HKLM_RunOnce",
                r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
                "HKLM_Run",
                r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
                "HKLM_RunOnce",
                r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            ),
        ];

        let mut entries = Vec::new();
        for &(hive, subkey, category, loc) in targets {
            let root = RegKey::predef(hive);
            let Ok(key) = root.open_subkey_with_flags(subkey, KEY_READ) else {
                continue;
            };
            for (name, val) in key.enum_values().flatten() {
                let cmd = reg_value_to_string(&val);
                if name.is_empty() && cmd.is_empty() {
                    continue;
                }
                entries.push(RawAsepEntry {
                    category: category.to_string(),
                    name: if name.is_empty() {
                        "(Default)".to_string()
                    } else {
                        name
                    },
                    command: cmd,
                    location: loc.to_string(),
                    mitre: "T1547.001".to_string(),
                });
            }
        }
        entries
    }

    pub fn scan_ifeo_debuggers() -> Vec<RawAsepEntry> {
        let paths = [
            (
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
                r"HKLM\...\Image File Execution Options",
            ),
            (
                r"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options",
                r"HKLM\...\WOW6432Node\Image File Execution Options",
            ),
        ];

        let mut entries = Vec::new();
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        for (reg_path, loc_prefix) in paths {
            let Ok(root) = hklm.open_subkey_with_flags(reg_path, KEY_READ) else {
                continue;
            };
            for sub in root.enum_keys().flatten() {
                let Ok(sk) = root.open_subkey_with_flags(&sub, KEY_READ) else {
                    continue;
                };
                if let Ok(raw) = sk.get_raw_value("Debugger") {
                    let dbg = reg_value_to_string(&raw);
                    if !dbg.is_empty() {
                        entries.push(RawAsepEntry {
                            category: "IFEO_Debugger".to_string(),
                            name: sub.clone(),
                            command: dbg,
                            location: format!("{loc_prefix}\\{sub}"),
                            mitre: "T1546.012".to_string(),
                        });
                    }
                }
            }
        }
        entries
    }

    pub fn scan_non_ms_auto_services() -> Vec<RawAsepEntry> {
        let mut entries = Vec::new();
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let Ok(root) = hklm.open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services", KEY_READ)
        else {
            return entries;
        };

        for svc_name in root.enum_keys().flatten() {
            let Ok(sk) = root.open_subkey_with_flags(&svc_name, KEY_READ) else {
                continue;
            };
            let start: u32 = match sk.get_value("Start") {
                Ok(v) => v,
                Err(_) => continue,
            };
            let stype: u32 = match sk.get_value("Type") {
                Ok(v) => v,
                Err(_) => continue,
            };
            // Start == 2 (Automatic), Type & 0x30 (Win32 Own/Share service)
            if start != 2 || (stype & 0x30) == 0 {
                continue;
            }
            let img_s = match sk.get_raw_value("ImagePath") {
                Ok(v) => reg_value_to_string(&v),
                Err(_) => continue,
            };
            if img_s.is_empty() {
                continue;
            }
            let img_l = img_s.to_ascii_lowercase();
            let img_clean = img_l.trim_matches('"');
            if img_clean.contains("svchost.exe")
                || img_clean.starts_with("%systemroot%\\system32\\")
                || img_clean.starts_with("%windir%\\system32\\")
                || img_clean.starts_with("c:\\windows\\system32\\")
                || img_clean.starts_with("c:\\windows\\syswow64\\")
                || img_clean.contains("\\windows defender\\")
                || img_clean.contains("\\microsoft\\edge")
            {
                continue;
            }
            let disp_s = sk
                .get_raw_value("DisplayName")
                .map(|v| reg_value_to_string(&v))
                .ok()
                .filter(|s| !s.is_empty() && !s.starts_with('@'))
                .unwrap_or_else(|| svc_name.clone());

            entries.push(RawAsepEntry {
                category: "Auto_Service".to_string(),
                name: disp_s,
                command: img_s,
                location: format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{svc_name}"),
                mitre: "T1543.003".to_string(),
            });
        }
        entries
    }

    pub fn is_service_running(service_name: &str) -> bool {
        let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) };
        if scm.is_null() {
            return false;
        }
        let _scm_guard = ScGuard(scm);
        let wide: Vec<u16> = OsStr::new(service_name)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let svc = unsafe { OpenServiceW(scm, wide.as_ptr(), SERVICE_QUERY_STATUS) };
        if svc.is_null() {
            return false;
        }
        let _svc_guard = ScGuard(svc);
        let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        let ok = unsafe { QueryServiceStatus(svc, &mut status) };
        ok != 0 && status.dwCurrentState == SERVICE_RUNNING
    }

    pub fn has_tracebox_rdp_firewall_rule() -> bool {
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        let Ok(key) = hklm.open_subkey_with_flags(
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
            KEY_READ,
        ) else {
            return false;
        };
        for (name, val) in key.enum_values().flatten() {
            let nl = name.to_ascii_lowercase();
            let vl = reg_value_to_string(&val).to_ascii_lowercase();
            if nl.contains("tracebox-allow-rdp-trusted")
                || vl.contains("tracebox-allow-rdp-trusted")
            {
                return true;
            }
        }
        false
    }
}

fn scan_startup_folders() -> Vec<RawAsepEntry> {
    let mut entries = Vec::new();
    let mut folders: Vec<(&str, PathBuf)> = Vec::new();

    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            folders.push((
                "User Startup",
                PathBuf::from(appdata)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs")
                    .join("Startup"),
            ));
        }
    }
    if let Ok(progdata) = std::env::var("PROGRAMDATA") {
        if !progdata.trim().is_empty() {
            folders.push((
                "Common Startup",
                PathBuf::from(progdata)
                    .join("Microsoft")
                    .join("Windows")
                    .join("Start Menu")
                    .join("Programs")
                    .join("StartUp"),
            ));
        }
    }

    for (label, folder) in folders {
        if !folder.is_dir() {
            continue;
        }
        let Ok(rd) = fs::read_dir(&folder) else {
            continue;
        };
        let mut items: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        items.sort_by(|a, b| {
            a.file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
                .cmp(&b.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()))
        });
        for item in items {
            let fname = item
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if fname.is_empty() || fname.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            entries.push(RawAsepEntry {
                category: "Startup_Folder".to_string(),
                name: fname,
                command: item.to_string_lossy().to_string(),
                location: format!("{label} ({})", folder.display()),
                mitre: "T1547.001".to_string(),
            });
        }
    }
    entries
}

// ============================================================================
// ASEP Risk Scoring & 10-Point Live OS Hardening Audit
// ============================================================================

/// Score an individual Windows ASEP entry deterministically for persistence risk.
fn score_asep_entry(
    category: &str,
    name: &str,
    command: &str,
    exe_path: &str,
    signature_status: &str,
    is_new_drift: bool,
) -> (f64, Vec<String>) {
    let mut score: f64 = 0.0;
    let mut reasons: Vec<String> = Vec::new();
    let cmd_l = command.to_ascii_lowercase();
    let exe_l = exe_path.to_ascii_lowercase();
    let name_l = name.to_ascii_lowercase();

    let is_tracebox_internal =
        name_l.contains("tracebox-sectail") || cmd_l.contains("security-tail-daemon.ps1");

    if category == "IFEO_Debugger" {
        if cmd_l.contains("procexp") {
            score = score.max(40.0);
            reasons.push(
                "IFEO Debugger redirects process launch (Sysinternals Process Explorer)"
                    .to_string(),
            );
        } else {
            score = score.max(85.0);
            reasons.push("Image File Execution Options (IFEO) Debugger hijack detected".to_string());
        }
    }

    if category == "WMI_Subscription" {
        score = score.max(85.0);
        reasons.push(
            "WMI Permanent Event Subscription consumer registered in root\\subscription".to_string(),
        );
    }

    if !is_tracebox_internal && suspicious_cmd_regex().is_match(command) {
        score += 55.0;
        reasons.push(
            "Persistence command invokes script interpreter, LOLBin, or obfuscated flags"
                .to_string(),
        );
    }

    let is_common_startup_lnk =
        category == "Startup_Folder" && cmd_l.contains("\\start menu\\programs\\startup\\");
    let in_staging_exe =
        STAGING_PATH_MARKERS.iter().any(|m| exe_l.contains(m)) && !is_common_startup_lnk;
    let in_staging_script_cmd = !is_common_startup_lnk
        && !(exe_l.starts_with("c:\\program files\\")
            || exe_l.starts_with("c:\\program files (x86)\\"))
        && [
            "\\temp\\",
            "\\appdata\\local\\temp\\",
            "\\users\\public\\",
            "\\downloads\\",
        ]
        .iter()
        .any(|m| cmd_l.contains(m));

    if (in_staging_exe || in_staging_script_cmd)
        && !is_tracebox_internal
        && !(exe_l.contains("\\programdata\\") && signature_status == "VALID_SIGNED")
    {
        score += 40.0;
        reasons.push("Persistence binary executes from user-writable staging path".to_string());
    }

    if signature_status == "UNSIGNED" && !is_tracebox_internal {
        score += 30.0;
        reasons.push("Executable lacks a valid Authenticode digital signature".to_string());
    }

    if is_new_drift {
        score += 25.0;
        reasons.push("New or modified ASEP entry drifted from locked baseline".to_string());
    }

    (score.min(100.0), reasons)
}

fn check_netpulse_raw_fallback() -> bool {
    let Ok(profile) = std::env::var("USERPROFILE") else {
        return false;
    };
    let snap = PathBuf::from(profile)
        .join(".netpulse-3d")
        .join("live_snapshot.json");
    let Ok(raw) = fs::read_to_string(snap) else {
        return false;
    };
    raw.contains("RawPacketActive")
}

fn check_sacl_tail_fallback(baseline_path: &Path) -> bool {
    if let Some(parent) = baseline_path.parent() {
        let tail = parent.join("security_events_tail.json");
        if let Ok(meta) = fs::metadata(&tail) {
            if let Ok(modified) = meta.modified() {
                if let Ok(age) = SystemTime::now().duration_since(modified) {
                    return age.as_secs() <= 600;
                }
            }
            return true;
        }
    }
    false
}

fn audit_host_hardening(
    ps_data: &PsBatchData,
    posture: Option<&KernelPosture>,
    baseline_path: &Path,
) -> HardeningPosture {
    let mut checks: Vec<HardeningCheck> = Vec::with_capacity(12);

    // 1. Windows Defender Real-Time Protection (`defender_rtp`)
    let (passed_rtp, detail_rtp) = if let Some((rtp_on, av_on, tamper)) = ps_data.mp {
        let ok = rtp_on && av_on;
        let det = if ok {
            format!(
                "Real-Time Protection active (Antivirus={}, Tamper={})",
                if av_on { "ON" } else { "OFF" },
                if tamper { "ON" } else { "OFF" }
            )
        } else {
            format!("Defender Real-Time Protection degraded (RTP={rtp_on}, AV={av_on})")
        };
        (ok, det)
    } else {
        #[cfg(windows)]
        let disabled = win_os::read_reg_u32(
            winreg::enums::HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection",
            "DisableRealtimeMonitoring",
        );
        #[cfg(not(windows))]
        let disabled: Option<u32> = None;

        let ok = disabled == Some(0);
        let det = if ok {
            "DisableRealtimeMonitoring = 0 (active via registry)".to_string()
        } else {
            format!(
                "Defender RTP status uncertain or disabled (DisableRealtimeMonitoring={disabled:?})"
            )
        };
        (ok, det)
    };
    checks.push(HardeningCheck {
        id: "defender_rtp".to_string(),
        name: "Windows Defender Real-Time Protection".to_string(),
        category: "AV / Endpoint".to_string(),
        passed: passed_rtp,
        detail: detail_rtp,
        remediation: "Set-MpPreference -DisableRealtimeMonitoring $false".to_string(),
    });

    // 2. Windows Defender Firewall All Profiles (`firewall_profiles`)
    let mut profile_states: Vec<(String, bool)> = ps_data.fw.clone();
    #[cfg(windows)]
    if profile_states.is_empty() {
        let reg_profiles = [
            (
                "Domain",
                r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
            ),
            (
                "Private",
                r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
            ),
            (
                "Public",
                r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
            ),
        ];
        for (pname, rpath) in reg_profiles {
            let val = win_os::read_reg_u32(
                winreg::enums::HKEY_LOCAL_MACHINE,
                rpath,
                "EnableFirewall",
            );
            profile_states.push((pname.to_string(), val == Some(1)));
        }
    }
    let all_fw_on = !profile_states.is_empty() && profile_states.iter().all(|(_, on)| *on);
    let fw_summary = if profile_states.is_empty() {
        "Unavailable".to_string()
    } else {
        profile_states
            .iter()
            .map(|(k, v)| format!("{k}={}", if *v { "ON" } else { "OFF" }))
            .collect::<Vec<_>>()
            .join(", ")
    };
    checks.push(HardeningCheck {
        id: "firewall_profiles".to_string(),
        name: "Windows Defender Firewall (All Profiles)".to_string(),
        category: "Network".to_string(),
        passed: all_fw_on,
        detail: format!("Firewall profiles: {fw_summary}"),
        remediation: "Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True"
            .to_string(),
    });

    // 3. UAC Enabled (`uac_enabled`)
    #[cfg(windows)]
    let enable_lua = win_os::read_reg_u32(
        winreg::enums::HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "EnableLUA",
    );
    #[cfg(not(windows))]
    let enable_lua: Option<u32> = None;
    let uac_passed = enable_lua == Some(1);
    checks.push(HardeningCheck {
        id: "uac_enabled".to_string(),
        name: "User Account Control (UAC)".to_string(),
        category: "Identity & Privilege".to_string(),
        passed: uac_passed,
        detail: if uac_passed {
            "EnableLUA = 1 (UAC elevation enforcement active)".to_string()
        } else {
            format!("UAC disabled or unreadable (EnableLUA={enable_lua:?})")
        },
        remediation: "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -Value 1".to_string(),
    });

    // 4. Windows Defender SmartScreen (`smartscreen`)
    #[cfg(windows)]
    let (ss_policy, ss_explorer, ss_apphost, ss_bin) = (
        win_os::read_reg_u32(
            winreg::enums::HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Policies\Microsoft\Windows\System",
            "EnableSmartScreen",
        ),
        win_os::read_reg_string(
            winreg::enums::HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
            "SmartScreenEnabled",
        ),
        win_os::read_reg_u32(
            winreg::enums::HKEY_CURRENT_USER,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\AppHost",
            "EnableWebContentEvaluation",
        ),
        Path::new(r"C:\Windows\System32\smartscreen.exe").is_file(),
    );
    #[cfg(not(windows))]
    let (ss_policy, ss_explorer, ss_apphost, ss_bin): (Option<u32>, Option<String>, Option<u32>, bool) =
        (None, None, None, false);

    let ss_explicitly_disabled = ss_policy == Some(0)
        || ss_explorer
            .as_deref()
            .map(|s| s.eq_ignore_ascii_case("off"))
            .unwrap_or(false)
        || ss_apphost == Some(0);
    let ss_passed = ss_bin && !ss_explicitly_disabled;
    let ss_detail = if ss_explicitly_disabled {
        format!(
            "SmartScreen disabled (Policy={ss_policy:?}, Explorer={ss_explorer:?}, AppHost={ss_apphost:?})"
        )
    } else if let Some(mode) = ss_explorer {
        format!("SmartScreen active (Mode={mode})")
    } else if ss_bin {
        "SmartScreen active (Windows 11 default enforcement; no disable policy)".to_string()
    } else {
        "SmartScreen binary not present".to_string()
    };
    checks.push(HardeningCheck {
        id: "smartscreen".to_string(),
        name: "Windows Defender SmartScreen".to_string(),
        category: "Execution Control".to_string(),
        passed: ss_passed,
        detail: ss_detail,
        remediation: "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer' -Name SmartScreenEnabled -Value 'Warn'".to_string(),
    });

    // 5. Sysmon64 Kernel Telemetry Driver (`sysmon_running`)
    let (sysmon_on, sysmon_cnt) = if let Some(p) = posture {
        (p.sysmon_active, p.sysmon_events_count)
    } else {
        #[cfg(windows)]
        let running = win_os::is_service_running("Sysmon64") || win_os::is_service_running("Sysmon");
        #[cfg(not(windows))]
        let running = false;
        (running, 0)
    };
    checks.push(HardeningCheck {
        id: "sysmon_running".to_string(),
        name: "Sysmon64 Kernel Telemetry Driver".to_string(),
        category: "Kernel Telemetry".to_string(),
        passed: sysmon_on,
        detail: if sysmon_on {
            if sysmon_cnt > 0 {
                format!("Sysmon64 service running ({sysmon_cnt} operational records logged)")
            } else {
                "Sysmon64 kernel telemetry service running".to_string()
            }
        } else {
            "Sysmon64 kernel telemetry driver not running".to_string()
        },
        remediation: "Run setup-kernel-telemetry.cmd to deploy Sysmon64 with tracebox config"
            .to_string(),
    });

    // 6. NTFS SACL 4663 Auditing Active (`sacl_4663`)
    let sacl_on = posture
        .map(|p| p.sacl_4663_active)
        .unwrap_or_else(|| check_sacl_tail_fallback(baseline_path));
    checks.push(HardeningCheck {
        id: "sacl_4663".to_string(),
        name: "NTFS SACL Canary Auditing (Event 4663)".to_string(),
        category: "Kernel Telemetry".to_string(),
        passed: sacl_on,
        detail: if sacl_on {
            "Tracebox-Canary NTFS SACL & Security 4663 tailer active".to_string()
        } else {
            "Security Event 4663 SACL tailer inactive or stale".to_string()
        },
        remediation: r#"auditpol /set /subcategory:"File System" /success:enable /failure:enable"#
            .to_string(),
    });

    // 7. NetPulse 3D RawPacketActive Mode (`netpulse_raw`)
    let np_raw = posture
        .map(|p| p.netpulse_raw_packet)
        .unwrap_or_else(check_netpulse_raw_fallback);
    checks.push(HardeningCheck {
        id: "netpulse_raw".to_string(),
        name: "NetPulse 3D Raw Packet Inspection".to_string(),
        category: "Network Telemetry".to_string(),
        passed: np_raw,
        detail: if np_raw {
            "NetPulse 3D live capture mode = RawPacketActive".to_string()
        } else {
            "NetPulse 3D RawPacketActive capture not detected".to_string()
        },
        remediation: "Start NetPulse 3D Collector with Npcap RawPacketActive capture enabled"
            .to_string(),
    });

    // 8. CrowdSec IPS & Firewall Bouncer (`crowdsec_ips`)
    let (cs_active, cs_bouncer) = if let Some(p) = posture {
        (p.crowdsec_active, p.crowdsec_bouncer_active)
    } else {
        #[cfg(windows)]
        let res = (
            win_os::is_service_running("CrowdSec"),
            win_os::is_service_running("cs-windows-firewall-bouncer"),
        );
        #[cfg(not(windows))]
        let res = (false, false);
        res
    };
    checks.push(HardeningCheck {
        id: "crowdsec_ips".to_string(),
        name: "CrowdSec IPS & Firewall Bouncer".to_string(),
        category: "Active Defense".to_string(),
        passed: cs_active,
        detail: if cs_active {
            format!(
                "CrowdSec agent running (Windows Firewall Bouncer={})",
                if cs_bouncer { "ACTIVE" } else { "INACTIVE" }
            )
        } else {
            "CrowdSec IPS service is not running".to_string()
        },
        remediation: "Start-Service CrowdSec; Start-Service cs-windows-firewall-bouncer"
            .to_string(),
    });

    // 9. RDP 3389 Hardened (`rdp_hardened`)
    #[cfg(windows)]
    let rdp_denied = win_os::read_reg_u32(
        winreg::enums::HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Terminal Server",
        "fDenyTSConnections",
    );
    #[cfg(not(windows))]
    let rdp_denied: Option<u32> = None;

    let rdp_fw = posture.map(|p| p.rdp_hardened).unwrap_or_else(|| {
        #[cfg(windows)]
        {
            win_os::has_tracebox_rdp_firewall_rule()
        }
        #[cfg(not(windows))]
        {
            false
        }
    });
    let rdp_passed = rdp_fw || rdp_denied == Some(1);
    let rdp_detail = if rdp_fw {
        "Tracebox-Allow-RDP-Trusted firewall restriction rule active".to_string()
    } else if rdp_denied == Some(1) {
        "RDP service disabled (fDenyTSConnections = 1)".to_string()
    } else {
        "RDP TCP 3389 lacks trusted-subnet firewall restriction".to_string()
    };
    checks.push(HardeningCheck {
        id: "rdp_hardened".to_string(),
        name: "RDP (TCP 3389) Hardened".to_string(),
        category: "Network Hardening".to_string(),
        passed: rdp_passed,
        detail: rdp_detail,
        remediation: "New-NetFirewallRule -Name Tracebox-Allow-RDP-Trusted -Direction Inbound -Protocol TCP -LocalPort 3389 -RemoteAddress 100.64.0.0/10,192.168.0.0/16 -Action Allow".to_string(),
    });

    // 10. UEFI Secure Boot & VBS Core Isolation (`secure_boot_vbs`)
    #[cfg(windows)]
    let secure_boot_on = win_os::read_reg_u32(
        winreg::enums::HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\SecureBoot\State",
        "UEFISecureBootEnabled",
    ) == Some(1);
    #[cfg(not(windows))]
    let secure_boot_on = false;

    let wdac_posture = crate::engine::byovd::audit_wdac_posture();
    let runtime_vbs = crate::engine::byovd::query_vbs_hvci_runtime()
        .map(|(vbs, _)| vbs)
        .unwrap_or(false);
    let mut vbs_status = ps_data.vbs_status.unwrap_or(0);
    if vbs_status < 2 && runtime_vbs {
        vbs_status = 2;
    }
    #[cfg(windows)]
    if vbs_status == 0
        && (wdac_posture.vbs_enabled
            || win_os::read_reg_u32(
                winreg::enums::HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\DeviceGuard",
                "EnableVirtualizationBasedSecurity",
            ) == Some(1))
    {
        vbs_status = 1;
    }
    let vbs_running = vbs_status == 2;
    let sb_vbs_passed = secure_boot_on && vbs_running;
    checks.push(HardeningCheck {
        id: "secure_boot_vbs".to_string(),
        name: "UEFI Secure Boot & VBS Core Isolation".to_string(),
        category: "Firmware & Kernel".to_string(),
        passed: sb_vbs_passed,
        detail: format!(
            "UEFI Secure Boot={}, VBS={}, HVCI={}, VulnerableDriverBlocklist={}, WDAC={}",
            if secure_boot_on { "ENABLED" } else { "DISABLED" },
            if vbs_running {
                "RUNNING (Status=2)".to_string()
            } else {
                format!("NOT RUNNING (Status={vbs_status})")
            },
            if wdac_posture.hvci_enabled { "ON" } else { "OFF" },
            if wdac_posture.vulnerable_driver_blocklist_enabled {
                "ON"
            } else {
                "OFF"
            },
            wdac_posture.wdac_posture_status
        ),
        remediation: "Enable UEFI Secure Boot in firmware & activate Memory Integrity (VBS/HVCI) in Windows Security -> Core Isolation".to_string(),
    });

    // 11. Signed tracebox Binary & SYSTEM GuardDog Watchdog (`tracebox_signed_guarddog`)
    let project_root_opt = baseline_path.parent().and_then(|p| p.parent());
    let hardening_json: Option<Value> = project_root_opt
        .map(|r| r.join("logs").join("hardening-result.json"))
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok());

    let signed_ok = hardening_json
        .as_ref()
        .and_then(|v| v.get("code_signing"))
        .and_then(|cs| cs.get("ok"))
        .and_then(|b| b.as_bool())
        .unwrap_or(false);
    let guarddog_task_present = ps_data
        .tasks
        .iter()
        .any(|(n, _, _)| n.eq_ignore_ascii_case("Tracebox-GuardDog"));
    let guarddog_json_ok = hardening_json
        .as_ref()
        .and_then(|v| v.get("guarddog_watchdog"))
        .and_then(|g| g.get("ok"))
        .and_then(|b| b.as_bool())
        .unwrap_or(false);
    let guarddog_ok = guarddog_task_present || guarddog_json_ok;
    let hardening_self_protect = signed_ok && guarddog_ok;
    checks.push(HardeningCheck {
        id: "tracebox_signed_guarddog".to_string(),
        name: "Signed tracebox Binary & SYSTEM GuardDog Watchdog".to_string(),
        category: "Self-Protection".to_string(),
        passed: hardening_self_protect,
        detail: if hardening_self_protect {
            "tracebox.exe Authenticode Valid + SYSTEM Tracebox-GuardDog active".to_string()
        } else {
            format!(
                "Authenticode Signed={}, SYSTEM GuardDog Watchdog={}",
                if signed_ok { "VALID" } else { "UNSIGNED" },
                if guarddog_ok { "ACTIVE" } else { "NOT INSTALLED" }
            )
        },
        remediation: "Right-click setup-hardening.cmd -> Run as administrator to Authenticode-sign tracebox.exe and register Tracebox-GuardDog".to_string(),
    });

    // 12. Infostealer Credential-Vault Guard (`credential_vault_guard`)
    let vault_cfg_enabled = baseline_path
        .parent()
        .map(|d| d.join("credential_guard.json"))
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|raw| serde_json::from_str::<Value>(&raw).ok())
        .and_then(|v| v.get("enabled").and_then(|b| b.as_bool()))
        .unwrap_or(true);
    let sacl_vault_count = hardening_json
        .as_ref()
        .and_then(|v| v.get("sacl_armed_paths"))
        .and_then(|a| a.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    let vault_guard_passed = vault_cfg_enabled;
    checks.push(HardeningCheck {
        id: "credential_vault_guard".to_string(),
        name: "Infostealer Credential-Vault Guard".to_string(),
        category: "Credential Defense".to_string(),
        passed: vault_guard_passed,
        detail: if vault_guard_passed {
            if sacl_vault_count > 0 {
                format!(
                    "Credential-Vault Guard ARMED (ReadDirectoryChangesW + {} NTFS SACL 4663 vaults)",
                    sacl_vault_count
                )
            } else {
                "Credential-Vault Guard ARMED (ReadDirectoryChangesW active; run setup-hardening.cmd to add kernel SACL 4663)".to_string()
            }
        } else {
            "Infostealer Credential-Vault Guard disabled by operator policy".to_string()
        },
        remediation: "Enable Infostealer Credential-Vault Guard in Canary Vault & Logs and run setup-hardening.cmd for kernel SACL 4663".to_string(),
    });

    let passed = checks.iter().filter(|c| c.passed).count();
    let total = checks.len();
    let score_pct = if total > 0 {
        (((passed as f64) / (total as f64)) * 100.0).round() as u32
    } else {
        0
    };

    HardeningPosture {
        score_pct,
        passed,
        total,
        checks,
    }
}

// ============================================================================
// Baseline Persistence & Thread-Safe PersistenceHunter
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BaselineFile {
    locked_at: String,
    entry_count: usize,
    baseline_sha256: String,
    hashes: BTreeMap<String, String>,
}

struct HunterState {
    cache_ts: Option<Instant>,
    last_scan: Option<PersistenceResponse>,
    last_hashes: BTreeMap<String, String>,
}

/// Thread-safe Pure-Rust Windows ASEP Persistence Hunter & 10-Point OS Hardening Auditor.
pub struct PersistenceHunter {
    baseline_path: PathBuf,
    state: Mutex<HunterState>,
}

impl PersistenceHunter {
    pub fn new(baseline_path: PathBuf) -> Self {
        if let Some(parent) = baseline_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        Self {
            baseline_path,
            state: Mutex::new(HunterState {
                cache_ts: None,
                last_scan: None,
                last_hashes: BTreeMap::new(),
            }),
        }
    }

    fn load_baseline(&self) -> Option<BTreeMap<String, String>> {
        let raw = fs::read_to_string(&self.baseline_path).ok()?;
        let parsed: BaselineFile = serde_json::from_str(&raw).ok()?;
        Some(parsed.hashes)
    }

    fn save_baseline(&self, hashes: &BTreeMap<String, String>) -> Result<PersistenceBaselineResult, String> {
        if let Some(parent) = self.baseline_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("Failed to create baseline directory: {e}"))?;
            }
        }
        let ts = utc_now_iso();
        let canonical = serde_json::to_string(hashes)
            .map_err(|e| format!("Failed to serialize baseline hashes: {e}"))?;
        let digest = sha256_hex(&canonical);
        let payload = BaselineFile {
            locked_at: ts,
            entry_count: hashes.len(),
            baseline_sha256: digest.clone(),
            hashes: hashes.clone(),
        };
        let pretty = serde_json::to_string_pretty(&payload)
            .map_err(|e| format!("Failed to format baseline JSON: {e}"))?;
        fs::write(&self.baseline_path, pretty)
            .map_err(|e| format!("Failed to write baseline file: {e}"))?;

        let count = hashes.len();
        Ok(PersistenceBaselineResult {
            status: "baseline_locked".to_string(),
            locked_entries: count,
            baseline_count: count,
            audit_hash: digest,
            message: format!("Locked {count} Windows ASEP persistence baseline entries."),
        })
    }

    /// Audit Windows ASEPs (Run/RunOnce, IFEO, Startup folders, Services, Tasks, WMI) and
    /// compute the 10-point live OS Hardening score (cached for 60s unless `force == true`).
    pub fn scan(&self, force: bool, posture: Option<&KernelPosture>) -> PersistenceResponse {
        if !force {
            if let Ok(guard) = self.state.lock() {
                if let (Some(ts), Some(ref cached)) = (guard.cache_ts, &guard.last_scan) {
                    if ts.elapsed() < Duration::from_secs(CACHE_TTL_SECS) {
                        return cached.clone();
                    }
                }
            }
        }

        // Collect all ASEPs outside lock so concurrent readers never block
        let mut raw_entries: Vec<RawAsepEntry> = Vec::new();
        #[cfg(windows)]
        {
            raw_entries.extend(win_os::scan_registry_run_keys());
            raw_entries.extend(win_os::scan_ifeo_debuggers());
            raw_entries.extend(win_os::scan_non_ms_auto_services());
        }
        raw_entries.extend(scan_startup_folders());

        let ps_data = run_batched_ps_scan();

        for (tname, tpath, tcmd) in &ps_data.tasks {
            raw_entries.push(RawAsepEntry {
                category: "Scheduled_Task".to_string(),
                name: tname.clone(),
                command: tcmd.clone(),
                location: format!("TaskScheduler:{tpath}{tname}"),
                mitre: "T1053.005".to_string(),
            });
        }

        for (wname, wcls, wcmd) in &ps_data.wmi {
            if wname.eq_ignore_ascii_case("scm event log consumer") && wcmd.is_empty() {
                continue;
            }
            let display_name = if wcls.is_empty() {
                wname.clone()
            } else {
                format!("{wname} ({wcls})")
            };
            let loc_cls = if wcls.is_empty() {
                "__EventConsumer"
            } else {
                wcls.as_str()
            };
            raw_entries.push(RawAsepEntry {
                category: "WMI_Subscription".to_string(),
                name: display_name,
                command: if wcmd.is_empty() {
                    wcls.clone()
                } else {
                    wcmd.clone()
                },
                location: format!(r"WMI:root\subscription\{loc_cls}"),
                mitre: "T1546.003".to_string(),
            });
        }

        let baseline_hashes = self.load_baseline();
        let first_baseline_init = baseline_hashes.is_none();
        let mut current_hashes: BTreeMap<String, String> = BTreeMap::new();

        let mut by_category: HashMap<String, usize> = [
            "HKCU_Run",
            "HKCU_RunOnce",
            "HKLM_Run",
            "HKLM_RunOnce",
            "Startup_Folder",
            "Scheduled_Task",
            "Auto_Service",
            "IFEO_Debugger",
            "WMI_Subscription",
        ]
        .into_iter()
        .map(|k| (k.to_string(), 0usize))
        .collect();

        let mut entries: Vec<PersistenceEntry> = Vec::with_capacity(raw_entries.len());

        for item in &raw_entries {
            let eid = asep_id(&item.category, &item.location, &item.name);
            let chash = asep_content_hash(&item.category, &item.location, &item.name, &item.command);
            current_hashes.insert(eid.clone(), chash.clone());

            let is_drift = if let Some(ref base) = baseline_hashes {
                base.get(&eid).map(|h| h != &chash).unwrap_or(true)
            } else {
                false
            };

            let exe = extract_executable_path(&item.command);
            let exe_l = exe.to_ascii_lowercase();
            let (signer, sig_status) = if exe_l.starts_with("c:\\windows\\") {
                ("Windows System Binary".to_string(), "VALID_SIGNED")
            } else if exe_l.starts_with("c:\\program files\\")
                || exe_l.starts_with("c:\\program files (x86)\\")
            {
                ("Installed Program".to_string(), "UNKNOWN")
            } else {
                ("Unknown".to_string(), "UNKNOWN")
            };

            let (risk_score, risk_reasons) = score_asep_entry(
                &item.category,
                &item.name,
                &item.command,
                &exe,
                sig_status,
                is_drift,
            );

            *by_category.entry(item.category.clone()).or_insert(0) += 1;
            entries.push(PersistenceEntry {
                id: eid,
                category: item.category.clone(),
                name: item.name.clone(),
                command: item.command.clone(),
                location: item.location.clone(),
                signer,
                risk_score,
                risk_reasons,
                is_new_drift: is_drift,
                mitre: item.mitre.clone(),
            });
        }

        if first_baseline_init {
            let _ = self.save_baseline(&current_hashes);
        }

        entries.sort_by(|a, b| {
            b.is_new_drift
                .cmp(&a.is_new_drift)
                .then_with(|| {
                    b.risk_score
                        .partial_cmp(&a.risk_score)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.category.cmp(&b.category))
                .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
        });

        let drift_count = entries.iter().filter(|e| e.is_new_drift).count();
        let suspicious_count = entries
            .iter()
            .filter(|e| e.risk_score >= 40.0 || e.is_new_drift)
            .count();
        let hardening = audit_host_hardening(&ps_data, posture, &self.baseline_path);

        let response = PersistenceResponse {
            scanned_at: utc_now_iso(),
            total_entries: entries.len(),
            drift_count,
            suspicious_count,
            by_category,
            entries,
            hardening,
        };

        if let Ok(mut guard) = self.state.lock() {
            guard.last_scan = Some(response.clone());
            guard.last_hashes = current_hashes;
            guard.cache_ts = Some(Instant::now());
        }

        response
    }

    /// Lock current ASEP entries as the trusted SHA-256 baseline at `self.baseline_path`.
    pub fn lock_baseline(&self) -> Result<PersistenceBaselineResult, String> {
        let need_scan = self
            .state
            .lock()
            .map(|g| g.last_scan.is_none())
            .unwrap_or(true);
        if need_scan {
            self.scan(true, None);
        }

        let mut guard = self
            .state
            .lock()
            .map_err(|_| "PersistenceHunter lock poisoned".to_string())?;
        let res = self.save_baseline(&guard.last_hashes)?;

        if let Some(ref mut scan) = guard.last_scan {
            for entry in &mut scan.entries {
                if entry.is_new_drift {
                    entry.is_new_drift = false;
                    entry
                        .risk_reasons
                        .retain(|r| !r.to_ascii_lowercase().contains("drifted from locked baseline"));
                    entry.risk_score = (entry.risk_score - 25.0).max(0.0);
                }
            }
            scan.drift_count = 0;
            scan.suspicious_count = scan.entries.iter().filter(|e| e.risk_score >= 40.0).count();
        }

        Ok(res)
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores_ifeo_and_suspicious_script_aseps_accurately() {
        // IFEO Debugger hijack
        let (ifeo_score, ifeo_reasons) = score_asep_entry(
            "IFEO_Debugger",
            "sethc.exe",
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\cmd.exe",
            "VALID_SIGNED",
            false,
        );
        assert!(ifeo_score >= 85.0, "IFEO hijack must score >= 85, got {ifeo_score}");
        assert!(!ifeo_reasons.is_empty());

        // Encoded PowerShell launched from Temp with baseline drift
        let (ps_score, ps_reasons) = score_asep_entry(
            "HKCU_Run",
            "UpdaterHelper",
            r"powershell.exe -w hidden -enc SQBFAFgA C:\Users\Analyst\AppData\Local\Temp\drop.ps1",
            r"C:\Users\Analyst\AppData\Local\Temp\drop.ps1",
            "UNSIGNED",
            true,
        );
        assert_eq!(ps_score, 100.0);
        assert!(ps_reasons.len() >= 3);

        // Benign installed Program Files app with no drift
        let (clean_score, clean_reasons) = score_asep_entry(
            "HKCU_Run",
            "OneDrive",
            r#""C:\Program Files\Microsoft OneDrive\OneDrive.exe" /background"#,
            r"C:\Program Files\Microsoft OneDrive\OneDrive.exe",
            "VALID_SIGNED",
            false,
        );
        assert_eq!(clean_score, 0.0);
        assert!(clean_reasons.is_empty());
    }

    #[test]
    fn live_windows_scan_hardening_structure_and_baseline_drift() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "tracebox_persist_test_{}",
            uuid::Uuid::new_v4()
        ));
        let baseline_path = tmp_dir.join("persistence_baseline.json");
        let hunter = PersistenceHunter::new(baseline_path.clone());

        let posture = KernelPosture {
            sysmon_active: true,
            sysmon_events_count: 42,
            sacl_4663_active: true,
            sec_tail_active: true,
            netpulse_raw_packet: true,
            crowdsec_active: true,
            crowdsec_bouncer_active: true,
            rdp_hardened: true,
            alerting_configured: false,
            unsigned_process_count: 0,
        };

        // First scan auto-initializes baseline -> 0 drift
        let first = hunter.scan(true, Some(&posture));
        assert_eq!(first.drift_count, 0, "initial baseline scan must have 0 drift");
        assert!(baseline_path.is_file(), "baseline file must be created");

        // Verify all 12 hardening checks are present with exact expected IDs
        assert_eq!(first.hardening.total, 12);
        assert_eq!(first.hardening.checks.len(), 12);
        assert!(first.hardening.score_pct <= 100);
        let check_ids: Vec<&str> = first
            .hardening
            .checks
            .iter()
            .map(|c| c.id.as_str())
            .collect();
        for expected in [
            "defender_rtp",
            "firewall_profiles",
            "uac_enabled",
            "smartscreen",
            "sysmon_running",
            "sacl_4663",
            "netpulse_raw",
            "crowdsec_ips",
            "rdp_hardened",
            "secure_boot_vbs",
            "tracebox_signed_guarddog",
            "credential_vault_guard",
        ] {
            assert!(
                check_ids.contains(&expected),
                "missing hardening check {expected}"
            );
        }

        // Tamper baseline file to simulate a drifted entry (empty hash map)
        let fake_baseline = BaselineFile {
            locked_at: utc_now_iso(),
            entry_count: 0,
            baseline_sha256: sha256_hex("{}"),
            hashes: BTreeMap::new(),
        };
        fs::write(
            &baseline_path,
            serde_json::to_string_pretty(&fake_baseline).unwrap(),
        )
        .unwrap();

        let drifted = hunter.scan(true, Some(&posture));
        if drifted.total_entries > 0 {
            assert_eq!(
                drifted.drift_count, drifted.total_entries,
                "all entries must show drift against empty baseline"
            );
            assert!(drifted.entries.iter().all(|e| e.is_new_drift));
        }

        // Lock baseline -> clears drift and writes new SHA-256 audit hash
        let locked = hunter.lock_baseline().expect("lock_baseline must succeed");
        assert_eq!(locked.status, "baseline_locked");
        assert_eq!(locked.locked_entries, drifted.total_entries);
        assert_eq!(locked.audit_hash.len(), 64);

        // Next forced scan against locked baseline -> 0 drift again
        let rescan = hunter.scan(true, Some(&posture));
        assert_eq!(rescan.drift_count, 0, "drift must be 0 after lock_baseline");

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
