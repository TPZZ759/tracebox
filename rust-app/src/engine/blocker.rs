use crate::engine::types::{
    DnsCacheEntry, FirewallRuleResult, ListeningPort, LiveProcess, ProbeResult,
    ProcessControlResult, RuntimePolicy, WfpRuleSpec,
};
use crate::engine::wfp::WfpManager;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use sysinfo::{Networks, Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Ironclad protected critical Windows OS, security sensor, and VPN infrastructure binaries.
const PROTECTED_PROCESS_NAMES: &[&str] = &[
    "system",
    "system idle process",
    "secure system",
    "registry",
    "memory compression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "lsm.exe",
    "svchost.exe",
    "winlogon.exe",
    "explorer.exe",
    "dwm.exe",
    "conhost.exe",
    "fontdrvhost.exe",
    "sihost.exe",
    "msmpeng.exe",
    "securityhealthservice.exe",
    "sysmon64.exe",
    "sysmon.exe",
    "crowdsec.exe",
    "cs-windows-firewall-bouncer.exe",
    "mullvad-daemon.exe",
    "mullvad-gui.exe",
    "tailscaled.exe",
    "tailscale-ipn.exe",
    "netpulse-3d.exe",
    "tracebox.exe",
];

const SCRIPT_INTERPRETERS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "python.exe",
    "pythonw.exe",
    "rclone.exe",
    "curl.exe",
    "certutil.exe",
    "bitsadmin.exe",
];

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuleMatch {
    pub policy_id: String,
    pub policy_name: String,
    pub action: String,
    pub severity: String,
    pub pid: u32,
    pub process_name: String,
    pub reason: String,
    pub remote_ips: Vec<String>,
}

// ============================================================================
// Ironclad Protected-PID Guardrails & Windows Elevation Detection
// ============================================================================

fn extract_basename_lower(path_or_name: &str) -> String {
    let trimmed = path_or_name
        .trim()
        .trim_matches('"')
        .trim_end_matches(['\\', '/']);
    let base = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .trim();
    base.to_ascii_lowercase()
}

/// Ironclad guardrail refusing suspension/termination of kernel PIDs, tracebox itself,
/// critical Windows OS services, security sensors, and Mullvad/NetPulse infrastructure.
pub fn is_protected_pid(pid: u32, name: &str, exe: &str) -> bool {
    if pid <= 4 || pid == std::process::id() {
        return true;
    }

    let name_l = extract_basename_lower(name);
    if !name_l.is_empty() && PROTECTED_PROCESS_NAMES.contains(&name_l.as_str()) {
        return true;
    }

    let exe_base = extract_basename_lower(exe);
    if !exe_base.is_empty() && PROTECTED_PROCESS_NAMES.contains(&exe_base.as_str()) {
        return true;
    }

    false
}

/// Compute and cache ancestor PIDs of this process so tracebox never terminates its own parent chain.
pub fn protected_ancestor_pids() -> &'static HashSet<u32> {
    static ANCESTORS: OnceLock<HashSet<u32>> = OnceLock::new();
    ANCESTORS.get_or_init(|| {
        let mut set = HashSet::new();
        let own = std::process::id();
        set.insert(own);

        let mut sys = System::new();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing(),
        );
        let mut curr = own;
        for _ in 0..32 {
            let Some(proc_info) = sys.process(Pid::from_u32(curr)) else {
                break;
            };
            let Some(parent) = proc_info.parent() else {
                break;
            };
            let ppid = parent.as_u32();
            if ppid <= 4 || !set.insert(ppid) {
                break;
            }
            curr = ppid;
        }
        set
    })
}

/// Returns `true` only if `pid` is safe to inspect/suspend (not protected OS/EDR/VPN or an ancestor).
pub fn is_pid_safe_to_inspect_or_contain(pid: u32, name: &str, exe: &str) -> bool {
    !is_protected_pid(pid, name, exe) && !protected_ancestor_pids().contains(&pid)
}

/// Real Windows Administrator elevation check using `OpenProcessToken` + `GetTokenInformation(TokenElevation)`.
#[cfg(windows)]
pub fn is_windows_admin() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut ret_len: u32 = 0;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

#[cfg(not(windows))]
pub fn is_windows_admin() -> bool {
    false
}

// ============================================================================
// Native Win32 Process Control (`suspend_pid`, `resume_pid`, `kill_pid`)
// ============================================================================

struct LiveProcessForensics {
    name: String,
    cmdline: String,
    parent_pid: Option<u32>,
    exe_sha256: Option<String>,
}

fn sha256_file_if_small(path: &str) -> Option<String> {
    if path.trim().is_empty() {
        return None;
    }
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 64 * 1024 * 1024 {
        return None;
    }
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex::encode(hasher.finalize()))
}

fn inspect_and_guard_pid(pid: u32) -> Result<LiveProcessForensics, String> {
    if pid <= 4 {
        return Err(format!(
            "Safety refusal: PID {pid} is a protected kernel/system PID (<= 4)."
        ));
    }
    if pid == std::process::id() || protected_ancestor_pids().contains(&pid) {
        return Err(format!(
            "Safety refusal: PID {pid} is part of tracebox's own process or ancestor tree."
        ));
    }

    let mut sys = System::new();
    let target_pid = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[target_pid]),
        true,
        ProcessRefreshKind::nothing()
            .with_exe(UpdateKind::Always)
            .with_cmd(UpdateKind::Always),
    );

    let Some(proc_info) = sys.process(target_pid) else {
        return Err(format!("PID {pid} is not running."));
    };

    let name = proc_info.name().to_string_lossy().into_owned();
    let exe = proc_info
        .exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let cmdline = proc_info
        .cmd()
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    let parent_pid = proc_info.parent().map(|p| p.as_u32());

    if is_protected_pid(pid, &name, &exe) {
        return Err(format!(
            "Safety refusal: '{name}' (PID {pid}) is protected by tracebox OS safety guardrails."
        ));
    }

    let exe_sha256 = sha256_file_if_small(&exe);
    Ok(LiveProcessForensics {
        name,
        cmdline,
        parent_pid,
        exe_sha256,
    })
}

#[cfg(windows)]
mod win32_nt {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::HANDLE;

    type NtProcessFn = unsafe extern "system" fn(HANDLE) -> i32;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleA(lp_module_name: *const u8) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *mut c_void;
    }

    fn resolve_ntdll_proc(symbol: &[u8]) -> Result<NtProcessFn, String> {
        unsafe {
            let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr().cast());
            if ntdll.is_null() {
                return Err("Failed to acquire handle to ntdll.dll".to_string());
            }
            let addr = GetProcAddress(ntdll, symbol.as_ptr());
            if addr.is_null() {
                let sym_name = String::from_utf8_lossy(symbol)
                    .trim_end_matches('\0')
                    .to_string();
                return Err(format!("Failed to resolve {sym_name} in ntdll.dll"));
            }
            Ok(std::mem::transmute::<*mut c_void, NtProcessFn>(addr))
        }
    }

    pub fn nt_suspend_process(handle: HANDLE) -> Result<(), String> {
        let func = resolve_ntdll_proc(b"NtSuspendProcess\0")?;
        let status = unsafe { func(handle) };
        if status == 0 {
            Ok(())
        } else {
            Err(format!("NtSuspendProcess failed with NTSTATUS 0x{:08X}", status as u32))
        }
    }

    pub fn nt_resume_process(handle: HANDLE) -> Result<(), String> {
        let func = resolve_ntdll_proc(b"NtResumeProcess\0")?;
        let status = unsafe { func(handle) };
        if status == 0 {
            Ok(())
        } else {
            Err(format!("NtResumeProcess failed with NTSTATUS 0x{:08X}", status as u32))
        }
    }
}

/// Suspend a live Windows process via `OpenProcess(PROCESS_SUSPEND_RESUME)` + `ntdll!NtSuspendProcess`.
pub fn suspend_pid(pid: u32, reason: &str) -> Result<ProcessControlResult, String> {
    let t0 = Instant::now();
    let forensics = inspect_and_guard_pid(pid)?;

    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SUSPEND_RESUME};

        unsafe {
            let handle = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
            if handle.is_null() {
                let err = GetLastError();
                return Err(format!(
                    "Windows denied PROCESS_SUSPEND_RESUME on PID {pid} ({}) [Win32 error {err}]",
                    forensics.name
                ));
            }
            let res = win32_nt::nt_suspend_process(handle);
            CloseHandle(handle);
            res?;
        }
    }

    #[cfg(not(windows))]
    {
        return Err("suspend_pid is only supported on Windows".to_string());
    }

    let latency_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    Ok(ProcessControlResult {
        status: "suspended".to_string(),
        pid,
        process_name: Some(forensics.name.clone()),
        latency_ms: Some(latency_ms),
        kill_latency_ms: None,
        audit_hash: None,
        cmdline: if forensics.cmdline.is_empty() {
            None
        } else {
            Some(forensics.cmdline)
        },
        parent_pid: forensics.parent_pid,
        exe_sha256: forensics.exe_sha256,
        message: Some(format!(
            "Suspended PID {pid} ({}) via NtSuspendProcess in {latency_ms:.2} ms ({reason})",
            forensics.name
        )),
    })
}

/// Resume a previously suspended Windows process via `OpenProcess(PROCESS_SUSPEND_RESUME)` + `ntdll!NtResumeProcess`.
pub fn resume_pid(pid: u32, reason: &str) -> Result<ProcessControlResult, String> {
    let t0 = Instant::now();
    let forensics = inspect_and_guard_pid(pid)?;

    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SUSPEND_RESUME};

        unsafe {
            let handle = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
            if handle.is_null() {
                let err = GetLastError();
                return Err(format!(
                    "Windows denied PROCESS_SUSPEND_RESUME on PID {pid} ({}) [Win32 error {err}]",
                    forensics.name
                ));
            }
            let res = win32_nt::nt_resume_process(handle);
            CloseHandle(handle);
            res?;
        }
    }

    #[cfg(not(windows))]
    {
        return Err("resume_pid is only supported on Windows".to_string());
    }

    let latency_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    Ok(ProcessControlResult {
        status: "resumed".to_string(),
        pid,
        process_name: Some(forensics.name.clone()),
        latency_ms: Some(latency_ms),
        kill_latency_ms: None,
        audit_hash: None,
        cmdline: if forensics.cmdline.is_empty() {
            None
        } else {
            Some(forensics.cmdline)
        },
        parent_pid: forensics.parent_pid,
        exe_sha256: forensics.exe_sha256,
        message: Some(format!(
            "Resumed PID {pid} ({}) via NtResumeProcess in {latency_ms:.2} ms ({reason})",
            forensics.name
        )),
    })
}

/// Terminate a live Windows process via `OpenProcess(PROCESS_TERMINATE)` + `TerminateProcess`.
pub fn kill_pid(pid: u32, reason: &str) -> Result<ProcessControlResult, String> {
    let forensics = inspect_and_guard_pid(pid)?;
    let t0 = Instant::now();

    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
        use windows_sys::Win32::System::Threading::{
            OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE,
            PROCESS_TERMINATE,
        };

        unsafe {
            let mut handle = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid);
            let mut can_wait = true;
            if handle.is_null() {
                handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
                can_wait = false;
            }
            if handle.is_null() {
                let err = GetLastError();
                return Err(format!(
                    "Windows denied PROCESS_TERMINATE on PID {pid} ({}) [Win32 error {err}]",
                    forensics.name
                ));
            }

            let term_ok = TerminateProcess(handle, 1);
            if term_ok == 0 {
                let err = GetLastError();
                CloseHandle(handle);
                return Err(format!(
                    "TerminateProcess failed for PID {pid} ({}) [Win32 error {err}]",
                    forensics.name
                ));
            }
            if can_wait {
                let _ = WaitForSingleObject(handle, 1500);
            }
            CloseHandle(handle);
        }
    }

    #[cfg(not(windows))]
    {
        return Err("kill_pid is only supported on Windows".to_string());
    }

    let kill_latency_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    Ok(ProcessControlResult {
        status: "killed".to_string(),
        pid,
        process_name: Some(forensics.name.clone()),
        latency_ms: Some(kill_latency_ms),
        kill_latency_ms: Some(kill_latency_ms),
        audit_hash: None,
        cmdline: if forensics.cmdline.is_empty() {
            None
        } else {
            Some(forensics.cmdline)
        },
        parent_pid: forensics.parent_pid,
        exe_sha256: forensics.exe_sha256,
        message: Some(format!(
            "Terminated PID {pid} ({}) via TerminateProcess in {kill_latency_ms:.2} ms ({reason})",
            forensics.name
        )),
    })
}

// ============================================================================
// Windows Defender Firewall Rule Guardrail & Execution
// ============================================================================

fn is_tailscale_cgnat(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0b1100_0000) == 64
}

fn is_restricted_ipv4(ip: Ipv4Addr) -> Option<&'static str> {
    if ip.is_loopback() {
        return Some("loopback");
    }
    if ip.is_unspecified() {
        return Some("unspecified");
    }
    if ip.is_multicast() {
        return Some("multicast");
    }
    if ip.is_broadcast() {
        return Some("broadcast");
    }
    if ip.is_link_local() {
        return Some("link-local");
    }
    if ip.is_private() {
        return Some("private RFC1918");
    }
    if is_tailscale_cgnat(ip) {
        return Some("Tailscale/CGNAT 100.64.0.0/10");
    }
    None
}

fn is_restricted_ipv6(ip: Ipv6Addr) -> Option<&'static str> {
    if ip.is_loopback() {
        return Some("loopback");
    }
    if ip.is_unspecified() {
        return Some("unspecified");
    }
    if ip.is_multicast() {
        return Some("multicast");
    }
    let seg0 = ip.segments()[0];
    if (seg0 & 0xfe00) == 0xfc00 {
        return Some("private ULA");
    }
    if (seg0 & 0xffc0) == 0xfe80 {
        return Some("link-local");
    }
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_restricted_ipv4(v4);
    }
    None
}

fn collect_local_nic_ips() -> HashSet<IpAddr> {
    let mut set = HashSet::new();
    let networks = Networks::new_with_refreshed_list();
    for (_name, data) in &networks {
        for ip_net in data.ip_networks() {
            set.insert(ip_net.addr);
        }
    }
    set
}

pub fn validate_public_ip(raw_ip: &str) -> Result<IpAddr, String> {
    let trimmed = raw_ip.trim();
    if trimmed.is_empty() {
        return Err("IP address is required.".to_string());
    }
    let parsed: IpAddr = trimmed
        .parse()
        .map_err(|_| format!("Invalid IP address: '{trimmed}'."))?;

    let restriction = match parsed {
        IpAddr::V4(v4) => is_restricted_ipv4(v4),
        IpAddr::V6(v6) => is_restricted_ipv6(v6),
    };
    if let Some(kind) = restriction {
        return Err(format!(
            "Safety refusal: cannot create firewall block rule for {kind} IP {parsed}."
        ));
    }

    if collect_local_nic_ips().contains(&parsed) {
        return Err(format!(
            "Safety refusal: IP {parsed} belongs to a local host network interface."
        ));
    }
    Ok(parsed)
}

pub fn parse_protocol_num(proto: Option<&str>) -> Result<Option<u8>, String> {
    let Some(raw) = proto.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    match raw.to_ascii_lowercase().as_str() {
        "tcp" | "6" => Ok(Some(6)),
        "udp" | "17" => Ok(Some(17)),
        "icmp" | "1" => Ok(Some(1)),
        other => other
            .parse::<u8>()
            .map(Some)
            .map_err(|_| format!("Unsupported protocol '{other}'. Expected tcp, udp, icmp, or IP protocol number.")),
    }
}

/// Validate that `ip` is a public routable IP (rejecting private, loopback, Tailscale, multicast,
/// unspecified, link-local, and local NIC addresses) and build/apply a native Win32 WFP block rule.
pub fn handle_firewall_rule(ip: &str, action: &str) -> Result<FirewallRuleResult, String> {
    let clean = ip.trim();
    if clean.is_empty() {
        return Err("IP address is required.".to_string());
    }
    let wfp = WfpManager::new();
    handle_firewall_rule_with_wfp(&wfp, Some(clean), None, None, None, action)
}

/// Native Win32 WFP firewall rule builder & enforcer supporting per-IP, per-port, protocol,
/// per-app (`FwpmGetAppIdFromFileName0`), and composite rules without spawning PowerShell.
pub fn handle_firewall_rule_with_wfp(
    wfp: &WfpManager,
    ip: Option<&str>,
    remote_port: Option<u16>,
    protocol: Option<&str>,
    app_path: Option<&str>,
    action: &str,
) -> Result<FirewallRuleResult, String> {
    let clean_ip = ip.map(str::trim).filter(|s| !s.is_empty());
    let parsed_ip = match clean_ip {
        Some(raw) => Some(validate_public_ip(raw)?),
        None => None,
    };

    let clean_app = app_path
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref app) = clean_app {
        if is_protected_pid(9999, "", app) {
            return Err(format!(
                "Safety refusal: '{app}' is protected by tracebox OS safety guardrails."
            ));
        }
    }

    if let Some(0) = remote_port {
        return Err("Remote port must be between 1 and 65535.".to_string());
    }

    let proto_num = parse_protocol_num(protocol)?;

    if parsed_ip.is_none() && remote_port.is_none() && clean_app.is_none() {
        return Err(
            "Firewall rule requires at least one selector (ip, remote_port, or app_path)."
                .to_string(),
        );
    }

    let norm_action = match action.trim().to_ascii_lowercase().as_str() {
        "" | "generate_cmd" | "preview" => "generate_cmd",
        "block" | "apply" => "block",
        other => {
            return Err(format!(
                "Unsupported firewall action '{other}'. Expected 'block' or 'generate_cmd'."
            ));
        }
    };

    let canonical_ip = parsed_ip.map(|p| p.to_string()).unwrap_or_default();
    let mut name_parts = Vec::new();
    if !canonical_ip.is_empty() {
        name_parts.push(canonical_ip.clone());
    }
    if let Some(port) = remote_port {
        name_parts.push(format!("p{port}"));
    }
    if let Some(ref app) = clean_app {
        name_parts.push(extract_basename_lower(app));
    }
    let rule_name = format!("Tracebox-Block-{}", name_parts.join("-"));

    let mut ps_parts = vec![format!(
        r#"New-NetFirewallRule -DisplayName "{rule_name}" -Direction Outbound -Action Block"#
    )];
    if !canonical_ip.is_empty() {
        ps_parts.push(format!("-RemoteAddress {canonical_ip}"));
    }
    if let Some(port) = remote_port {
        ps_parts.push(format!("-RemotePort {port}"));
    }
    if let Some(proto) = proto_num {
        let pname = match proto {
            6 => "TCP".to_string(),
            17 => "UDP".to_string(),
            1 => "ICMPv4".to_string(),
            n => n.to_string(),
        };
        ps_parts.push(format!("-Protocol {pname}"));
    }
    if let Some(ref app) = clean_app {
        ps_parts.push(format!(r#"-Program "{app}""#));
    }
    let powershell_cmd = ps_parts.join(" ");
    let proto_str = proto_num.map(|p| match p {
        6 => "TCP".to_string(),
        17 => "UDP".to_string(),
        n => n.to_string(),
    });
    let admin = is_windows_admin();

    if norm_action == "generate_cmd" {
        return Ok(FirewallRuleResult {
            status: "command_generated".to_string(),
            ip: canonical_ip,
            action: norm_action.to_string(),
            powershell_cmd,
            applied: false,
            is_admin: admin,
            rule_name,
            audit_hash: None,
            message: "Safe Windows Firewall outbound block preview generated (native WFP ready).".to_string(),
            backend: Some("win32_wfp_preview".to_string()),
            wfp_filter_id: None,
            wfp_filter_ids: Vec::new(),
            latency_ms: None,
            remote_port,
            protocol: proto_str,
            app_path: clean_app,
        });
    }

    if !admin {
        return Ok(FirewallRuleResult {
            status: "elevation_required".to_string(),
            ip: canonical_ip,
            action: norm_action.to_string(),
            powershell_cmd,
            applied: false,
            is_admin: false,
            rule_name,
            audit_hash: None,
            message: "Engine is running non-elevated. Run elevated for native Win32 WFP enforcement, or use the provided PowerShell command in an Administrator terminal.".to_string(),
            backend: Some("elevation_required".to_string()),
            wfp_filter_id: None,
            wfp_filter_ids: Vec::new(),
            latency_ms: None,
            remote_port,
            protocol: proto_str,
            app_path: clean_app,
        });
    }

    let spec = WfpRuleSpec {
        ip: (!canonical_ip.is_empty()).then_some(canonical_ip.clone()),
        remote_port,
        protocol: proto_num,
        app_path: clean_app.clone(),
        rule_name: rule_name.clone(),
        description: "tracebox v2.0 native Win32 WFP outbound containment".to_string(),
    };

    match wfp.add_block_filter(&spec) {
        Ok(records) => {
            let filter_ids: Vec<u64> = records.iter().map(|r| r.filter_id).collect();
            let primary_id = filter_ids.first().copied();
            let avg_latency = if records.is_empty() {
                0.0
            } else {
                let sum: f64 = records.iter().map(|r| r.latency_ms).sum();
                ((sum / records.len() as f64) * 1000.0).round() / 1000.0
            };
            Ok(FirewallRuleResult {
                status: "applied".to_string(),
                ip: canonical_ip,
                action: norm_action.to_string(),
                powershell_cmd,
                applied: true,
                is_admin: true,
                rule_name: rule_name.clone(),
                audit_hash: None,
                message: format!(
                    "Native Win32 WFP dynamic filter '{rule_name}' (id={primary_id:?}) applied in {avg_latency:.3} ms."
                ),
                backend: Some("win32_wfp_dynamic".to_string()),
                wfp_filter_id: primary_id,
                wfp_filter_ids: filter_ids,
                latency_ms: Some(avg_latency),
                remote_port,
                protocol: proto_str,
                app_path: clean_app,
            })
        }
        Err(err) => Ok(FirewallRuleResult {
            status: "failed".to_string(),
            ip: canonical_ip,
            action: norm_action.to_string(),
            powershell_cmd,
            applied: false,
            is_admin: true,
            rule_name,
            audit_hash: None,
            message: format!(
                "Native Win32 WFP filter enforcement failed ({err}); command returned for manual application."
            ),
            backend: Some("win32_wfp_dynamic".to_string()),
            wfp_filter_id: None,
            wfp_filter_ids: Vec::new(),
            latency_ms: None,
            remote_port,
            protocol: proto_str,
            app_path: clean_app,
        }),
    }
}

// ============================================================================
// Deterministic Live Rule Evaluation (Processes, Listening Ports, DNS Cache)
// ============================================================================

fn normalize_action(action: &str) -> &'static str {
    match action.trim().to_ascii_uppercase().as_str() {
        "BLOCK_KILL" | "BLOCK_TIER1" | "KILL" | "SIGKILL" => "BLOCK_KILL",
        "SUSPEND_PID" | "SUSPEND" | "CONTAIN_TIER2" | "THROTTLE" => "SUSPEND_PID",
        "ALERT_CRITICAL" | "CRITICAL" => "ALERT_CRITICAL",
        "HARDEN" => "HARDEN",
        _ => "WATCH",
    }
}

fn severity_for_action(action: &str) -> &'static str {
    match normalize_action(action) {
        "BLOCK_KILL" | "ALERT_CRITICAL" => "CRITICAL",
        "SUSPEND_PID" | "WATCH" | "HARDEN" => "HIGH",
        _ => "MEDIUM",
    }
}

fn json_str_list(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Vec<String> {
    obj.get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(|s| s.to_ascii_lowercase())
                .collect()
        })
        .unwrap_or_default()
}

fn json_bool(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> bool {
    obj.get(key).and_then(|v| v.as_bool()).unwrap_or(false)
}

fn json_f64(obj: &serde_json::Map<String, serde_json::Value>, key: &str) -> Option<f64> {
    obj.get(key).and_then(|v| v.as_f64())
}

/// Evaluate all enabled runtime policies against a slice of live processes.
pub fn evaluate_processes(policies: &[RuntimePolicy], processes: &[LiveProcess]) -> Vec<RuleMatch> {
    let active_policies: Vec<&RuntimePolicy> = policies.iter().filter(|p| p.enabled).collect();
    if active_policies.is_empty() || processes.is_empty() {
        return Vec::new();
    }

    let mut matches = Vec::new();

    for proc in processes {
        let proc_name_l = proc.name.to_ascii_lowercase();
        let parent_name_l = proc.parent_name.to_ascii_lowercase();
        let exe_l = proc.exe.to_ascii_lowercase().replace('/', "\\");
        let cmd_l = proc.cmdline.to_ascii_lowercase();
        let cmd_norm = cmd_l.replace('/', "\\");
        let sig_u = proc.signature_status.to_ascii_uppercase();
        let mb_u = proc.malwarebazaar_status.to_ascii_uppercase();
        let protected = proc.is_protected || is_protected_pid(proc.pid, &proc.name, &proc.exe);

        for pol in &active_policies {
            let Some(m) = pol.match_spec.as_object() else {
                continue;
            };
            if m.is_empty() {
                continue;
            }

            // Skip canary-trip-only policies unless they also specify process selectors
            if json_bool(m, "canary_trip")
                && !m.contains_key("cmdline_contains")
                && !m.contains_key("max_disk_read_mbps")
            {
                continue;
            }

            let has_proc_key = [
                "cmdline_contains",
                "process_names",
                "blocked_processes",
                "canary_scoped_processes",
                "script_external_socket",
                "max_disk_read_mbps",
                "max_disk_write_mbps",
                "remote_ips",
                "watched_paths",
                "lineage_guard",
                "parent_processes",
                "unsigned_temp_external_socket",
            ]
            .iter()
            .any(|k| m.contains_key(*k));
            if !has_proc_key {
                continue;
            }

            let mut triggered = false;
            let mut reasons: Vec<String> = Vec::new();
            let mut severity_override: Option<&'static str> = None;

            // 1. Explicit cmdline_contains (e.g., tracebox_live_exfil_probe)
            let cmdline_terms = json_str_list(m, "cmdline_contains");
            if !cmdline_terms.is_empty() {
                let hits: Vec<&str> = cmdline_terms
                    .iter()
                    .filter(|t| cmd_l.contains(t.as_str()) || proc_name_l.contains(t.as_str()))
                    .map(String::as_str)
                    .collect();
                if !hits.is_empty() {
                    triggered = true;
                    reasons.push(format!(
                        "Command line matched forbidden pattern: {}",
                        hits.join(", ")
                    ));
                }
            }

            // 2. Canary-scoped processes (e.g., rclone targeting Tracebox-Canary)
            let canary_procs = json_str_list(m, "canary_scoped_processes");
            let watched_paths = json_str_list(m, "watched_paths");
            if !canary_procs.is_empty() {
                let name_hit = canary_procs
                    .iter()
                    .any(|cp| cp == &proc_name_l || cmd_l.contains(cp.as_str()));
                let path_hit = !watched_paths.is_empty()
                    && watched_paths.iter().any(|wp| cmd_l.contains(wp.as_str()));
                if name_hit && path_hit {
                    triggered = true;
                    reasons.push(format!(
                        "Staging tool '{}' targeting protected canary path ({})",
                        proc.name,
                        watched_paths.join(", ")
                    ));
                }
            }

            // 3. Script interpreter external socket watch
            let proc_names = json_str_list(m, "process_names");
            let blocked_procs = json_str_list(m, "blocked_processes");
            if json_bool(m, "script_external_socket") {
                let is_script = if !proc_names.is_empty() {
                    proc_names.iter().any(|t| t == &proc_name_l) || proc.is_script_interpreter
                } else {
                    proc.is_script_interpreter || SCRIPT_INTERPRETERS.contains(&proc_name_l.as_str())
                };
                if is_script && proc.external_socket_count > 0 {
                    triggered = true;
                    let sample_ips = if proc.remote_ips.is_empty() {
                        "external host".to_string()
                    } else {
                        proc.remote_ips
                            .iter()
                            .take(3)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", ")
                    };
                    reasons.push(format!(
                        "Script interpreter '{}' opened {} external socket(s) ({})",
                        proc.name, proc.external_socket_count, sample_ips
                    ));
                }
            } else if (!proc_names.is_empty() || !blocked_procs.is_empty())
                && canary_procs.is_empty()
            {
                // 4. General process_names / blocked_processes (NL-compiled policies)
                let targets: Vec<&str> = proc_names
                    .iter()
                    .chain(blocked_procs.iter())
                    .map(String::as_str)
                    .collect();
                let name_hit = targets.iter().any(|t| {
                    *t == proc_name_l
                        || format!("{t}.exe") == proc_name_l
                        || cmd_l.contains(*t)
                });
                if name_hit {
                    let target_ips = json_str_list(m, "remote_ips");
                    let max_r = json_f64(m, "max_disk_read_mbps");
                    let max_w = json_f64(m, "max_disk_write_mbps");
                    let has_extra = !watched_paths.is_empty()
                        || !target_ips.is_empty()
                        || max_r.is_some()
                        || max_w.is_some();

                    if !has_extra {
                        triggered = true;
                        reasons.push(format!("Process '{}' matched policy target list", proc.name));
                    } else {
                        let mut sub_ok = true;
                        if !watched_paths.is_empty() {
                            let hit = watched_paths.iter().any(|wp| {
                                let norm = wp.replace('/', "\\");
                                let leaf = norm.rsplit('\\').next().unwrap_or(&norm);
                                cmd_norm.contains(&norm) || cmd_norm.contains(leaf)
                            });
                            if !hit {
                                sub_ok = false;
                            }
                        }
                        if !target_ips.is_empty() {
                            let hit = proc
                                .remote_ips
                                .iter()
                                .any(|rip| target_ips.contains(&rip.to_ascii_lowercase()));
                            if !hit {
                                sub_ok = false;
                            }
                        }
                        if let Some(thresh) = max_r {
                            if proc.read_mbps < thresh {
                                sub_ok = false;
                            }
                        }
                        if let Some(thresh) = max_w {
                            if proc.write_mbps < thresh {
                                sub_ok = false;
                            }
                        }
                        if sub_ok {
                            triggered = true;
                            reasons.push(format!(
                                "Process '{}' satisfied multi-condition runtime policy",
                                proc.name
                            ));
                        }
                    }
                }
            }

            // 5. Standalone disk I/O spike thresholds
            if !triggered && proc_names.is_empty() && blocked_procs.is_empty() {
                if let Some(thresh) = json_f64(m, "max_disk_read_mbps") {
                    if proc.read_mbps >= thresh {
                        triggered = true;
                        reasons.push(format!(
                            "Disk read rate {:.2} MB/s exceeded threshold {:.2} MB/s",
                            proc.read_mbps, thresh
                        ));
                    }
                }
                if !triggered {
                    if let Some(thresh) = json_f64(m, "max_disk_write_mbps") {
                        if proc.write_mbps >= thresh {
                            triggered = true;
                            reasons.push(format!(
                                "Disk write rate {:.2} MB/s exceeded threshold {:.2} MB/s",
                                proc.write_mbps, thresh
                            ));
                        }
                    }
                }
            }

            // 6. Standalone remote_ips match
            if !triggered && proc_names.is_empty() && blocked_procs.is_empty() {
                let target_ips = json_str_list(m, "remote_ips");
                if !target_ips.is_empty() {
                    let hits: Vec<String> = proc
                        .remote_ips
                        .iter()
                        .filter(|rip| target_ips.contains(&rip.to_ascii_lowercase()))
                        .cloned()
                        .collect();
                    if !hits.is_empty() {
                        triggered = true;
                        reasons.push(format!(
                            "Process connected to policy-restricted IP(s): {}",
                            hits.join(", ")
                        ));
                    }
                }
            }

            // 7. Office/Browser -> LOLBin lineage & unsigned Temp external socket guard
            if json_bool(m, "lineage_guard") || json_bool(m, "unsigned_temp_external_socket") {
                let parents = json_str_list(m, "parent_processes");
                let children = json_str_list(m, "lolbin_children");
                if !parents.is_empty()
                    && !children.is_empty()
                    && parents.contains(&parent_name_l)
                    && children.contains(&proc_name_l)
                {
                    triggered = true;
                    severity_override = Some("CRITICAL");
                    reasons.push(format!(
                        "Suspicious LOLBin lineage: {} spawned {} (PID {})",
                        proc.parent_name, proc.name, proc.pid
                    ));
                }

                if json_bool(m, "unsigned_temp_external_socket")
                    && sig_u == "UNSIGNED"
                    && proc.external_socket_count > 0
                {
                    let mut staging = json_str_list(m, "staging_paths");
                    if staging.is_empty() {
                        staging = vec![
                            "\\temp\\".into(),
                            "\\appdata\\local\\temp\\".into(),
                            "\\downloads\\".into(),
                            "\\users\\public\\".into(),
                        ];
                    }
                    let in_staging = staging.iter().any(|sp| {
                        let norm = sp.replace('/', "\\");
                        exe_l.contains(&norm) || cmd_norm.contains(&norm)
                    });
                    if in_staging {
                        triggered = true;
                        if severity_override.is_none() {
                            severity_override = Some("HIGH");
                        }
                        let sample_ips = if proc.remote_ips.is_empty() {
                            "external host".to_string()
                        } else {
                            proc.remote_ips
                                .iter()
                                .take(3)
                                .cloned()
                                .collect::<Vec<_>>()
                                .join(", ")
                        };
                        reasons.push(format!(
                            "Unsigned binary '{}' running from staging path with {} external socket(s) ({})",
                            proc.name, proc.external_socket_count, sample_ips
                        ));
                    }
                }

                if mb_u == "MALICIOUS" {
                    triggered = true;
                    severity_override = Some("CRITICAL");
                    let fam = proc
                        .malwarebazaar_family
                        .as_deref()
                        .unwrap_or("KnownMalware");
                    reasons.push(format!(
                        "MalwareBazaar threat intel hit ({fam}) for '{}'",
                        proc.name
                    ));
                }
            }

            if triggered {
                let mut action = normalize_action(&pol.action);
                if protected && matches!(action, "BLOCK_KILL" | "SUSPEND_PID") {
                    action = "ALERT_CRITICAL";
                    reasons.push(
                        "Automated termination suppressed: process is protected by OS safety guardrail"
                            .to_string(),
                    );
                }
                let severity = severity_override.unwrap_or_else(|| severity_for_action(action));
                matches.push(RuleMatch {
                    policy_id: pol.policy_id.clone(),
                    policy_name: pol.name.clone(),
                    action: action.to_string(),
                    severity: severity.to_string(),
                    pid: proc.pid,
                    process_name: proc.name.clone(),
                    reason: reasons.join("; "),
                    remote_ips: proc.remote_ips.clone(),
                });
            }
        }
    }

    matches
}

/// Exposed listening port finding:
/// `(port, address, exposure, pid, process_name, recommendation_note, risk_score)`.
pub type ExposedPortFinding = (u16, String, String, Option<u32>, String, String, f64);

/// Evaluate local listening ports and return exposed sensitive listeners.
pub fn evaluate_listening_ports(ports: &[ListeningPort]) -> Vec<ExposedPortFinding> {
    let mut seen: HashSet<(u16, String)> = HashSet::new();
    let mut findings: Vec<ExposedPortFinding> = Vec::new();

    for lp in ports {
        let exposure_u = lp.exposure.trim().to_ascii_uppercase();
        let exposed = matches!(exposure_u.as_str(), "ALL_INTERFACES" | "EXTERNAL")
            || lp.address == "0.0.0.0"
            || lp.address == "::";
        if !exposed {
            continue;
        }

        let (default_score, default_note) = match lp.port {
            3389 => (
                85.0,
                "TCP 3389 (RDP) exposed on all interfaces — restrict via Windows Firewall to Tailscale (100.64.0.0/10) or disable RDP if unused.",
            ),
            445 => (
                85.0,
                "TCP 445 (SMB) exposed on all interfaces — block inbound 445 on Public profiles and enforce SMB signing.",
            ),
            5985 => (
                80.0,
                "TCP 5985 (WinRM HTTP) exposed on all interfaces — disable plaintext WinRM or restrict to management subnet.",
            ),
            5986 => (
                75.0,
                "TCP 5986 (WinRM HTTPS) exposed on all interfaces — restrict inbound WinRM to authorized management hosts.",
            ),
            1433 | 3306 | 5432 | 6379 | 27017 => (
                75.0,
                "Database listener exposed on all interfaces — bind service strictly to 127.0.0.1.",
            ),
            135 => (
                55.0,
                "TCP 135 (MSRPC Endpoint Mapper) exposed on all interfaces — restrict inbound RPC to trusted LAN subnet.",
            ),
            2179 => (
                55.0,
                "TCP 2179 (Hyper-V VMConnect) exposed on all interfaces — restrict inbound VMConnect to local/management host.",
            ),
            139 => (
                50.0,
                "TCP 139 (NetBIOS Session Service) exposed on all interfaces — disable NetBIOS over TCP/IP.",
            ),
            22 => (
                50.0,
                "TCP 22 (SSH) exposed on all interfaces — enforce key-only authentication & Tailscale ACLs.",
            ),
            _ => continue,
        };

        if !seen.insert((lp.port, lp.address.clone())) {
            continue;
        }

        let note = if lp.risk_note.trim().is_empty() {
            default_note.to_string()
        } else {
            lp.risk_note.clone()
        };
        let score = lp.risk_score.max(default_score);
        let pname = if lp.process_name.trim().is_empty() {
            "System".to_string()
        } else {
            lp.process_name.clone()
        };

        findings.push((
            lp.port,
            lp.address.clone(),
            if exposure_u.is_empty() {
                "ALL_INTERFACES".to_string()
            } else {
                exposure_u
            },
            lp.pid,
            pname,
            note,
            score,
        ));
    }

    findings.sort_by(|a, b| {
        b.6.partial_cmp(&a.6)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.0.cmp(&b.0))
    });
    findings
}

fn longest_dns_label(domain: &str) -> usize {
    domain
        .trim()
        .trim_end_matches('.')
        .split('.')
        .map(str::len)
        .max()
        .unwrap_or(0)
}

/// Filter and enrich high-entropy Windows DNS client cache entries indicative of DGA / DNS tunneling.
pub fn evaluate_dns_entries(entries: &[DnsCacheEntry]) -> Vec<DnsCacheEntry> {
    let mut seen: HashMap<String, DnsCacheEntry> = HashMap::new();

    for e in entries {
        let domain = if !e.domain.trim().is_empty() {
            e.domain.trim()
        } else {
            e.entry.trim()
        };
        if domain.is_empty() {
            continue;
        }
        let label_len = if e.label_length > 0 {
            e.label_length
        } else {
            longest_dns_label(domain)
        };
        let flagged = e.is_high_entropy || (e.entropy >= 3.8 && label_len >= 18);
        if !flagged {
            continue;
        }

        let mut enriched = e.clone();
        enriched.domain = domain.to_string();
        if enriched.entry.is_empty() {
            enriched.entry = domain.to_string();
        }
        enriched.label_length = label_len;
        enriched.is_high_entropy = true;
        let computed_score = if enriched.entropy >= 4.3 { 90.0 } else { 72.0 };
        enriched.risk_score = enriched.risk_score.max(computed_score);
        if enriched.reason.trim().is_empty() {
            enriched.reason = format!(
                "High-entropy DNS label detected (entropy {:.2}, max label {} chars) — potential DGA or DNS tunneling",
                enriched.entropy, label_len
            );
        }

        let key = domain.to_ascii_lowercase();
        seen.entry(key)
            .and_modify(|prev| {
                if enriched.risk_score > prev.risk_score {
                    *prev = enriched.clone();
                }
            })
            .or_insert(enriched);
    }

    let mut out: Vec<DnsCacheEntry> = seen.into_values().collect();
    out.sort_by(|a, b| {
        b.risk_score
            .partial_cmp(&a.risk_score)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| {
                b.entropy
                    .partial_cmp(&a.entropy)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    });
    out
}

// ============================================================================
// Live OS Verification Probes (Canary Touch & Unauthorized Exec Marker)
// ============================================================================

/// Safely appends a harmless comment marker to a canary decoy file and restores its exact
/// original bytes & SHA-256 so Windows `ReadDirectoryChangesW` fires a real canary trip.
pub fn run_canary_touch_probe(canary_dir: &Path) -> Result<ProbeResult, String> {
    let t0 = Instant::now();
    std::fs::create_dir_all(canary_dir)
        .map_err(|e| format!("Failed to ensure canary directory '{}': {e}", canary_dir.display()))?;

    let preferred = canary_dir.join("2026_Client_Portfolio_Export_CANARY.csv");
    let target: PathBuf = if preferred.is_file() {
        preferred
    } else {
        let existing = std::fs::read_dir(canary_dir)
            .ok()
            .and_then(|rd| {
                let mut files: Vec<PathBuf> = rd
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_file())
                    .collect();
                files.sort();
                files.into_iter().next()
            });
        match existing {
            Some(p) => p,
            None => {
                std::fs::write(
                    &preferred,
                    "client_ref,account_tier,jurisdiction,synthetic_balance_aud,canary_token\n\
                     HONEY-AU-0001,PrivateWealth-Decoy,AU-VIC,0.00,TRACEBOX-CANARY-TOKEN-PORTFOLIO-01\n",
                )
                .map_err(|e| format!("Failed to seed decoy canary file: {e}"))?;
                preferred
            }
        }
    };

    let original_bytes = std::fs::read(&target)
        .map_err(|e| format!("Failed to read canary file '{}': {e}", target.display()))?;
    let before_sha256 = hex::encode(Sha256::digest(&original_bytes));

    let pid = std::process::id();
    let ts = chrono::Utc::now().timestamp_millis();
    let marker = format!("\n# tracebox-canary-probe pid={pid} ts={ts}\n");

    // Append + flush + sync to emit a real OS file modification event, then unconditionally restore.
    let touch_res = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&target)
            .map_err(|e| format!("Failed to open canary file for append: {e}"))?;
        f.write_all(marker.as_bytes())
            .map_err(|e| format!("Failed to write canary probe marker: {e}"))?;
        f.flush()
            .map_err(|e| format!("Failed to flush canary probe marker: {e}"))?;
        let _ = f.sync_all();
        Ok(())
    })();

    std::thread::sleep(Duration::from_millis(80));

    let restore_res = (|| -> Result<(), String> {
        let mut f = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&target)
            .map_err(|e| format!("Failed to reopen canary file for restore: {e}"))?;
        f.write_all(&original_bytes)
            .map_err(|e| format!("Failed to restore original canary contents: {e}"))?;
        f.flush()
            .map_err(|e| format!("Failed to flush restored canary contents: {e}"))?;
        let _ = f.sync_all();
        Ok(())
    })();

    touch_res?;
    restore_res?;

    let after_bytes = std::fs::read(&target).unwrap_or_default();
    let after_sha256 = hex::encode(Sha256::digest(&after_bytes));
    let restored_ok = before_sha256 == after_sha256;
    let latency_ms = (t0.elapsed().as_secs_f64() * 1000.0 * 100.0).round() / 100.0;
    let file_name = target
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let file_path = target.to_string_lossy().into_owned();

    Ok(ProbeResult {
        status: "triggered".to_string(),
        probe: "canary_touch".to_string(),
        pid: Some(pid),
        killed: None,
        killed_pid: None,
        file_path: Some(file_path.clone()),
        canary_file: Some(file_name.clone()),
        latency_ms,
        detection_id: None,
        audit_hash: None,
        message: format!(
            "Real OS touch & restore executed on {file_name} in {latency_ms:.2} ms (integrity_restored={restored_ok})."
        ),
        details: Some(json!({
            "file_path": file_path,
            "file_integrity_restored": restored_ok,
            "sha256": after_sha256,
        })),
    })
}

/// Spawns a harmless hidden short-lived `cmd.exe` probe carrying `tracebox_live_exfil_probe`
/// in its command line so the live watchdog detects and terminates it in real time.
pub fn spawn_unauthorized_exec_probe_marker() -> Result<u32, String> {
    let mut cmd = Command::new("cmd.exe");
    cmd.args([
        "/c",
        "title tracebox_live_exfil_probe & ping -n 15 127.0.0.1 >nul",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());

    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn unauthorized exec probe marker: {e}"))?;
    Ok(child.id())
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_pid_guardrails_refuse_critical_and_self() {
        assert!(is_protected_pid(0, "System Idle Process", ""));
        assert!(is_protected_pid(4, "System", ""));
        assert!(is_protected_pid(std::process::id(), "test.exe", ""));
        assert!(is_protected_pid(9999, "lsass.exe", r"C:\Windows\System32\lsass.exe"));
        assert!(is_protected_pid(9999, "MsMpEng.exe", ""));
        assert!(is_protected_pid(9999, "mullvad-daemon.exe", ""));
        assert!(is_protected_pid(9999, "tracebox.exe", ""));
        assert!(is_protected_pid(9999, "Sysmon64.exe", ""));
        assert!(is_protected_pid(9999, "", r"C:\Windows\System32\svchost.exe"));

        assert!(!is_protected_pid(99999, "notepad.exe", r"C:\Windows\System32\notepad.exe"));

        assert!(suspend_pid(4, "unit test").is_err());
        assert!(kill_pid(std::process::id(), "unit test").is_err());
    }

    #[test]
    fn firewall_guardrails_reject_private_and_accept_public() {
        for blocked in [
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "::",
            "10.0.0.5",
            "172.16.4.12",
            "192.168.1.1",
            "100.64.0.10",
            "100.100.100.100",
            "169.254.10.20",
            "224.0.0.1",
            "not_an_ip",
        ] {
            assert!(
                handle_firewall_rule(blocked, "generate_cmd").is_err(),
                "should reject protected/invalid IP {blocked}"
            );
        }

        let res = handle_firewall_rule("198.51.100.42", "generate_cmd")
            .expect("accept public TEST-NET-2 IP");
        assert_eq!(res.status, "command_generated");
        assert!(!res.applied);
        assert_eq!(res.rule_name, "Tracebox-Block-198.51.100.42");
        assert!(res.powershell_cmd.contains("New-NetFirewallRule"));
        assert!(res.powershell_cmd.contains("198.51.100.42"));
        assert_eq!(res.backend.as_deref(), Some("win32_wfp_preview"));

        let wfp = WfpManager::new();
        assert!(handle_firewall_rule_with_wfp(
            &wfp,
            None,
            None,
            None,
            Some(r"C:\Program Files\tracebox\tracebox.exe"),
            "generate_cmd"
        )
        .is_err());
        assert!(handle_firewall_rule_with_wfp(
            &wfp,
            None,
            None,
            None,
            Some(r"C:\Windows\System32\lsass.exe"),
            "generate_cmd"
        )
        .is_err());

        let app_port_res = handle_firewall_rule_with_wfp(
            &wfp,
            Some("198.51.100.42"),
            Some(443),
            Some("tcp"),
            Some(r"C:\Temp\evil.exe"),
            "generate_cmd",
        )
        .expect("composite rule preview");
        assert_eq!(app_port_res.remote_port, Some(443));
        assert_eq!(app_port_res.protocol.as_deref(), Some("TCP"));
        assert_eq!(app_port_res.app_path.as_deref(), Some(r"C:\Temp\evil.exe"));
    }

    #[test]
    fn rule_evaluators_detect_lineage_probe_ports_and_dns() {
        let policies = vec![
            RuntimePolicy {
                policy_id: "pol_unauthorized_probe_kill".into(),
                name: "Probe Auto-Kill".into(),
                description: "".into(),
                enabled: true,
                action: "BLOCK_KILL".into(),
                match_spec: json!({"cmdline_contains": ["tracebox_live_exfil_probe"]}),
                ..Default::default()
            },
            RuntimePolicy {
                policy_id: "pol_lolbin_office_lineage".into(),
                name: "Office LOLBin".into(),
                description: "".into(),
                enabled: true,
                action: "ALERT_CRITICAL".into(),
                match_spec: json!({
                    "lineage_guard": true,
                    "parent_processes": ["winword.exe"],
                    "lolbin_children": ["powershell.exe"],
                    "unsigned_temp_external_socket": true
                }),
                ..Default::default()
            },
        ];

        let procs = vec![
            LiveProcess {
                pid: 41001,
                name: "cmd.exe".into(),
                cmdline: "cmd.exe /c title tracebox_live_exfil_probe & ping -n 15 127.0.0.1".into(),
                ..Default::default()
            },
            LiveProcess {
                pid: 41002,
                parent_name: "WINWORD.EXE".into(),
                name: "powershell.exe".into(),
                cmdline: "powershell.exe -enc AAAA".into(),
                ..Default::default()
            },
            LiveProcess {
                pid: 41003,
                name: "lsass.exe".into(),
                cmdline: "tracebox_live_exfil_probe".into(),
                is_protected: true,
                ..Default::default()
            },
        ];

        let hits = evaluate_processes(&policies, &procs);
        assert_eq!(hits.len(), 3);
        let probe_hit = hits.iter().find(|h| h.pid == 41001).expect("probe hit");
        assert_eq!(probe_hit.action, "BLOCK_KILL");
        let lineage_hit = hits.iter().find(|h| h.pid == 41002).expect("lineage hit");
        assert_eq!(lineage_hit.severity, "CRITICAL");
        // Protected process must NEVER get BLOCK_KILL
        let prot_hit = hits.iter().find(|h| h.pid == 41003).expect("protected hit");
        assert_eq!(prot_hit.action, "ALERT_CRITICAL");

        let ports = vec![
            ListeningPort {
                port: 3389,
                protocol: "TCP".into(),
                address: "0.0.0.0".into(),
                pid: Some(1200),
                process_name: "svchost.exe".into(),
                exposure: "ALL_INTERFACES".into(),
                risk_score: 85.0,
                risk_note: "RDP exposed".into(),
            },
            ListeningPort {
                port: 5178,
                protocol: "TCP".into(),
                address: "127.0.0.1".into(),
                pid: Some(9000),
                process_name: "tracebox.exe".into(),
                exposure: "LOOPBACK".into(),
                risk_score: 0.0,
                risk_note: "Localhost".into(),
            },
        ];
        let port_hits = evaluate_listening_ports(&ports);
        assert_eq!(port_hits.len(), 1);
        assert_eq!(port_hits[0].0, 3389);

        let dns = vec![
            DnsCacheEntry {
                entry: "google.com".into(),
                domain: "google.com".into(),
                entropy: 2.5,
                label_length: 6,
                is_high_entropy: false,
                ..Default::default()
            },
            DnsCacheEntry {
                entry: "a8f9k2m7x4q1z9p3w6e2r5t8y1u4i7o0.exfil.example.com".into(),
                domain: "a8f9k2m7x4q1z9p3w6e2r5t8y1u4i7o0.exfil.example.com".into(),
                entropy: 4.42,
                label_length: 32,
                is_high_entropy: true,
                ..Default::default()
            },
        ];
        let dns_hits = evaluate_dns_entries(&dns);
        assert_eq!(dns_hits.len(), 1);
        assert!(dns_hits[0].risk_score >= 90.0);
    }

    #[cfg(windows)]
    #[test]
    fn real_win32_suspend_resume_and_kill_harmless_child() {
        let mut cmd = Command::new("ping.exe");
        cmd.args(["-n", "20", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW);

        let mut child = cmd.spawn().expect("spawn harmless ping child");
        let pid = child.id();

        // Give Windows a brief moment to register process metadata
        std::thread::sleep(Duration::from_millis(80));

        let susp = suspend_pid(pid, "unit test suspend").expect("suspend child pid");
        assert_eq!(susp.status, "suspended");
        assert_eq!(susp.pid, pid);

        let resm = resume_pid(pid, "unit test resume").expect("resume child pid");
        assert_eq!(resm.status, "resumed");
        assert_eq!(resm.pid, pid);

        let killed = kill_pid(pid, "unit test kill").expect("kill child pid");
        assert_eq!(killed.status, "killed");
        assert_eq!(killed.pid, pid);
        assert!(killed.kill_latency_ms.is_some());

        // Reap handle cleanly
        let _ = child.wait();
    }

    #[test]
    fn canary_touch_probe_restores_exact_file_sha256() {
        let dir = std::env::temp_dir().join(format!(
            "tracebox_touch_probe_{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let file = dir.join("2026_Client_Portfolio_Export_CANARY.csv");
        let orig = b"client,token\nHONEY,TRACEBOX\n";
        std::fs::write(&file, orig).expect("write decoy");

        let res = run_canary_touch_probe(&dir).expect("run canary touch probe");
        assert_eq!(res.status, "triggered");
        assert_eq!(res.probe, "canary_touch");
        assert_eq!(
            std::fs::read(&file).expect("read back"),
            orig,
            "canary file contents must be restored byte-for-byte"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn regression_is_protected_pid_trailing_backslash() {
        assert!(is_protected_pid(9999, "", r"C:\Some\tracebox.exe\"));
        assert!(is_protected_pid(9999, "", r"C:/Some/tracebox.exe/"));
        assert!(is_protected_pid(9999, r"tracebox.exe\", ""));
        assert!(!is_protected_pid(9999, "", r"C:\Temp\evil.exe\"));
    }
}
