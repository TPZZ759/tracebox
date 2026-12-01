use crate::engine::blocker::{is_protected_pid, is_windows_admin};
use crate::engine::store::LiveStore;
use crate::engine::types::{BinaryIntelRecord, HostInfo, ListeningPort, LiveProcess};
use netstat2::{
    get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo, TcpState,
};
use regex::Regex;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant, UNIX_EPOCH};
use sysinfo::{
    Networks, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System, UpdateKind, Users,
};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const AUTH_TIMEOUT_SECS: u64 = 6;
const MALWAREBAZAAR_TIMEOUT_SECS: u64 = 4;
const MALWAREBAZAAR_API_URL: &str = "https://mb-api.abuse.ch/api/v1/";
const MAX_SIGNED_HASH_BYTES: u64 = 64 * 1024 * 1024;
const MAX_UNSIGNED_HASH_BYTES: u64 = 128 * 1024 * 1024;

const SCRIPT_INTERPRETERS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "python.exe",
    "pythonw.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rclone.exe",
    "curl.exe",
    "certutil.exe",
    "bitsadmin.exe",
];

const COMMON_BROWSERS: &[&str] = &[
    "chrome.exe",
    "brave.exe",
    "msedge.exe",
    "firefox.exe",
    "opera.exe",
    "vivaldi.exe",
];

const SUSPICIOUS_PATH_MARKERS: &[&str] = &[
    "\\temp\\",
    "\\appdata\\local\\temp\\",
    "\\downloads\\",
    "\\users\\public\\",
];

const SUSPICIOUS_CMD_FLAGS: &[&str] = &[
    " -enc ",
    " -encodedcommand",
    "invoke-expression",
    "downloadstring",
    "downloadfile",
    "net.webclient",
    "frombase64string",
    "-urlcache",
    "-w hidden",
    "-windowstyle hidden",
];

const TRUSTED_SIGNERS: &[&str] = &[
    "microsoft",
    "nvidia",
    "google",
    "intel",
    "brave",
    "apple",
    "adobe",
    "tailscale",
    "python software foundation",
    "valve",
    "realtek",
    "mullvad",
];

const UNSIGNED_AUTH_STATUSES: &[&str] = &[
    "notsigned",
    "hashmismatch",
    "unknownerror",
    "nottrusted",
    "incompatible",
];

const OFFICE_BROWSER_PARENTS: &[&str] = &[
    "winword.exe",
    "excel.exe",
    "outlook.exe",
    "powerpnt.exe",
    "acrobat.exe",
    "acrord32.exe",
    "chrome.exe",
    "brave.exe",
    "msedge.exe",
    "firefox.exe",
];

const LOLBIN_SCRIPT_CHILDREN: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "rclone.exe",
    "rundll32.exe",
    "regsvr32.exe",
];

const PS_BATCH_AUTH_SCRIPT: &str = r#"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$raw = [Console]::In.ReadToEnd()
if (-not $raw -or -not $raw.Trim()) {
  '[]'
  exit 0
}
$paths = $raw | ConvertFrom-Json
if ($paths -is [string]) { $paths = @($paths) }
$out = foreach ($p in $paths) {
  try {
    $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop
    [PSCustomObject]@{
      path    = [string]$p
      status  = [string]$s.Status
      subject = if ($s.SignerCertificate) { [string]$s.SignerCertificate.Subject } else { '' }
    }
  } catch {
    [PSCustomObject]@{
      path    = [string]$p
      status  = 'Error'
      subject = ''
    }
  }
}
@($out) | ConvertTo-Json -Compress -Depth 3
"#;

#[derive(Debug, Clone, Default)]
pub struct ProcessSample {
    pub processes: Vec<LiveProcess>,
    pub listening_ports: Vec<ListeningPort>,
    pub net_tx_bps: f64,
    pub net_rx_bps: f64,
    pub disk_read_bps: f64,
    pub disk_write_bps: f64,
    pub active_sockets: usize,
}

// ============================================================================
// IP Classification & Risk Scoring Helpers
// ============================================================================

fn is_tailscale_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 100 && (o[1] & 0b1100_0000) == 64
}

fn is_external_ip(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => {
            if v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_documentation()
                || is_tailscale_ipv4(v4)
            {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_loopback() || v6.is_multicast() {
                return false;
            }
            let seg0 = v6.segments()[0];
            // ULA fc00::/7 or link-local fe80::/10
            if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 {
                return false;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_external_ip(IpAddr::V4(v4));
            }
            true
        }
    }
}

fn classify_listen_exposure(addr: IpAddr) -> &'static str {
    if addr.is_unspecified() {
        return "ALL_INTERFACES";
    }
    if addr.is_loopback() {
        return "LOOPBACK";
    }
    match addr {
        IpAddr::V4(v4) => {
            if is_tailscale_ipv4(v4) {
                "TAILSCALE"
            } else if v4.is_private() || v4.is_link_local() {
                "LAN"
            } else {
                "EXTERNAL"
            }
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return classify_listen_exposure(IpAddr::V4(v4));
            }
            let seg0 = v6.segments()[0];
            if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 {
                "LAN"
            } else {
                "EXTERNAL"
            }
        }
    }
}

fn listening_port_risk(port: u16, addr: &str, exposure: &str, process_name: &str) -> (f64, String) {
    if exposure == "LOOPBACK" {
        return (0.0, format!("Localhost-only listener ({addr}:{port})"));
    }
    if exposure == "TAILSCALE" {
        return (
            5.0,
            format!("Bound to Tailscale WireGuard interface ({addr}:{port})"),
        );
    }

    let scope = if exposure == "ALL_INTERFACES" {
        "all interfaces".to_string()
    } else {
        format!("interface {addr}")
    };
    let svc = if process_name.is_empty() {
        "service"
    } else {
        process_name
    };

    match port {
        3389 => (
            85.0,
            format!("TCP 3389 RDP exposed on {addr} — restrict to Tailscale or loopback"),
        ),
        445 => (
            85.0,
            format!("TCP 445 SMB exposed on {scope} — restrict inbound SMB"),
        ),
        5985 | 5986 => (
            80.0,
            format!("TCP {port} WinRM remote management exposed on {addr}"),
        ),
        1433 | 3306 | 5432 | 6379 | 27017 => (
            75.0,
            format!("TCP {port} database service exposed on {addr} — bind to 127.0.0.1"),
        ),
        135 => (
            55.0,
            format!("TCP 135 Windows RPC Endpoint Mapper exposed on {scope}"),
        ),
        2179 => (
            55.0,
            format!("TCP 2179 Hyper-V VMConnect exposed on {addr}"),
        ),
        139 => (
            50.0,
            format!("TCP 139 NetBIOS Session Service exposed on {addr}"),
        ),
        22 => (
            50.0,
            format!("TCP 22 SSH exposed on {addr} — enforce key auth & Tailscale ACL"),
        ),
        5357 => (
            20.0,
            format!("TCP 5357 WSDAPI HTTP service listening on {addr}"),
        ),
        7680 => (
            20.0,
            format!("TCP 7680 Windows Delivery Optimization listening on {addr}"),
        ),
        _ if exposure == "ALL_INTERFACES" => {
            if port < 1024 {
                (
                    45.0,
                    format!("TCP {port} ({svc}) listening on all interfaces ({addr})"),
                )
            } else if port >= 49152 {
                (
                    0.0,
                    format!("TCP {port} Windows dynamic RPC listener on {addr}"),
                )
            } else {
                (
                    20.0,
                    format!("TCP {port} ({svc}) listening on all interfaces ({addr})"),
                )
            }
        }
        _ => (15.0, format!("TCP {port} ({svc}) bound to {scope}")),
    }
}

fn score_base_process_risk(
    name: &str,
    exe: &str,
    cmdline: &str,
    is_script: bool,
    external_socket_count: usize,
    read_mbps: f64,
    write_mbps: f64,
) -> (f64, Vec<String>) {
    let mut score = 0.0_f64;
    let mut reasons = Vec::new();
    let name_l = name.to_ascii_lowercase();
    let exe_l = exe.to_ascii_lowercase().replace('/', "\\");
    let cmd_l = cmdline.to_ascii_lowercase();
    let cmd_norm = cmd_l.replace('/', "\\");

    if cmd_l.contains("tracebox_live_exfil_probe") || cmd_l.contains("tracebox_sim_exfil_worker") {
        score += 75.0;
        reasons.push("Command line matches unauthorized exfiltration probe signature".to_string());
    }

    if cmd_l.contains("tracebox-canary") {
        score += 65.0;
        reasons.push("Command line directly references Tracebox-Canary deception vault".to_string());
    }

    if is_script && external_socket_count > 0 {
        score += 35.0;
        reasons.push(format!(
            "Script interpreter ({name}) holds {external_socket_count} external internet socket(s)"
        ));
    }

    if read_mbps > 50.0 {
        score += 45.0;
        reasons.push(format!(
            "Extreme disk read spike ({read_mbps:.1} MB/s) — potential bulk exfiltration"
        ));
    } else if read_mbps > 10.0 {
        score += 30.0;
        reasons.push(format!(
            "High disk read throughput ({read_mbps:.1} MB/s) — potential data staging"
        ));
    }

    if write_mbps > 25.0 {
        score += 20.0;
        reasons.push(format!("High disk write throughput ({write_mbps:.1} MB/s)"));
    }

    let in_suspicious_path = SUSPICIOUS_PATH_MARKERS.iter().any(|m| exe_l.contains(m))
        || (is_script && SUSPICIOUS_PATH_MARKERS.iter().any(|m| cmd_norm.contains(m)));
    if in_suspicious_path {
        score += 25.0;
        reasons.push("Launched from user-writable staging path (Temp/Downloads/Public)".to_string());
    }

    let padded = format!(" {cmd_l} ");
    if SUSPICIOUS_CMD_FLAGS.iter().any(|f| padded.contains(f)) {
        score += 40.0;
        reasons.push("Suspicious obfuscated or download-cradle flags in command line".to_string());
    }

    if external_socket_count >= 15 && !COMMON_BROWSERS.contains(&name_l.as_str()) {
        score += 15.0;
        reasons.push(format!(
            "Elevated external connection fan-out ({external_socket_count} sockets)"
        ));
    }

    (score.min(100.0), reasons)
}

fn encoded_cmd_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:^|[\s"'(/;])(?:-enc\b|-encodedcommand\b|frombase64string\b|downloadstring\b|iex\b|invoke-expression\b)"#,
        )
        .expect("valid encoded command regex")
    })
}

/// Pure deterministic parent->child lineage, unsigned staging binary, and MalwareBazaar risk scorer.
/// Returns `(risk_score, risk_reasons, mitre_hint)`.
pub fn evaluate_lineage_risk(proc: &LiveProcess) -> (f64, Vec<String>, Option<String>) {
    let mut score = 0.0_f64;
    let mut reasons = Vec::new();
    let mut mitre: Option<String> = None;

    let name_l = proc.name.trim().to_ascii_lowercase();
    let parent_l = proc.parent_name.trim().to_ascii_lowercase();
    let exe_l = proc.exe.trim().to_ascii_lowercase().replace('/', "\\");
    let sig_u = proc.signature_status.trim().to_ascii_uppercase();
    let mb_u = proc.malwarebazaar_status.trim().to_ascii_uppercase();

    // 1. Confirmed MalwareBazaar threat intelligence hit -> hard 100
    if mb_u == "MALICIOUS" {
        score = 100.0;
        mitre = Some("T1204 / Malware Confirmed".to_string());
        let fam = proc
            .malwarebazaar_family
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("KnownMalware");
        reasons.push(format!("MalwareBazaar threat intelligence hit: {fam}"));
    }

    // 2. Office / Browser spawning script interpreter or LOLBin
    if OFFICE_BROWSER_PARENTS.contains(&parent_l.as_str())
        && LOLBIN_SCRIPT_CHILDREN.contains(&name_l.as_str())
    {
        score = score.max(92.0);
        if mitre.is_none() {
            mitre = Some("T1204 / T1059".to_string());
        }
        reasons.push(format!(
            "Suspicious parent->child lineage: {} spawned {}",
            proc.parent_name, proc.name
        ));
    }

    // 3. Unsigned binary executing from Temp / Downloads / Public or with external sockets
    let in_staging = SUSPICIOUS_PATH_MARKERS.iter().any(|m| exe_l.contains(m));
    if sig_u == "UNSIGNED" && in_staging && proc.external_socket_count > 0 {
        score = score.max(86.0);
        if mitre.is_none() {
            mitre = Some("T1204.002 / T1071".to_string());
        }
        reasons.push(format!(
            "Unsigned binary running from staging path with {} external socket(s)",
            proc.external_socket_count
        ));
    } else if sig_u == "UNSIGNED" && in_staging {
        score = score.max(68.0);
        if mitre.is_none() {
            mitre = Some("T1204.002".to_string());
        }
        reasons.push(
            "Unsigned executable launched from user-writable staging path (Temp/Downloads/Public)"
                .to_string(),
        );
    } else if sig_u == "UNSIGNED" && proc.external_socket_count > 0 {
        let boost = if LOLBIN_SCRIPT_CHILDREN.contains(&name_l.as_str())
            || proc.external_socket_count >= 5
        {
            52.0
        } else {
            45.0
        };
        score = score.max(boost);
        if mitre.is_none() {
            mitre = Some("T1071".to_string());
        }
        reasons.push(format!(
            "Unsigned binary holds {} external internet socket(s)",
            proc.external_socket_count
        ));
    }

    // 4. Encoded PowerShell / download cradle flags
    if !proc.cmdline.is_empty() && encoded_cmd_regex().is_match(&proc.cmdline) {
        score = score.max(88.0);
        if mitre.is_none() {
            mitre = Some("T1059.001".to_string());
        }
        reasons.push("Encoded PowerShell or download-cradle flags in command line".to_string());
    }

    (score.min(100.0), reasons, mitre)
}

// ============================================================================
// LiveProcessMonitor (sysinfo + netstat2)
// ============================================================================

pub struct LiveProcessMonitor {
    sys: System,
    networks: Networks,
    users: Users,
    logical_cpus: f64,
    own_pid: u32,
    prev_sample_at: Option<Instant>,
    prev_proc_io: HashMap<(u32, u64), (u64, u64, Instant)>,
}

impl Default for LiveProcessMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveProcessMonitor {
    pub fn new() -> Self {
        let mut sys = System::new();
        sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_cpu()
                .with_memory()
                .with_disk_usage(),
        );
        let networks = Networks::new_with_refreshed_list();
        let users = Users::new_with_refreshed_list();
        let logical_cpus = std::thread::available_parallelism()
            .map(|n| n.get() as f64)
            .unwrap_or(1.0)
            .max(1.0);

        Self {
            sys,
            networks,
            users,
            logical_cpus,
            own_pid: std::process::id(),
            prev_sample_at: None,
            prev_proc_io: HashMap::new(),
        }
    }

    #[allow(dead_code)]
    pub fn detect_host_info(netpulse_connected: bool, capture_mode: Option<String>) -> HostInfo {
        detect_host_info(netpulse_connected, capture_mode)
    }

    pub fn sample(&mut self) -> ProcessSample {
        let now = Instant::now();
        let dt = self
            .prev_sample_at
            .map(|prev| now.saturating_duration_since(prev).as_secs_f64().max(0.05));
        self.prev_sample_at = Some(now);

        // 1. Refresh NIC counters and compute TX/RX bytes/sec
        self.networks.refresh(true);
        let mut delta_tx: u64 = 0;
        let mut delta_rx: u64 = 0;
        for (iface_name, data) in &self.networks {
            let low = iface_name.to_ascii_lowercase();
            if low.contains("loopback") {
                continue;
            }
            delta_tx = delta_tx.saturating_add(data.transmitted());
            delta_rx = delta_rx.saturating_add(data.received());
        }
        let (net_tx_bps, net_rx_bps) = match dt {
            Some(secs) => (
                round2(delta_tx as f64 / secs),
                round2(delta_rx as f64 / secs),
            ),
            None => (0.0, 0.0),
        };

        // 2. Refresh all processes (caching static exe/cmd/user via OnlyIfNotSet)
        self.sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_cpu()
                .with_memory()
                .with_disk_usage()
                .with_exe(UpdateKind::OnlyIfNotSet)
                .with_cmd(UpdateKind::OnlyIfNotSet)
                .with_user(UpdateKind::OnlyIfNotSet),
        );

        let mut pid_to_name: HashMap<u32, String> = HashMap::new();
        let mut ppid_map: HashMap<u32, u32> = HashMap::new();
        for (pid, proc_info) in self.sys.processes() {
            let p = pid.as_u32();
            pid_to_name.insert(p, proc_info.name().to_string_lossy().into_owned());
            ppid_map.insert(p, proc_info.parent().map(|pp| pp.as_u32()).unwrap_or(0));
        }

        // Protect tracebox and its upward ancestor chain
        let mut ancestor_pids: HashSet<u32> = HashSet::new();
        ancestor_pids.insert(self.own_pid);
        let mut curr = self.own_pid;
        for _ in 0..32 {
            let parent = ppid_map.get(&curr).copied().unwrap_or(0);
            if parent <= 4 || !ancestor_pids.insert(parent) {
                break;
            }
            curr = parent;
        }

        // 3. Collect live TCP + UDP sockets via netstat2
        let mut proc_sock_counts: HashMap<u32, usize> = HashMap::new();
        let mut proc_ext_counts: HashMap<u32, usize> = HashMap::new();
        let mut proc_remote_ips: HashMap<u32, HashSet<IpAddr>> = HashMap::new();
        let mut listening_dedup: HashMap<(String, String, u16, Option<u32>), ListeningPort> =
            HashMap::new();
        let mut active_sockets: usize = 0;

        if let Ok(sockets) = get_sockets_info(
            AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6,
            ProtocolFlags::TCP | ProtocolFlags::UDP,
        ) {
            for sock in sockets {
                active_sockets += 1;
                let pids = &sock.associated_pids;
                match sock.protocol_socket_info {
                    ProtocolSocketInfo::Tcp(tcp) => {
                        for &cpid in pids {
                            if cpid > 0 {
                                *proc_sock_counts.entry(cpid).or_insert(0) += 1;
                                if tcp.state != TcpState::Listen
                                    && !tcp.remote_addr.is_unspecified()
                                    && tcp.remote_port > 0
                                {
                                    if is_external_ip(tcp.remote_addr) {
                                        *proc_ext_counts.entry(cpid).or_insert(0) += 1;
                                    }
                                    proc_remote_ips
                                        .entry(cpid)
                                        .or_default()
                                        .insert(tcp.remote_addr);
                                }
                            }
                        }

                        if tcp.state == TcpState::Listen {
                            let l_ip = tcp.local_addr.to_string();
                            let l_port = tcp.local_port;
                            let owner_pid = pids.first().copied();
                            let key = ("TCP".to_string(), l_ip.clone(), l_port, owner_pid);
                            listening_dedup.entry(key).or_insert_with(|| {
                                let exposure = classify_listen_exposure(tcp.local_addr);
                                let pname = owner_pid
                                    .and_then(|p| {
                                        pid_to_name.get(&p).cloned().or_else(|| {
                                            if p <= 4 {
                                                Some("System".to_string())
                                            } else {
                                                None
                                            }
                                        })
                                    })
                                    .unwrap_or_default();
                                let (risk_score, risk_note) =
                                    listening_port_risk(l_port, &l_ip, exposure, &pname);
                                ListeningPort {
                                    port: l_port,
                                    protocol: "TCP".to_string(),
                                    address: l_ip,
                                    pid: owner_pid,
                                    process_name: pname,
                                    exposure: exposure.to_string(),
                                    risk_score,
                                    risk_note,
                                }
                            });
                        }
                    }
                    ProtocolSocketInfo::Udp(_udp) => {
                        for &cpid in pids {
                            if cpid > 0 {
                                *proc_sock_counts.entry(cpid).or_insert(0) += 1;
                            }
                        }
                    }
                }
            }
        }

        let mut listening_ports: Vec<ListeningPort> = listening_dedup.into_values().collect();
        listening_ports.sort_by(|a, b| {
            b.risk_score
                .partial_cmp(&a.risk_score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| exposure_rank(&a.exposure).cmp(&exposure_rank(&b.exposure)))
                .then_with(|| a.port.cmp(&b.port))
        });

        // 4. Build structured LiveProcess list with per-process I/O deltas & combined risk scoring
        let mut processes: Vec<LiveProcess> = Vec::with_capacity(self.sys.processes().len());
        let mut live_keys: HashSet<(u32, u64)> = HashSet::new();
        let mut total_disk_read_bps = 0.0_f64;
        let mut total_disk_write_bps = 0.0_f64;

        for (pid_obj, proc_info) in self.sys.processes() {
            let pid = pid_obj.as_u32();
            let ppid = proc_info.parent().map(|p| p.as_u32()).unwrap_or(0);
            let name = proc_info.name().to_string_lossy().into_owned();
            let parent_name = pid_to_name.get(&ppid).cloned().unwrap_or_default();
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
            let username = if pid <= 4 {
                "NT AUTHORITY\\SYSTEM".to_string()
            } else {
                proc_info
                    .user_id()
                    .and_then(|uid| self.users.get_user_by_id(uid))
                    .map(|u| u.name().to_string())
                    .unwrap_or_default()
            };

            let status = match proc_info.status() {
                ProcessStatus::Stop => "stopped",
                ProcessStatus::Sleep => "sleeping",
                ProcessStatus::Zombie => "zombie",
                ProcessStatus::Idle => "idle",
                _ => "running",
            }
            .to_string();

            let start_time = proc_info.start_time();
            let key = (pid, start_time);
            live_keys.insert(key);

            let disk = proc_info.disk_usage();
            let total_read_bytes = disk.total_read_bytes;
            let total_write_bytes = disk.total_written_bytes;

            let (read_bps, write_bps) = if let Some(&(prev_r, prev_w, prev_ts)) =
                self.prev_proc_io.get(&key)
            {
                let p_dt = now.saturating_duration_since(prev_ts).as_secs_f64().max(0.05);
                let dr = total_read_bytes.saturating_sub(prev_r) as f64 / p_dt;
                let dw = total_write_bytes.saturating_sub(prev_w) as f64 / p_dt;
                (dr, dw)
            } else {
                (0.0, 0.0)
            };
            self.prev_proc_io
                .insert(key, (total_read_bytes, total_write_bytes, now));

            total_disk_read_bps += read_bps;
            total_disk_write_bps += write_bps;

            let read_mbps = round3(read_bps / (1024.0 * 1024.0));
            let write_mbps = round3(write_bps / (1024.0 * 1024.0));
            let total_read_mb = round2(total_read_bytes as f64 / (1024.0 * 1024.0));
            let total_write_mb = round2(total_write_bytes as f64 / (1024.0 * 1024.0));
            let memory_mb = round2(proc_info.memory() as f64 / (1024.0 * 1024.0));
            let cpu_percent = round2(
                ((proc_info.cpu_usage() as f64) / self.logical_cpus).clamp(0.0, 100.0),
            );

            let socket_count = proc_sock_counts.get(&pid).copied().unwrap_or(0);
            let external_socket_count = proc_ext_counts.get(&pid).copied().unwrap_or(0);
            let mut rem_ips: Vec<IpAddr> = proc_remote_ips
                .get(&pid)
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default();
            rem_ips.sort_by(|a, b| {
                let ra = if is_external_ip(*a) { 0 } else { 1 };
                let rb = if is_external_ip(*b) { 0 } else { 1 };
                ra.cmp(&rb).then_with(|| a.to_string().cmp(&b.to_string()))
            });
            let remote_ips: Vec<String> =
                rem_ips.into_iter().take(16).map(|ip| ip.to_string()).collect();

            let name_l = name.to_ascii_lowercase();
            let is_script_interpreter = SCRIPT_INTERPRETERS.contains(&name_l.as_str());
            let is_protected =
                ancestor_pids.contains(&pid) || is_protected_pid(pid, &name, &exe);

            let (base_score, mut risk_reasons) = score_base_process_risk(
                &name,
                &exe,
                &cmdline,
                is_script_interpreter,
                external_socket_count,
                read_mbps,
                write_mbps,
            );

            let mut live_proc = LiveProcess {
                pid,
                ppid,
                parent_name,
                name,
                exe,
                cmdline,
                username,
                status,
                cpu_percent,
                memory_mb,
                read_mbps,
                write_mbps,
                total_read_mb,
                total_write_mb,
                socket_count,
                external_socket_count,
                remote_ips,
                risk_score: base_score,
                risk_reasons: Vec::new(),
                is_protected,
                is_script_interpreter,
                create_time: if start_time > 0 {
                    Some(start_time as f64)
                } else {
                    None
                },
                signature_status: "UNKNOWN".to_string(),
                signer: String::new(),
                sha256: String::new(),
                malwarebazaar_status: "UNCHECKED".to_string(),
                malwarebazaar_family: None,
            };

            let (lineage_score, lineage_reasons, _mitre) = evaluate_lineage_risk(&live_proc);
            for r in lineage_reasons {
                if !risk_reasons.contains(&r) {
                    risk_reasons.push(r);
                }
            }
            live_proc.risk_score = base_score.max(lineage_score).min(100.0);
            live_proc.risk_reasons = risk_reasons;

            processes.push(live_proc);
        }

        // Prune exited processes from I/O delta cache
        self.prev_proc_io.retain(|k, _| live_keys.contains(k));

        // Sort highest risk first, then external sockets, then disk I/O, then sockets, then memory
        processes.sort_by(|a, b| {
            b.risk_score
                .partial_cmp(&a.risk_score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.external_socket_count.cmp(&a.external_socket_count))
                .then_with(|| {
                    (b.read_mbps + b.write_mbps)
                        .partial_cmp(&(a.read_mbps + a.write_mbps))
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| b.socket_count.cmp(&a.socket_count))
                .then_with(|| {
                    b.memory_mb
                        .partial_cmp(&a.memory_mb)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        });

        ProcessSample {
            processes,
            listening_ports,
            net_tx_bps,
            net_rx_bps,
            disk_read_bps: round2(total_disk_read_bps),
            disk_write_bps: round2(total_disk_write_bps),
            active_sockets,
        }
    }
}

fn exposure_rank(exp: &str) -> u8 {
    match exp {
        "ALL_INTERFACES" => 0,
        "EXTERNAL" => 1,
        "LAN" => 2,
        "TAILSCALE" => 3,
        "LOOPBACK" => 4,
        _ => 9,
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

// ============================================================================
// Live Host Identity Detection
// ============================================================================

fn detect_windows_os_label() -> String {
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_LOCAL_MACHINE;
        use winreg::RegKey;
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        if let Ok(key) = hklm.open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") {
            let build_str: String = key.get_value("CurrentBuildNumber").unwrap_or_default();
            if let Ok(build) = build_str.trim().parse::<u32>() {
                if build >= 22000 {
                    return format!("Windows 11 (Build {build})");
                } else if build > 0 {
                    return format!("Windows 10 (Build {build})");
                }
            }
        }
    }
    System::long_os_version().unwrap_or_else(|| "Windows".to_string())
}

fn ipv4_to_slash24(ip: Ipv4Addr) -> String {
    let o = ip.octets();
    format!("{}.{}.{}.0/24", o[0], o[1], o[2])
}

fn detect_preferred_udp_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("8.8.8.8:53").ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(v4) if !v4.is_loopback() && !v4.is_unspecified() => Some(v4),
        _ => None,
    }
}

fn detect_network_ips() -> (Ipv4Addr, Option<String>) {
    let mut local_ip: Option<Ipv4Addr> = None;
    let mut fallback_lan: Option<Ipv4Addr> = None;
    let mut tailscale_ip: Option<String> = None;

    let networks = Networks::new_with_refreshed_list();
    for (iface_name, data) in &networks {
        let low = iface_name.to_ascii_lowercase();
        let is_virtual = [
            "vethernet",
            "wsl",
            "hyper-v",
            "mullvad",
            "vmware",
            "virtualbox",
            "loopback",
        ]
        .iter()
        .any(|k| low.contains(k));

        for ip_net in data.ip_networks() {
            let IpAddr::V4(v4) = ip_net.addr else {
                continue;
            };
            if v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() {
                continue;
            }
            if is_tailscale_ipv4(v4) || low.contains("tailscale") {
                tailscale_ip = Some(v4.to_string());
                continue;
            }
            if !is_virtual {
                if (v4.octets()[0] == 192 && v4.octets()[1] == 168) || local_ip.is_none() {
                    local_ip = Some(v4);
                }
            } else if fallback_lan.is_none() && v4.is_private() {
                fallback_lan = Some(v4);
            }
        }
    }

    let chosen_ip = local_ip
        .or(fallback_lan)
        .or_else(detect_preferred_udp_ipv4)
        .unwrap_or(Ipv4Addr::LOCALHOST);

    (chosen_ip, tailscale_ip)
}

/// Detect the workstation's primary non-loopback local IPv4 address.
pub fn detect_primary_local_ipv4() -> Option<Ipv4Addr> {
    let (chosen_ip, _) = detect_network_ips();
    if chosen_ip.is_loopback() || chosen_ip.is_unspecified() {
        None
    } else {
        Some(chosen_ip)
    }
}

/// Detect real Windows hostname, OS build, local LAN IPv4, `/24` subnet, Tailscale IP,
/// and Win32 `TokenElevation` Administrator privilege status.
pub fn detect_host_info(netpulse_connected: bool, capture_mode: Option<String>) -> HostInfo {
    let hostname = std::env::var("COMPUTERNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(System::host_name)
        .unwrap_or_else(|| "LOCALHOST".to_string());

    let os = detect_windows_os_label();
    let is_admin = is_windows_admin();
    let (chosen_ip, tailscale_ip) = detect_network_ips();

    let subnet = if chosen_ip.is_loopback() {
        "127.0.0.0/8".to_string()
    } else {
        ipv4_to_slash24(chosen_ip)
    };

    HostInfo {
        hostname,
        os,
        local_ip: chosen_ip.to_string(),
        subnet,
        tailscale_ip,
        asn: None,
        city: None,
        is_admin,
        netpulse_connected,
        netpulse_capture_mode: capture_mode,
    }
}

// ============================================================================
// Binary Intel Batching (Pure-Rust SHA-256 + Cached Hidden Authenticode)
// ============================================================================

fn dn_attr_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?:^|,\s*)([A-Za-z]+)=("([^"]*)"|([^,]*))"#).expect("valid DN regex")
    })
}

fn extract_signer_name(subject: &str) -> String {
    if subject.trim().is_empty() {
        return String::new();
    }
    let mut cn: Option<String> = None;
    let mut org: Option<String> = None;
    for cap in dn_attr_regex().captures_iter(subject) {
        let key = cap.get(1).map(|m| m.as_str()).unwrap_or("");
        let val = cap
            .get(3)
            .or_else(|| cap.get(4))
            .map(|m| m.as_str().trim())
            .unwrap_or("");
        if val.is_empty() {
            continue;
        }
        if key.eq_ignore_ascii_case("CN") && cn.is_none() {
            cn = Some(val.to_string());
        } else if key.eq_ignore_ascii_case("O") && org.is_none() {
            org = Some(val.to_string());
        }
    }
    cn.or(org)
        .unwrap_or_else(|| subject.trim().chars().take(120).collect())
}

fn classify_authenticode(status: &str, subject: &str) -> (String, String) {
    let st_l = status.trim().to_ascii_lowercase();
    let signer = extract_signer_name(subject);
    let subj_l = format!("{subject} {signer}").to_ascii_lowercase();

    if st_l == "valid" {
        if TRUSTED_SIGNERS.iter().any(|v| subj_l.contains(v)) {
            let label = if signer.is_empty() {
                "Trusted Publisher".to_string()
            } else {
                signer
            };
            return ("VALID_SIGNED".to_string(), label);
        }
        let label = if signer.is_empty() {
            "Signed Publisher".to_string()
        } else {
            signer
        };
        return ("SIGNED_OTHER".to_string(), label);
    }

    if UNSIGNED_AUTH_STATUSES.contains(&st_l.as_str()) {
        return ("UNSIGNED".to_string(), String::new());
    }

    ("UNKNOWN".to_string(), String::new())
}

fn compute_file_sha256(path: &str, size_bytes: u64, max_bytes: u64) -> String {
    if size_bytes == 0 || size_bytes > max_bytes {
        return String::new();
    }
    let Ok(mut fh) = std::fs::File::open(path) else {
        return String::new();
    };
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        match fh.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(_) => return String::new(),
        }
    }
    hex::encode(hasher.finalize())
}

fn is_userspace_path(path_lower: &str) -> bool {
    !(path_lower.starts_with("c:\\windows\\") || path_lower.starts_with("\\systemroot\\"))
}

fn batch_authenticode_windows(paths: &[String]) -> HashMap<String, (String, String)> {
    let mut out = HashMap::new();
    if cfg!(not(windows)) || paths.is_empty() {
        return out;
    }

    let Ok(stdin_json) = serde_json::to_string(paths) else {
        return out;
    };

    let mut cmd = Command::new("powershell");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        PS_BATCH_AUTH_SCRIPT,
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    #[cfg(windows)]
    {
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let Ok(mut child) = cmd.spawn() else {
        return out;
    };

    if let Some(mut stdin) = child.stdin.take() {
        let payload = stdin_json.into_bytes();
        std::thread::spawn(move || {
            let _ = stdin.write_all(&payload);
            let _ = stdin.flush();
        });
    }

    let deadline = Instant::now() + Duration::from_secs(AUTH_TIMEOUT_SECS);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return out;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                return out;
            }
        }
    }

    let Ok(output) = child.wait_with_output() else {
        return out;
    };
    let raw_stdout = String::from_utf8_lossy(&output.stdout);
    let trimmed = raw_stdout.trim().trim_start_matches('\u{feff}');
    if trimmed.is_empty() {
        return out;
    }

    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(trimmed) else {
        return out;
    };

    let items: Vec<&serde_json::Value> = match &parsed {
        serde_json::Value::Array(arr) => arr.iter().collect(),
        serde_json::Value::Object(_) => vec![&parsed],
        _ => Vec::new(),
    };

    for item in items {
        let Some(obj) = item.as_object() else {
            continue;
        };
        let p = obj
            .get("path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        if p.is_empty() {
            continue;
        }
        let status = obj
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let subject = obj
            .get("subject")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        out.insert(p.to_ascii_lowercase(), (status, subject));
    }
    out
}

/// Verify Authenticode signatures (hidden batched PowerShell) and pure-Rust SHA-256 digests
/// for executable paths, caching every verified binary permanently in `LiveStore` by `(exe, mtime, size)`.
pub fn inspect_binaries_batch(
    store: &LiveStore,
    exe_paths: &[String],
    max_new: usize,
) -> HashMap<String, BinaryIntelRecord> {
    let mut results: HashMap<String, BinaryIntelRecord> = HashMap::new();
    let mut unique: Vec<(String, String)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for raw in exe_paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();
        if seen.insert(low.clone()) {
            unique.push((low, trimmed.to_string()));
        }
    }

    if unique.is_empty() {
        return results;
    }

    let mut uncached: Vec<(String, String, i64, u64)> = Vec::new();

    for (pl, orig) in unique {
        let Ok(meta) = std::fs::metadata(Path::new(&orig)) else {
            results.insert(
                pl,
                BinaryIntelRecord {
                    exe_path: orig,
                    signature_status: "UNKNOWN".to_string(),
                    malwarebazaar_status: "UNCHECKED".to_string(),
                    ..Default::default()
                },
            );
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let size_bytes = meta.len();

        if let Some(cached) = store.get_binary_intel(&pl, mtime_secs, size_bytes) {
            results.insert(pl, cached);
        } else {
            uncached.push((pl, orig, mtime_secs, size_bytes));
        }
    }

    let to_inspect_len = uncached.len().min(max_new);
    let deferred = uncached.split_off(to_inspect_len);
    for (pl, orig, mtime_secs, size_bytes) in deferred {
        results.insert(
            pl,
            BinaryIntelRecord {
                exe_path: orig,
                signature_status: "UNKNOWN".to_string(),
                malwarebazaar_status: "UNCHECKED".to_string(),
                mtime_secs,
                size_bytes,
                ..Default::default()
            },
        );
    }

    if uncached.is_empty() {
        return results;
    }

    let orig_paths: Vec<String> = uncached.iter().map(|(_, o, _, _)| o.clone()).collect();
    let auth_map = batch_authenticode_windows(&orig_paths);

    for (pl, orig, mtime_secs, size_bytes) in uncached {
        let (raw_status, raw_subject) = auth_map
            .get(&pl)
            .cloned()
            .unwrap_or_else(|| (String::new(), String::new()));
        let (sig_status, signer) = classify_authenticode(&raw_status, &raw_subject);

        let max_bytes = if sig_status == "UNSIGNED" || is_userspace_path(&pl) {
            MAX_UNSIGNED_HASH_BYTES
        } else {
            MAX_SIGNED_HASH_BYTES
        };
        let sha256 = compute_file_sha256(&orig, size_bytes, max_bytes);

        let rec = BinaryIntelRecord {
            exe_path: orig,
            sha256,
            signature_status: sig_status.clone(),
            signer,
            malwarebazaar_status: "UNCHECKED".to_string(),
            malwarebazaar_family: None,
            mtime_secs,
            size_bytes,
        };

        if sig_status != "UNKNOWN" {
            store.put_binary_intel(&rec);
        }
        results.insert(pl, rec);
    }

    results
}

// ============================================================================
// Abuse.ch MalwareBazaar Hash Reputation Check
// ============================================================================

/// Query Abuse.ch MalwareBazaar (`https://mb-api.abuse.ch/api/v1/`) with a strict 4s timeout.
/// Gracefully returns `("UNCHECKED", None)` when offline or on any API/network error.
pub async fn check_malwarebazaar_hash(
    http: &reqwest::Client,
    sha256: &str,
) -> (String, Option<String>) {
    let h = sha256.trim().to_ascii_lowercase();
    if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return ("UNCHECKED".to_string(), None);
    }

    let mut req = http
        .post(MALWAREBAZAAR_API_URL)
        .timeout(Duration::from_secs(MALWAREBAZAAR_TIMEOUT_SECS))
        .header("User-Agent", "Tracebox/5.0")
        .form(&[("query", "get_info"), ("hash", h.as_str())]);

    if let Ok(api_key) = std::env::var("TRACEBOX_MALWAREBAZAAR_API_KEY") {
        let trimmed = api_key.trim();
        if !trimmed.is_empty() {
            req = req.header("Auth-Key", trimmed);
        }
    }

    let Ok(resp) = req.send().await else {
        return ("UNCHECKED".to_string(), None);
    };
    if !resp.status().is_success() {
        return ("UNCHECKED".to_string(), None);
    }

    let Ok(parsed) = resp.json::<serde_json::Value>().await else {
        return ("UNCHECKED".to_string(), None);
    };

    let q_status = parsed
        .get("query_status")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();

    match q_status.as_str() {
        "ok" => {
            let first = parsed
                .get("data")
                .and_then(|d| d.as_array())
                .and_then(|arr| arr.first())
                .and_then(|v| v.as_object());

            let family = first
                .and_then(|obj| {
                    obj.get("signature")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.trim().is_empty())
                        .map(|s| s.trim().to_string())
                        .or_else(|| {
                            obj.get("tags")
                                .and_then(|t| t.as_array())
                                .and_then(|arr| arr.first())
                                .and_then(|v| v.as_str())
                                .map(|s| s.trim().to_string())
                        })
                })
                .unwrap_or_else(|| "KnownMalware".to_string());
            ("MALICIOUS".to_string(), Some(family))
        }
        "hash_not_found" => ("CLEAN".to_string(), None),
        _ => ("UNCHECKED".to_string(), None),
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lineage_scoring_catches_office_lolbin_and_unsigned_temp() {
        let office_ps = LiveProcess {
            pid: 5510,
            parent_name: "WINWORD.EXE".into(),
            name: "powershell.exe".into(),
            cmdline: "powershell.exe -enc SQBFAFgA".into(),
            ..Default::default()
        };
        let (score, reasons, mitre) = evaluate_lineage_risk(&office_ps);
        assert!(score >= 92.0, "expected >= 92, got {score}");
        assert!(reasons.iter().any(|r| r.contains("WINWORD.EXE")));
        assert!(reasons.iter().any(|r| r.contains("Encoded PowerShell")));
        assert_eq!(mitre.as_deref(), Some("T1204 / T1059"));

        let unsigned_temp = LiveProcess {
            pid: 5511,
            name: "dropper.exe".into(),
            exe: r"C:\Users\Analyst\AppData\Local\Temp\dropper.exe".into(),
            signature_status: "UNSIGNED".into(),
            external_socket_count: 2,
            ..Default::default()
        };
        let (score2, reasons2, mitre2) = evaluate_lineage_risk(&unsigned_temp);
        assert!(score2 >= 86.0, "expected >= 86, got {score2}");
        assert!(reasons2.iter().any(|r| r.contains("Unsigned binary")));
        assert_eq!(mitre2.as_deref(), Some("T1204.002 / T1071"));

        let malware = LiveProcess {
            pid: 5512,
            name: "evil.exe".into(),
            malwarebazaar_status: "MALICIOUS".into(),
            malwarebazaar_family: Some("LummaStealer".into()),
            ..Default::default()
        };
        let (score3, reasons3, _) = evaluate_lineage_risk(&malware);
        assert_eq!(score3, 100.0);
        assert!(reasons3.iter().any(|r| r.contains("LummaStealer")));
    }

    #[test]
    fn live_process_monitor_samples_real_host_processes_and_host_info() {
        let mut mon = LiveProcessMonitor::new();
        let sample = mon.sample();
        assert!(
            !sample.processes.is_empty(),
            "live sample should discover running OS processes"
        );

        let own = sample
            .processes
            .iter()
            .find(|p| p.pid == std::process::id())
            .expect("current test process should appear in live sample");
        assert!(own.is_protected, "current process must be marked protected");

        // Any powershell/cmd in live process table should be flagged as script interpreter
        for p in &sample.processes {
            let nl = p.name.to_ascii_lowercase();
            if nl == "powershell.exe" || nl == "cmd.exe" {
                assert!(p.is_script_interpreter);
            }
            if p.pid <= 4 {
                assert!(p.is_protected);
            }
        }

        let host = LiveProcessMonitor::detect_host_info(false, None);
        assert!(!host.hostname.is_empty());
        assert!(!host.os.is_empty());
        assert!(!host.local_ip.is_empty());
        assert!(!host.subnet.is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn inspect_binaries_batch_hashes_verifies_and_caches_in_store() {
        let db_path = std::env::temp_dir().join(format!(
            "tracebox_bin_intel_{}.db",
            uuid::Uuid::new_v4().simple()
        ));
        let store = LiveStore::open(&db_path).expect("open store");
        let target = r"C:\Windows\System32\ping.exe".to_string();
        if Path::new(&target).is_file() {
            let res1 = inspect_binaries_batch(&store, std::slice::from_ref(&target), 5);
            let rec1 = res1
                .get(&target.to_ascii_lowercase())
                .expect("ping.exe inspected");
            assert_eq!(rec1.sha256.len(), 64, "SHA-256 must be 64 hex chars");
            assert_eq!(rec1.signature_status, "VALID_SIGNED");

            // Second call with max_new = 0 MUST hit SQLite cache and return the same record!
            let res2 = inspect_binaries_batch(&store, std::slice::from_ref(&target), 0);
            let rec2 = res2
                .get(&target.to_ascii_lowercase())
                .expect("ping.exe served from cache");
            assert_eq!(rec2.sha256, rec1.sha256);
            assert_eq!(rec2.signature_status, "VALID_SIGNED");
        }
        drop(store);
        let _ = std::fs::remove_file(&db_path);
        let _ = std::fs::remove_file(db_path.with_extension("db-wal"));
        let _ = std::fs::remove_file(db_path.with_extension("db-shm"));
    }
}
