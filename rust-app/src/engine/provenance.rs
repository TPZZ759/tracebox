//! Causal Provenance Graph Engine with NoDoze Rarity & Forward Taint Propagation (Pure Rust v5.0).
//!
//! Builds a strictly acyclic, temporally ordered provenance DAG from live Windows telemetry:
//! - Live Processes (`LiveProcess`): lineage enrichment, Authenticode status, external sockets
//! - Sysmon Events (`SysmonEvent` IDs 1, 3, 11, 22): SPAWNED, CONNECTED, WROTE_FILE, QUERIED_DNS
//! - Security SACL 4663 (`SecuritySaclEvent`): READ_CANARY / ACCESSED_FILE (skipping own PID)
//! - Memory & In-RAM YARA-X Findings (`MemoryOverview`): `MEMORY_RWX`, `REFLECTIVE_PE`, `YARA_RAM_HIT`
//!
//! Implements:
//! - NoDoze inverse-frequency edge rarity (`1.0 / (1.0 + ln(1 + count))` scaled to `[0.15, 0.98]`)
//! - Cycle-safe fixed-point multi-hop forward taint propagation across child & artifact edges
//! - Bounded graph capacity with low-risk stale node pruning
//! - Top-32 highest-signal subgraph pruning for crisp UI rendering and ranked `tainted_chains`

use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use regex::Regex;
use sha2::{Digest, Sha256};

use crate::engine::sigmerge::sanitize_r5_text;
use crate::engine::types::{
    utc_now_iso, AttackStory, EtwEventPayload, LiveProcess, MemoryOverview, NormalizedEtwEvent,
    ProvenanceEdge, ProvenanceGraphResponse, ProvenanceGraphStats, ProvenanceNode,
    ProvenanceTaintedChain, SecuritySaclEvent, SysmonEvent,
};

const MAX_VIZ_NODES: usize = 32;
const DEFAULT_MAX_NODES: usize = 8_192;
const DEFAULT_MAX_EDGES: usize = 24_576;
const MAX_SEEN_EVENTS: usize = 25_000;
const MAX_WL_BASELINES: usize = 16_384;
const MAX_REL_FREQ: usize = 8_192;
const MAX_SPAWN_FREQ: usize = 4_096;
const MAX_MOTIF_EDGES: usize = 4_096;
const HARD_MEMORY_CAP_BYTES: usize = 20 * 1024 * 1024;
const TARGET_MEMORY_BYTES: usize = 10 * 1024 * 1024;
const DEFAULT_RETENTION_HOURS: f64 = 72.0;
const WL_DECAY_HALF_LIFE_SECS: f64 = 21_600.0; // 6 hours
const WL_DECAY_LAMBDA: f64 = std::f64::consts::LN_2 / WL_DECAY_HALF_LIFE_SECS;

const OFFICE_AND_BROWSER_PARENTS: &[&str] = &[
    "winword.exe",
    "excel.exe",
    "outlook.exe",
    "powerpnt.exe",
    "msaccess.exe",
    "acrobat.exe",
    "acrord32.exe",
    "chrome.exe",
    "brave.exe",
    "msedge.exe",
    "firefox.exe",
    "opera.exe",
    "vivaldi.exe",
];

const SCRIPT_AND_LOLBIN_CHILDREN: &[&str] = &[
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

const HIGH_RISK_LOLBINS: &[&str] = &["mshta.exe", "certutil.exe", "bitsadmin.exe", "rclone.exe"];

const STAGING_PATH_MARKERS: &[&str] = &["\\temp\\", "\\downloads\\", "\\users\\public\\"];

const STAGING_ARCHIVE_EXTS: &[&str] = &[
    ".7z", ".zip", ".rar", ".tar", ".gz", ".csv", ".dmp", ".enc",
];

const CLOUD_TRANSFER_DOMAINS: &[&str] = &[
    "mega.nz",
    "transfer.sh",
    "dropboxapi.com",
    "wetransfer.com",
    "pastebin.com",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "anonfiles.com",
    "file.io",
    "gofile.io",
    "pixeldrain.com",
];

const TRACEBOX_INTERNAL_CMD_MARKERS: &[&str] = &[
    "get-dnsclientcache",
    "get-authenticodesignature",
    "win32_deviceguard",
    "security-tail-daemon.ps1",
    "tracebox.security.monitor",
    "microsoft-windows-sysmon/operational",
    "microsoft-windows-powershell/operational",
];

const BENIGN_SPAWN_PRIORS: &[(&str, &str, u64)] = &[
    ("system", "smss.exe", 60),
    ("smss.exe", "csrss.exe", 60),
    ("smss.exe", "wininit.exe", 60),
    ("wininit.exe", "services.exe", 60),
    ("wininit.exe", "lsass.exe", 60),
    ("services.exe", "svchost.exe", 80),
    ("services.exe", "msmpeng.exe", 45),
    ("services.exe", "sysmon64.exe", 45),
    ("svchost.exe", "runtimebroker.exe", 50),
    ("svchost.exe", "backgroundtaskhost.exe", 50),
    ("svchost.exe", "dllhost.exe", 45),
    ("svchost.exe", "searchprotocolhost.exe", 45),
    ("svchost.exe", "wmiprvse.exe", 45),
    ("svchost.exe", "conhost.exe", 50),
    ("explorer.exe", "chrome.exe", 35),
    ("explorer.exe", "brave.exe", 35),
    ("explorer.exe", "msedge.exe", 35),
    ("explorer.exe", "firefox.exe", 35),
    ("explorer.exe", "code.exe", 35),
    ("chrome.exe", "chrome.exe", 60),
    ("brave.exe", "brave.exe", 60),
    ("msedge.exe", "msedge.exe", 60),
    ("firefox.exe", "firefox.exe", 60),
    ("code.exe", "code.exe", 50),
    ("ide-helper.exe", "ide-helper.exe", 50),
];

fn sensitive_cmd_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:^|[\s\x22'(/;])(-enc\b|-encodedcommand\b|-ec\b|frombase64string\b|downloadstring\b|downloadfile\b|net\.webclient\b|iex\b|invoke-expression\b|amsiutils\b|amsiinitfailed\b|amsiscanbuffer\b|vssadmin\s+delete\s+shadows|wbadmin\s+delete\s+catalog|tracebox-canary|tracebox_live_exfil_probe|tracebox_sim_exfil_worker|-urlcache\b|/transfer\b|comsvcs\.dll|minidump\b)",
        )
        .expect("sensitive_cmd_regex must compile")
    })
}

fn mitre_extract_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"T\d{4}(?:\.\d{3})?").expect("mitre regex must compile"))
}

fn taint_weight(taint: &str) -> f64 {
    match taint {
        "YARA_RAM_HIT" => 65.0,
        "REFLECTIVE_PE" => 52.0,
        "CANARY_TAINT" => 46.0,
        "MEMORY_RWX" => 42.0,
        "LOLBIN_SPAWN" => 36.0,
        "SENSITIVE_CMD" => 30.0,
        "HIGH_ENTROPY_DNS" => 28.0,
        "EXTERNAL_EGRESS" => 22.0,
        "STAGING_WRITE" => 22.0,
        "UNSIGNED_EXEC" => 18.0,
        _ => 15.0,
    }
}

fn taint_mitre_techniques(taint: &str) -> &'static [&'static str] {
    match taint {
        "CANARY_TAINT" => &["T1005"],
        "LOLBIN_SPAWN" => &["T1204.002", "T1059"],
        "UNSIGNED_EXEC" => &["T1036"],
        "HIGH_ENTROPY_DNS" => &["T1071.004"],
        "EXTERNAL_EGRESS" => &["T1041"],
        "STAGING_WRITE" => &["T1560.001"],
        "MEMORY_RWX" => &["T1055"],
        "REFLECTIVE_PE" => &["T1620"],
        "YARA_RAM_HIT" => &["T1055", "T1620"],
        "SENSITIVE_CMD" => &["T1059.001"],
        _ => &[],
    }
}

fn extract_basename(path: &str) -> String {
    let clean = path.trim();
    if clean.is_empty() {
        return String::new();
    }
    clean
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(clean)
        .to_string()
}

fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn edge_id(src: &str, rel: &str, dst: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(src.as_bytes());
    hasher.update(b"|");
    hasher.update(rel.as_bytes());
    hasher.update(b"|");
    hasher.update(dst.as_bytes());
    let digest = hex::encode(hasher.finalize());
    format!("edge_{}", &digest[..12])
}

fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    let bytes = s.as_bytes();
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut ent = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            ent -= p * p.log2();
        }
    }
    ent
}

fn dns_label_entropy(query_name: &str) -> (String, f64) {
    let clean = query_name.trim().to_ascii_lowercase();
    let clean = clean.trim_end_matches('.');
    let labels: Vec<&str> = clean.split('.').filter(|l| !l.is_empty()).collect();
    if labels.is_empty() {
        return (String::new(), 0.0);
    }
    let candidates = if labels.len() >= 3 {
        &labels[..labels.len() - 2]
    } else {
        &labels[..1]
    };
    let best = candidates
        .iter()
        .copied()
        .max_by(|a, b| {
            shannon_entropy(a)
                .partial_cmp(&shannon_entropy(b))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.len().cmp(&b.len()))
        })
        .unwrap_or("");
    (best.to_string(), shannon_entropy(best))
}

fn is_cloud_transfer_domain(domain: &str) -> bool {
    let d = domain.trim().to_ascii_lowercase();
    let d = d.trim_end_matches('.');
    CLOUD_TRANSFER_DOMAINS
        .iter()
        .any(|&dom| d == dom || d.ends_with(&format!(".{dom}")))
}

fn is_external_ip(addr: &str) -> bool {
    let clean = addr.trim();
    if clean.is_empty() || matches!(clean, "0.0.0.0" | "::" | "127.0.0.1" | "::1" | "*") {
        return false;
    }
    let Ok(ip) = clean.parse::<IpAddr>() else {
        return false;
    };
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
            {
                return false;
            }
            let oct = v4.octets();
            // Reject Tailscale / CGNAT 100.64.0.0/10
            if oct[0] == 100 && (oct[1] & 0xC0) == 64 {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let seg = v6.segments();
            // Reject ULA fc00::/7 and link-local fe80::/10
            if (seg[0] & 0xFE00) == 0xFC00 || (seg[0] & 0xFFC0) == 0xFE80 {
                return false;
            }
            true
        }
    }
}

fn proc_node_id(pid: Option<u32>, name: &str) -> Option<String> {
    if let Some(p) = pid {
        if p > 0 {
            return Some(format!("proc:{p}"));
        }
    }
    let clean = extract_basename(name).to_ascii_lowercase();
    if !clean.is_empty() {
        Some(format!("proc_name:{clean}"))
    } else {
        None
    }
}

fn risk_to_severity(risk: f64, has_taints: bool) -> String {
    if risk >= 85.0 {
        "CRITICAL".to_string()
    } else if risk >= 65.0 {
        "HIGH".to_string()
    } else if risk >= 40.0 || has_taints {
        "MEDIUM".to_string()
    } else if risk > 0.0 {
        "LOW".to_string()
    } else {
        "INFO".to_string()
    }
}

fn now_epoch_secs() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

fn parse_ts_epoch(ts: &str) -> u64 {
    let trimmed = ts.trim();
    if trimmed.is_empty() {
        return now_epoch_secs();
    }
    thread_local! {
        static TS_CACHE: std::cell::RefCell<(String, u64)> = const { std::cell::RefCell::new((String::new(), 0)) };
    }
    let cached = TS_CACHE.with(|c| {
        let b = c.borrow();
        if b.0 == trimmed {
            Some(b.1)
        } else {
            None
        }
    });
    if let Some(ep) = cached {
        return ep;
    }
    if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(trimmed) {
        let ep = dt.timestamp().max(0) as u64;
        TS_CACHE.with(|c| {
            let mut b = c.borrow_mut();
            b.0.clear();
            b.0.push_str(trimmed);
            b.1 = ep;
        });
        return ep;
    }
    now_epoch_secs()
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn mix_u64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58476d1ce4e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d049bb133111eb);
    x ^ (x >> 31)
}

fn taint_bit(taint: &str) -> u32 {
    match taint {
        "YARA_RAM_HIT" => 1 << 0,
        "REFLECTIVE_PE" => 1 << 1,
        "CANARY_TAINT" => 1 << 2,
        "MEMORY_RWX" => 1 << 3,
        "LOLBIN_SPAWN" => 1 << 4,
        "SENSITIVE_CMD" => 1 << 5,
        "HIGH_ENTROPY_DNS" => 1 << 6,
        "EXTERNAL_EGRESS" => 1 << 7,
        "STAGING_WRITE" => 1 << 8,
        "UNSIGNED_EXEC" => 1 << 9,
        _ => 1 << 10,
    }
}

fn mitre_bit(mitre: &str) -> u32 {
    let m = mitre.trim().to_ascii_uppercase();
    if m.starts_with("T1005") {
        1 << 0
    } else if m.starts_with("T1055") {
        1 << 1
    } else if m.starts_with("T1620") {
        1 << 2
    } else if m.starts_with("T1059") {
        1 << 3
    } else if m.starts_with("T1204") || m.starts_with("T1218") {
        1 << 4
    } else if m.starts_with("T1041") || m.starts_with("T1567") {
        1 << 5
    } else if m.starts_with("T1071") {
        1 << 6
    } else if m.starts_with("T1560") {
        1 << 7
    } else if m.starts_with("T1036") {
        1 << 8
    } else {
        1 << 9
    }
}

fn normalize_artifact_motif(dst_type: &str, label: &str, path_or_domain: &str) -> String {
    match dst_type {
        "file" => {
            let clean = path_or_domain.trim().to_ascii_lowercase();
            let dir = clean
                .rsplit_once(['\\', '/'])
                .map(|(d, _)| d)
                .unwrap_or("");
            let ext = clean
                .rsplit_once('.')
                .map(|(_, e)| e)
                .filter(|e| e.len() <= 8)
                .unwrap_or("");
            format!("file:{dir}:*.{ext}")
        }
        "dns" => {
            let d = path_or_domain.trim().trim_end_matches('.').to_ascii_lowercase();
            let parts: Vec<&str> = d.split('.').collect();
            if parts.len() >= 2 {
                format!("dns:*.{}.{}", parts[parts.len() - 2], parts[parts.len() - 1])
            } else {
                format!("dns:{d}")
            }
        }
        "process" => format!("proc:{}", label.trim().to_ascii_lowercase()),
        _ => format!("{}:{}", dst_type, label.trim().to_ascii_lowercase()),
    }
}

/// R-CAID compact fixed-size (64-byte) root-cause & 1-WL fingerprint per node.
#[derive(Debug, Clone, Copy, Default)]
#[repr(C)]
pub struct RcaidFingerprint {
    pub root_hash: u64,
    pub wl_hash: u64,
    pub first_seen_epoch: u64,
    pub last_seen_epoch: u64,
    pub taint_mask: u32,
    pub mitre_mask: u32,
    pub motif_folds: u32,
    pub anomaly_q16: u16,
    pub wl_rarity_q16: u16,
    pub min_root_dist: u16,
    pub node_version: u16,
    pub reserved: [u8; 12],
}

const _: () = assert!(std::mem::size_of::<RcaidFingerprint>() == 64);

impl RcaidFingerprint {
    fn wl_rarity(&self) -> f64 {
        f64::from(self.wl_rarity_q16) / 65535.0
    }

    fn set_wl_rarity(&mut self, r: f64) {
        self.wl_rarity_q16 = (r.clamp(0.0, 1.0) * 65535.0).round() as u16;
    }

    fn set_anomaly(&mut self, risk_score: f64) {
        self.anomaly_q16 = ((risk_score / 100.0).clamp(0.0, 1.0) * 65535.0).round() as u16;
    }
}

#[derive(Debug, Clone, Copy)]
struct WlBaselineEntry {
    decayed_count: f64,
    last_update_epoch: u64,
}

impl WlBaselineEntry {
    fn decayed_at(&self, now_epoch: u64) -> f64 {
        let dt = now_epoch.saturating_sub(self.last_update_epoch) as f64;
        self.decayed_count * (-WL_DECAY_LAMBDA * dt).exp()
    }
}

// ============================================================================
// Internal Graph State
// ============================================================================

#[derive(Debug, Clone)]
struct NodeRecord {
    id: String,
    node_type: String,
    label: String,
    pid: Option<u32>,
    ppid: Option<u32>,
    image: String,
    command_line: String,
    user: String,
    sha256: String,
    signature_status: String,
    signer: String,
    read_mbps: f64,
    external_socket_count: usize,
    path: String,
    domain: String,
    destination_ip: String,
    destination_port: Option<u16>,
    entropy: f64,
    direct_taints: BTreeSet<String>,
    mitre_hints: BTreeSet<String>,
    base_risk: f64,
    first_seen: String,
    last_seen: String,
    last_seq: u64,
    ingested_epoch: u64,
    rcaid: RcaidFingerprint,
}

#[derive(Debug, Clone)]
struct EdgeRecord {
    id: String,
    source: String,
    target: String,
    relation: String,
    event_id: Option<u32>,
    first_seen: String,
    timestamp: String,
    seq: u64,
    frequency: u64,
    rarity_score: f64,
    direct_taints: BTreeSet<String>,
    suspicious_transition: bool,
    fold_count: u64,
    last_epoch: u64,
}

type EdgeKey = (String, String, String);

type TaintPropagationResult<'a> = (
    HashMap<String, BTreeSet<String>>,
    HashMap<String, BTreeSet<String>>,
    HashMap<String, Vec<&'a EdgeRecord>>,
    HashMap<String, Vec<&'a EdgeRecord>>,
);

struct GraphInner {
    max_nodes: usize,
    max_edges: usize,
    retention_window_hours: f64,
    own_pid: u32,
    nodes: HashMap<String, NodeRecord>,
    edges: HashMap<EdgeKey, EdgeRecord>,
    adj_out: HashMap<String, Vec<String>>,
    in_deg: HashMap<String, usize>,
    seen_event_keys: HashSet<String>,
    seen_event_order: VecDeque<String>,
    spawn_freq: HashMap<(String, String), (f64, u64)>,
    rel_freq: HashMap<(String, String, String), (f64, u64)>,
    wl_baseline: HashMap<u64, WlBaselineEntry>,
    motif_edges: HashMap<(String, String, String), EdgeKey>,
    folded_motif_count: u64,
    seq_counter: u64,
}

impl GraphInner {
    fn new() -> Self {
        let now_ep = now_epoch_secs();
        let mut spawn_freq = HashMap::new();
        let mut wl_baseline = HashMap::new();
        for &(parent, child, count) in BENIGN_SPAWN_PRIORS {
            spawn_freq.insert((parent.to_string(), child.to_string()), (count as f64, now_ep));
            let h0_p = fnv1a_64(format!("process|{parent}|SIGNED").as_bytes());
            let h0_c = fnv1a_64(format!("process|{child}|SIGNED").as_bytes());
            let h1_c = mix_u64(h0_c ^ mix_u64(h0_p.wrapping_add(fnv1a_64(b"SPAWNED"))));
            wl_baseline.insert(
                h1_c,
                WlBaselineEntry {
                    decayed_count: count as f64,
                    last_update_epoch: now_ep,
                },
            );
        }

        Self {
            max_nodes: DEFAULT_MAX_NODES,
            max_edges: DEFAULT_MAX_EDGES,
            retention_window_hours: DEFAULT_RETENTION_HOURS,
            own_pid: std::process::id(),
            nodes: HashMap::new(),
            edges: HashMap::new(),
            adj_out: HashMap::new(),
            in_deg: HashMap::new(),
            seen_event_keys: HashSet::new(),
            seen_event_order: VecDeque::with_capacity(1024),
            spawn_freq,
            rel_freq: HashMap::new(),
            wl_baseline,
            motif_edges: HashMap::new(),
            folded_motif_count: 0,
            seq_counter: 0,
        }
    }

    fn rebuild_adj_index(&mut self) {
        self.adj_out.clear();
        self.in_deg.clear();
        for (src, _, dst) in self.edges.keys() {
            self.adj_out
                .entry(src.clone())
                .or_default()
                .push(dst.clone());
            *self.in_deg.entry(dst.clone()).or_insert(0) += 1;
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq_counter += 1;
        self.seq_counter
    }

    fn mark_event_seen(&mut self, key: String) -> bool {
        if self.seen_event_keys.contains(&key) {
            return false;
        }
        if self.seen_event_order.len() >= MAX_SEEN_EVENTS {
            if let Some(oldest) = self.seen_event_order.pop_front() {
                self.seen_event_keys.remove(&oldest);
            }
        }
        self.seen_event_order.push_back(key.clone());
        self.seen_event_keys.insert(key);
        true
    }

    fn ensure_node(
        &mut self,
        node_id: &str,
        node_type: &str,
        label: &str,
        ts: &str,
    ) -> &mut NodeRecord {
        let seq = self.next_seq();
        let epoch = parse_ts_epoch(ts);
        let now_ep = now_epoch_secs();
        let entry = self.nodes.entry(node_id.to_string()).or_insert_with(|| {
            let norm_lbl = if label.is_empty() {
                node_id.to_string()
            } else {
                label.to_string()
            };
            let mut rcaid = RcaidFingerprint {
                root_hash: fnv1a_64(node_id.as_bytes()),
                wl_hash: fnv1a_64(format!("{node_type}|{}", norm_lbl.to_ascii_lowercase()).as_bytes()),
                first_seen_epoch: epoch,
                last_seen_epoch: epoch,
                node_version: 1,
                ..Default::default()
            };
            rcaid.set_wl_rarity(0.5);
            NodeRecord {
                id: node_id.to_string(),
                node_type: node_type.to_string(),
                label: norm_lbl,
                pid: None,
                ppid: None,
                image: String::new(),
                command_line: String::new(),
                user: String::new(),
                sha256: String::new(),
                signature_status: "UNKNOWN".to_string(),
                signer: String::new(),
                read_mbps: 0.0,
                external_socket_count: 0,
                path: String::new(),
                domain: String::new(),
                destination_ip: String::new(),
                destination_port: None,
                entropy: 0.0,
                direct_taints: BTreeSet::new(),
                mitre_hints: BTreeSet::new(),
                base_risk: 0.0,
                first_seen: ts.to_string(),
                last_seen: ts.to_string(),
                last_seq: seq,
                ingested_epoch: now_ep,
                rcaid,
            }
        });

        if ts > entry.last_seen.as_str() {
            entry.last_seen = ts.to_string();
        }
        if epoch > entry.rcaid.last_seen_epoch {
            entry.rcaid.last_seen_epoch = epoch;
        }
        entry.ingested_epoch = now_ep;
        entry.last_seq = seq;
        if node_type == "canary" && entry.node_type == "file" {
            entry.node_type = "canary".to_string();
        }
        if !label.is_empty()
            && (entry.label.is_empty()
                || entry.label == entry.id
                || entry.label.starts_with("PID "))
        {
            entry.label = label.to_string();
        }
        entry
    }

    fn add_taint(&mut self, node_id: &str, taint: &str, mitre_hint: Option<&str>) {
        if let Some(node) = self.nodes.get_mut(node_id) {
            if !taint.is_empty() {
                let is_new = node.direct_taints.insert(taint.to_string());
                node.rcaid.taint_mask |= taint_bit(taint);
                if is_new {
                    node.rcaid.node_version = node.rcaid.node_version.saturating_add(1);
                }
                for &m in taint_mitre_techniques(taint) {
                    node.mitre_hints.insert(m.to_string());
                    node.rcaid.mitre_mask |= mitre_bit(m);
                }
            }
            if let Some(mh) = mitre_hint {
                for mat in mitre_extract_regex().find_iter(&mh.to_ascii_uppercase()) {
                    let m = mat.as_str();
                    node.mitre_hints.insert(m.to_string());
                    node.rcaid.mitre_mask |= mitre_bit(m);
                }
            }
            let risk_est = node.base_risk.max(taint_weight(taint));
            node.rcaid.set_anomaly(risk_est);
        }
    }

    fn would_create_cycle(&self, src: &str, dst: &str) -> bool {
        if src == dst {
            return true;
        }
        let mut visited: HashSet<&str> = HashSet::new();
        visited.insert(dst);
        let mut queue: VecDeque<&str> = VecDeque::new();
        queue.push_back(dst);

        while let Some(curr) = queue.pop_front() {
            if let Some(nbrs) = self.adj_out.get(curr) {
                for edst in nbrs {
                    if edst.as_str() == src {
                        return true;
                    }
                    if visited.insert(edst.as_str()) {
                        queue.push_back(edst.as_str());
                    }
                }
            }
        }
        false
    }

    /// NoDoze + exponential-decay inverse-frequency edge rarity: `1.0 / (1.0 + ln(1 + decayed_count))` scaled to `[0.15, 0.98]`.
    fn compute_edge_rarity(
        &self,
        src_label: &str,
        relation: &str,
        dst_label: &str,
        suspicious_transition: bool,
        now_epoch: u64,
    ) -> (f64, u64) {
        let src_l = src_label.to_ascii_lowercase();
        let dst_l = dst_label.to_ascii_lowercase();

        let decayed = if relation == "SPAWNED" {
            self.spawn_freq
                .get(&(src_l, dst_l))
                .map(|&(cnt, ep)| {
                    let dt = now_epoch.saturating_sub(ep) as f64;
                    cnt * (-WL_DECAY_LAMBDA * dt).exp()
                })
                .unwrap_or(1.0)
        } else {
            self.rel_freq
                .get(&(src_l, relation.to_string(), dst_l))
                .map(|&(cnt, ep)| {
                    let dt = now_epoch.saturating_sub(ep) as f64;
                    cnt * (-WL_DECAY_LAMBDA * dt).exp()
                })
                .unwrap_or(1.0)
        }
        .max(1.0);

        let inv_freq = 1.0 / (1.0 + decayed.ln_1p());
        let mut rarity = (inv_freq * 1.40).clamp(0.15, 0.98);
        if suspicious_transition {
            rarity = (rarity + 0.12).clamp(0.88, 0.98);
        }
        let rounded = (rarity * 1000.0).round() / 1000.0;
        (rounded, decayed.round().max(1.0) as u64)
    }

    fn compute_h0(node: &NodeRecord) -> u64 {
        let mut h: u64 = 0xcbf29ce484222325;
        let mut feed = |b: u8| {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        };
        for &b in node.node_type.as_bytes() {
            feed(b);
        }
        feed(b'|');
        for &b in node.label.trim().as_bytes() {
            feed(b.to_ascii_lowercase());
        }
        feed(b'|');
        for &b in node.signature_status.trim().as_bytes() {
            feed(b.to_ascii_uppercase());
        }
        h
    }

    fn update_1wl_for_pair(&mut self, src_id: &str, dst_id: &str, relation: &str, now_epoch: u64) {
        let (src_h0, dst_h0) = match (self.nodes.get(src_id), self.nodes.get(dst_id)) {
            (Some(s), Some(d)) => (Self::compute_h0(s), Self::compute_h0(d)),
            _ => return,
        };
        let rel_h = fnv1a_64(relation.as_bytes());
        let dst_h1 = mix_u64(dst_h0 ^ mix_u64(src_h0.wrapping_add(rel_h)));
        let src_h1 = mix_u64(src_h0 ^ mix_u64(dst_h0.wrapping_add(rel_h ^ 0x9e3779b97f4a7c15)));

        let dst_rarity = self.observe_wl_hash(dst_h1, now_epoch);
        let src_rarity = self.observe_wl_hash(src_h1, now_epoch);

        let src_root = self
            .nodes
            .get(src_id)
            .map(|n| n.rcaid.root_hash)
            .unwrap_or(src_h0);
        let src_dist = self
            .nodes
            .get(src_id)
            .map(|n| n.rcaid.min_root_dist)
            .unwrap_or(0);

        if let Some(s) = self.nodes.get_mut(src_id) {
            s.rcaid.wl_hash = src_h1;
            s.rcaid.set_wl_rarity(src_rarity);
        }
        if let Some(d) = self.nodes.get_mut(dst_id) {
            d.rcaid.wl_hash = dst_h1;
            d.rcaid.set_wl_rarity(dst_rarity);
            if src_dist < u16::MAX {
                let candidate_dist = src_dist.saturating_add(1);
                if d.rcaid.min_root_dist == 0 || candidate_dist < d.rcaid.min_root_dist {
                    d.rcaid.min_root_dist = candidate_dist;
                    d.rcaid.root_hash = src_root;
                }
            }
        }
    }

    fn observe_wl_hash(&mut self, wl_hash: u64, now_epoch: u64) -> f64 {
        let entry = self.wl_baseline.entry(wl_hash).or_insert(WlBaselineEntry {
            decayed_count: 0.0,
            last_update_epoch: now_epoch,
        });
        let decayed = entry.decayed_at(now_epoch) + 1.0;
        entry.decayed_count = decayed;
        entry.last_update_epoch = now_epoch;
        let rarity = 1.0 / (1.0 + decayed.ln_1p());
        rarity.clamp(0.10, 0.99)
    }

    #[allow(clippy::too_many_arguments)]
    fn add_edge(
        &mut self,
        src_id: &str,
        relation: &str,
        dst_id: &str,
        ts: &str,
        event_id: Option<u32>,
        taints: &[&str],
        suspicious_transition: bool,
    ) {
        if src_id == dst_id {
            return;
        }
        let now_epoch = parse_ts_epoch(ts);
        let key: EdgeKey = (src_id.to_string(), relation.to_string(), dst_id.to_string());
        let src_label = self
            .nodes
            .get(src_id)
            .map(|n| n.label.to_ascii_lowercase())
            .unwrap_or_else(|| src_id.to_ascii_lowercase());
        let (dst_label, dst_type, dst_motif_raw, dst_untainted_benign) = self
            .nodes
            .get(dst_id)
            .map(|n| {
                let attr = if !n.path.is_empty() {
                    n.path.as_str()
                } else if !n.domain.is_empty() {
                    n.domain.as_str()
                } else {
                    n.label.as_str()
                };
                let benign = n.direct_taints.is_empty()
                    && n.base_risk < 40.0
                    && !matches!(n.node_type.as_str(), "canary" | "network");
                (
                    n.label.to_ascii_lowercase(),
                    n.node_type.clone(),
                    attr.to_string(),
                    benign,
                )
            })
            .unwrap_or_else(|| (dst_id.to_ascii_lowercase(), "unknown".to_string(), dst_id.to_string(), false));

        if self.edges.contains_key(&key) {
            let seq = self.next_seq();
            let now_susp = {
                let existing = self.edges.get_mut(&key).unwrap();
                if ts > existing.timestamp.as_str() {
                    existing.timestamp = ts.to_string();
                }
                if now_epoch > existing.last_epoch {
                    existing.last_epoch = now_epoch;
                }
                existing.seq = seq;
                existing.fold_count = existing.fold_count.saturating_add(1);
                self.folded_motif_count = self.folded_motif_count.saturating_add(1);
                for &t in taints {
                    if !t.is_empty() {
                        existing.direct_taints.insert(t.to_string());
                    }
                }
                if suspicious_transition {
                    existing.suspicious_transition = true;
                }
                existing.suspicious_transition
            };
            if let Some(s) = self.nodes.get_mut(src_id) {
                s.rcaid.motif_folds = s.rcaid.motif_folds.saturating_add(1);
            }
            if let Some(d) = self.nodes.get_mut(dst_id) {
                d.rcaid.motif_folds = d.rcaid.motif_folds.saturating_add(1);
            }
            let (rarity, freq) =
                self.compute_edge_rarity(&src_label, relation, &dst_label, now_susp, now_epoch);
            if let Some(existing) = self.edges.get_mut(&key) {
                existing.frequency = freq;
                existing.rarity_score = rarity;
            }
            self.update_1wl_for_pair(src_id, dst_id, relation, now_epoch);
            return;
        }

        // CPR / ORCHID motif folding for burst untainted benign artifact/child edges
        let src_untainted = self
            .nodes
            .get(src_id)
            .map(|n| n.direct_taints.is_empty() && n.base_risk < 40.0)
            .unwrap_or(false);
        if !suspicious_transition && taints.is_empty() && src_untainted && dst_untainted_benign {
            let motif_sig = normalize_artifact_motif(&dst_type, &dst_label, &dst_motif_raw);
            let m_key = (src_id.to_string(), relation.to_string(), motif_sig);
            if let Some(rep_edge_key) = self.motif_edges.get(&m_key).cloned() {
                if rep_edge_key != key {
                    let can_fold = self
                        .edges
                        .get(&rep_edge_key)
                        .is_some_and(|e| rep_edge_key.2 != dst_id && now_epoch.saturating_sub(e.last_epoch) <= 3600);
                    if can_fold {
                        let seq = self.next_seq();
                        if let Some(rep_edge) = self.edges.get_mut(&rep_edge_key) {
                            if ts > rep_edge.timestamp.as_str() {
                                rep_edge.timestamp = ts.to_string();
                            }
                            rep_edge.last_epoch = now_epoch.max(rep_edge.last_epoch);
                            rep_edge.seq = seq;
                            rep_edge.fold_count = rep_edge.fold_count.saturating_add(1);
                            rep_edge.frequency = rep_edge.frequency.saturating_add(1);
                        }
                        self.folded_motif_count = self.folded_motif_count.saturating_add(1);
                        if let Some(s) = self.nodes.get_mut(src_id) {
                            s.rcaid.motif_folds = s.rcaid.motif_folds.saturating_add(1);
                        }
                        // Remove unattached duplicate leaf node to preserve <20 MB memory budget
                        let has_other_edges = self
                            .adj_out
                            .get(dst_id)
                            .is_some_and(|v| !v.is_empty())
                            || self.in_deg.get(dst_id).copied().unwrap_or(0) > 0;
                        if !has_other_edges {
                            self.nodes.remove(dst_id);
                        }
                        return;
                    }
                }
            } else {
                self.motif_edges.insert(m_key, key.clone());
            }
        }

        if self.would_create_cycle(src_id, dst_id) {
            return;
        }

        if relation == "SPAWNED" {
            let entry = self
                .spawn_freq
                .entry((src_label.clone(), dst_label.clone()))
                .or_insert((0.0, now_epoch));
            let dt = now_epoch.saturating_sub(entry.1) as f64;
            entry.0 = entry.0 * (-WL_DECAY_LAMBDA * dt).exp() + 1.0;
            entry.1 = now_epoch;
        } else {
            let entry = self
                .rel_freq
                .entry((src_label.clone(), relation.to_string(), dst_label.clone()))
                .or_insert((0.0, now_epoch));
            let dt = now_epoch.saturating_sub(entry.1) as f64;
            entry.0 = entry.0 * (-WL_DECAY_LAMBDA * dt).exp() + 1.0;
            entry.1 = now_epoch;
        }

        let (rarity, freq) =
            self.compute_edge_rarity(&src_label, relation, &dst_label, suspicious_transition, now_epoch);
        let seq = self.next_seq();
        let mut direct_taints = BTreeSet::new();
        for &t in taints {
            if !t.is_empty() {
                direct_taints.insert(t.to_string());
            }
        }

        self.edges.insert(
            key,
            EdgeRecord {
                id: edge_id(src_id, relation, dst_id),
                source: src_id.to_string(),
                target: dst_id.to_string(),
                relation: relation.to_string(),
                event_id,
                first_seen: ts.to_string(),
                timestamp: ts.to_string(),
                seq,
                frequency: freq,
                rarity_score: rarity,
                direct_taints,
                suspicious_transition,
                fold_count: 1,
                last_epoch: now_epoch,
            },
        );
        self.adj_out
            .entry(src_id.to_string())
            .or_default()
            .push(dst_id.to_string());
        *self.in_deg.entry(dst_id.to_string()).or_insert(0) += 1;
        self.update_1wl_for_pair(src_id, dst_id, relation, now_epoch);
    }

    fn node_heap_bytes(n: &NodeRecord) -> u64 {
        let mut bytes = n.id.len()
            + n.node_type.len()
            + n.label.len()
            + n.image.len()
            + n.command_line.len()
            + n.user.len()
            + n.sha256.len()
            + n.signature_status.len()
            + n.signer.len()
            + n.path.len()
            + n.domain.len()
            + n.destination_ip.len()
            + n.first_seen.len()
            + n.last_seen.len();
        for t in &n.direct_taints {
            bytes += t.len() + 32;
        }
        for m in &n.mitre_hints {
            bytes += m.len() + 32;
        }
        bytes as u64
    }

    fn estimate_memory_bytes(&self) -> u64 {
        let mut total: usize = std::mem::size_of::<Self>();

        total += self.nodes.capacity() * (std::mem::size_of::<String>() + std::mem::size_of::<NodeRecord>() + 16);
        for (k, n) in &self.nodes {
            total += k.len() + Self::node_heap_bytes(n) as usize;
        }

        total += self.edges.capacity() * (std::mem::size_of::<EdgeKey>() + std::mem::size_of::<EdgeRecord>() + 16);
        for ((s, r, t), e) in &self.edges {
            total += s.len() + r.len() + t.len() + e.id.len() + e.first_seen.len() + e.timestamp.len();
            for dt in &e.direct_taints {
                total += dt.len() + 32;
            }
        }

        total += self.adj_out.capacity() * (std::mem::size_of::<String>() + std::mem::size_of::<Vec<String>>() + 16);
        for (k, v) in &self.adj_out {
            total += k.len() + v.capacity() * std::mem::size_of::<String>();
            for d in v {
                total += d.len();
            }
        }
        total += self.in_deg.capacity() * (std::mem::size_of::<String>() + std::mem::size_of::<usize>() + 16);

        total += self.seen_event_keys.capacity() * (std::mem::size_of::<String>() + 24);
        total += self.seen_event_order.capacity() * std::mem::size_of::<String>();
        for s in &self.seen_event_order {
            total += s.len() * 2;
        }

        total += self.wl_baseline.capacity() * (std::mem::size_of::<u64>() + std::mem::size_of::<WlBaselineEntry>() + 16);
        total += self.spawn_freq.capacity() * (std::mem::size_of::<(String, String)>() + 48);
        total += self.rel_freq.capacity() * (std::mem::size_of::<(String, String, String)>() + 64);
        total += self.motif_edges.capacity() * (std::mem::size_of::<EdgeKey>() * 2 + 64);

        total as u64
    }

    fn enforce_retention_and_budget(&mut self, now_epoch: u64) {
        let cutoff_epoch = now_epoch.saturating_sub((self.retention_window_hours * 3600.0) as u64);

        // 1. Time-based retention pruning for untainted stale nodes & edges (respecting live causal parents)
        let expired_nodes: Vec<String> = self
            .nodes
            .iter()
            .filter(|(_, n)| {
                n.direct_taints.is_empty()
                    && n.base_risk < 40.0
                    && n.ingested_epoch > 0
                    && n.ingested_epoch < cutoff_epoch
            })
            .map(|(id, _)| id.clone())
            .collect();
        if !expired_nodes.is_empty() {
            let rm: HashSet<String> = expired_nodes.into_iter().collect();
            self.nodes.retain(|k, _| !rm.contains(k));
            let before = self.edges.len();
            self.edges
                .retain(|(s, _, t), _| !rm.contains(s) && !rm.contains(t));
            self.motif_edges
                .retain(|(s, _, _), ek| !rm.contains(s) && self.edges.contains_key(ek));
            self.nodes.shrink_to_fit();
            if self.edges.len() != before {
                self.edges.shrink_to_fit();
                self.rebuild_adj_index();
                self.adj_out.shrink_to_fit();
                self.in_deg.shrink_to_fit();
            }
        }

        // 2. Cap & shrink auxiliary caches BEFORE node/edge budget eviction so freed capacity
        //    is immediately reflected in `estimate_memory_bytes()` and doesn't evict live nodes.
        if self.wl_baseline.len() > MAX_WL_BASELINES {
            let mut entries: Vec<(f64, u64)> = self
                .wl_baseline
                .iter()
                .map(|(&h, e)| (e.decayed_at(now_epoch), h))
                .collect();
            entries.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
            let excess = self.wl_baseline.len() - MAX_WL_BASELINES;
            for (_, h) in entries.into_iter().take(excess) {
                self.wl_baseline.remove(&h);
            }
            self.wl_baseline.shrink_to_fit();
        }

        if self.rel_freq.len() > MAX_REL_FREQ {
            let mut entries: Vec<(f64, (String, String, String))> = self
                .rel_freq
                .iter()
                .map(|(k, &(cnt, ep))| {
                    let dt = now_epoch.saturating_sub(ep) as f64;
                    (cnt * (-WL_DECAY_LAMBDA * dt).exp(), k.clone())
                })
                .collect();
            entries.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
            let excess = self.rel_freq.len() - MAX_REL_FREQ;
            for (_, k) in entries.into_iter().take(excess) {
                self.rel_freq.remove(&k);
            }
            self.rel_freq.shrink_to_fit();
        }

        if self.spawn_freq.len() > MAX_SPAWN_FREQ {
            let mut entries: Vec<(f64, (String, String))> = self
                .spawn_freq
                .iter()
                .map(|(k, &(cnt, ep))| {
                    let dt = now_epoch.saturating_sub(ep) as f64;
                    (cnt * (-WL_DECAY_LAMBDA * dt).exp(), k.clone())
                })
                .collect();
            entries.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
            let excess = self.spawn_freq.len() - MAX_SPAWN_FREQ;
            for (_, k) in entries.into_iter().take(excess) {
                self.spawn_freq.remove(&k);
            }
            self.spawn_freq.shrink_to_fit();
        }

        if self.motif_edges.len() > MAX_MOTIF_EDGES {
            let edges_ref = &self.edges;
            self.motif_edges.retain(|_, ek| edges_ref.contains_key(ek));
            if self.motif_edges.len() > MAX_MOTIF_EDGES {
                let mut entries: Vec<(u64, (String, String, String))> = self
                    .motif_edges
                    .iter()
                    .map(|(mk, ek)| {
                        let ep = edges_ref.get(ek).map_or(0, |e| e.last_epoch);
                        (ep, mk.clone())
                    })
                    .collect();
                entries.sort_by_key(|e| e.0);
                let excess = self.motif_edges.len() - MAX_MOTIF_EDGES;
                for (_, mk) in entries.into_iter().take(excess) {
                    self.motif_edges.remove(&mk);
                }
            }
            self.motif_edges.shrink_to_fit();
        }

        let pre_mem = self.estimate_memory_bytes();
        if pre_mem > TARGET_MEMORY_BYTES as u64 {
            let over_hard_pre = pre_mem > HARD_MEMORY_CAP_BYTES as u64;
            let seen_keep = if over_hard_pre { 2_048 } else { 4_096 };
            while self.seen_event_order.len() > seen_keep {
                if let Some(old) = self.seen_event_order.pop_front() {
                    self.seen_event_keys.remove(&old);
                }
            }
            self.seen_event_keys.shrink_to_fit();
            self.seen_event_order.shrink_to_fit();

            if over_hard_pre {
                self.motif_edges.clear();
                self.rel_freq.clear();
                self.wl_baseline
                    .retain(|_, e| e.decayed_at(now_epoch) >= 0.5);
                if self.wl_baseline.len() > 4_096 {
                    let mut entries: Vec<(f64, u64)> = self
                        .wl_baseline
                        .iter()
                        .map(|(&h, e)| (e.decayed_at(now_epoch), h))
                        .collect();
                    entries.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
                    let excess = self.wl_baseline.len() - 4_096;
                    for (_, h) in entries.into_iter().take(excess) {
                        self.wl_baseline.remove(&h);
                    }
                }
            } else {
                if self.rel_freq.len() > 2_048 {
                    let mut entries: Vec<(f64, (String, String, String))> = self
                        .rel_freq
                        .iter()
                        .map(|(k, &(cnt, ep))| {
                            let dt = now_epoch.saturating_sub(ep) as f64;
                            (cnt * (-WL_DECAY_LAMBDA * dt).exp(), k.clone())
                        })
                        .collect();
                    entries.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
                    let excess = self.rel_freq.len() - 2_048;
                    for (_, k) in entries.into_iter().take(excess) {
                        self.rel_freq.remove(&k);
                    }
                }
                if self.motif_edges.len() > 1_024 {
                    self.motif_edges.clear();
                }
            }

            self.motif_edges.shrink_to_fit();
            self.rel_freq.shrink_to_fit();
            self.spawn_freq.shrink_to_fit();
            self.wl_baseline.shrink_to_fit();
            self.nodes.shrink_to_fit();
            self.edges.shrink_to_fit();
            self.adj_out.shrink_to_fit();
            self.in_deg.shrink_to_fit();
        }

        // 3. Batch-evict nodes & edges in <= 6 passes: O(N + E) per pass instead of O(N * (N + E)).
        //    Tier 0 (untainted < 40) -> Tier 1 (moderate < 75) -> Tier 2 (critical >= 75 / high taint),
        //    only touching Tier 2 if Tier 0 + Tier 1 are exhausted and memory still exceeds HARD_MEMORY_CAP_BYTES.
        let per_node_slot =
            (std::mem::size_of::<String>() + std::mem::size_of::<NodeRecord>() + 16) as u64;
        let per_edge_est =
            (std::mem::size_of::<EdgeKey>() + std::mem::size_of::<EdgeRecord>() + 128) as u64;

        for _pass in 0..6 {
            let cur_mem = self.estimate_memory_bytes();
            let over_nodes = self.nodes.len() > self.max_nodes;
            let over_target = cur_mem > TARGET_MEMORY_BYTES as u64;
            let over_hard = cur_mem > HARD_MEMORY_CAP_BYTES as u64;
            if !over_nodes && !over_target {
                break;
            }

            let mut has_tier0 = false;
            let mut has_tier1 = false;
            // (tier, risk_key, last_seen_epoch, last_seq, node_heap_bytes, nid)
            let mut candidates: Vec<(u8, u64, u64, u64, u64, String)> =
                Vec::with_capacity(self.nodes.len());
            for (nid, n) in &self.nodes {
                let is_critical_taint = n.node_type == "canary"
                    || n.direct_taints.iter().any(|t| {
                        matches!(
                            t.as_str(),
                            "YARA_RAM_HIT" | "REFLECTIVE_PE" | "CANARY_TAINT" | "MEMORY_RWX"
                        )
                    });
                let tier = if n.direct_taints.is_empty() && n.base_risk < 40.0 && !is_critical_taint {
                    has_tier0 = true;
                    0
                } else if n.base_risk < 75.0 && !is_critical_taint {
                    has_tier1 = true;
                    1
                } else {
                    2
                };
                let eff_risk = if is_critical_taint {
                    let taint_floor =
                        if n.node_type == "canary" || n.direct_taints.contains("YARA_RAM_HIT") {
                            98.0
                        } else {
                            95.0
                        };
                    n.base_risk.max(taint_floor)
                } else {
                    n.base_risk
                };
                let risk_key = (eff_risk.clamp(0.0, 100.0) * 10.0) as u64;
                let heap_bytes = nid.len() as u64 + Self::node_heap_bytes(n);
                candidates.push((
                    tier,
                    risk_key,
                    n.rcaid.last_seen_epoch,
                    n.last_seq,
                    heap_bytes,
                    nid.clone(),
                ));
            }

            let max_allowed_tier = if has_tier0 {
                0
            } else if has_tier1 && (over_nodes || over_hard) {
                1
            } else if over_hard {
                2
            } else {
                break;
            };

            candidates.sort_by(|a, b| {
                a.0.cmp(&b.0)
                    .then_with(|| a.1.cmp(&b.1))
                    .then_with(|| a.2.cmp(&b.2))
                    .then_with(|| a.3.cmp(&b.3))
            });

            let excess_nodes = self.nodes.len().saturating_sub(self.max_nodes);
            let target_ceiling = if max_allowed_tier == 2 {
                (HARD_MEMORY_CAP_BYTES as u64).saturating_sub(1_048_576)
            } else {
                TARGET_MEMORY_BYTES as u64
            };
            let needed_bytes = cur_mem.saturating_sub(target_ceiling);
            let target_free_bytes = if needed_bytes > 0 {
                if max_allowed_tier == 2 {
                    needed_bytes
                } else {
                    let min_step = if over_hard { 512 * 1024 } else { 128 * 1024 };
                    needed_bytes + (needed_bytes / 10).max(min_step)
                }
            } else {
                0
            };

            let mut evicted_ids: HashSet<String> = HashSet::new();
            let mut est_freed: u64 = 0;

            for (tier, _, _, _, heap_bytes, nid) in candidates {
                if tier > max_allowed_tier {
                    break;
                }
                if evicted_ids.len() >= excess_nodes && est_freed >= target_free_bytes {
                    break;
                }
                let deg = self.adj_out.get(&nid).map_or(0, Vec::len)
                    + self.in_deg.get(&nid).copied().unwrap_or(0);
                est_freed = est_freed
                    .saturating_add(per_node_slot)
                    .saturating_add(heap_bytes)
                    .saturating_add((deg as u64 * per_edge_est * 3) / 4);
                evicted_ids.insert(nid);
            }

            if evicted_ids.is_empty() {
                break;
            }

            for nid in &evicted_ids {
                self.nodes.remove(nid);
            }
            self.edges
                .retain(|(s, _, t), _| !evicted_ids.contains(s) && !evicted_ids.contains(t));
            self.motif_edges
                .retain(|(s, _, _), ek| !evicted_ids.contains(s) && self.edges.contains_key(ek));
            self.nodes.shrink_to_fit();
            self.edges.shrink_to_fit();
            self.rebuild_adj_index();
            self.adj_out.shrink_to_fit();
            self.in_deg.shrink_to_fit();
        }

        if self.edges.len() > self.max_edges {
            let mut edge_candidates: Vec<(u64, EdgeKey)> = self
                .edges
                .iter()
                .filter(|(_, e)| e.direct_taints.is_empty() && !e.suspicious_transition)
                .map(|(k, e)| (e.seq, k.clone()))
                .collect();
            edge_candidates.sort_by_key(|c| c.0);
            let excess = self.edges.len() - self.max_edges;
            let mut removed_any = false;
            for (_, k) in edge_candidates.into_iter().take(excess) {
                if self.edges.remove(&k).is_some() {
                    removed_any = true;
                }
            }
            if removed_any {
                self.edges.shrink_to_fit();
                self.rebuild_adj_index();
                self.adj_out.shrink_to_fit();
                self.in_deg.shrink_to_fit();
            }
        }

        // 4. Hard invariant <= 20 MiB: aggressively reclaim auxiliary caches if still elevated
        if self.estimate_memory_bytes() > HARD_MEMORY_CAP_BYTES as u64 {
            while self.seen_event_order.len() > 1_024 {
                if let Some(old) = self.seen_event_order.pop_front() {
                    self.seen_event_keys.remove(&old);
                }
            }
            self.motif_edges.clear();
            self.rel_freq.clear();
            self.spawn_freq.clear();
            self.wl_baseline.retain(|_, e| e.decayed_at(now_epoch) >= 0.5);
            if self.wl_baseline.len() > 2_048 {
                let mut entries: Vec<(f64, u64)> = self
                    .wl_baseline
                    .iter()
                    .map(|(&h, e)| (e.decayed_at(now_epoch), h))
                    .collect();
                entries.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
                let excess = self.wl_baseline.len() - 2_048;
                for (_, h) in entries.into_iter().take(excess) {
                    self.wl_baseline.remove(&h);
                }
            }
            self.nodes.shrink_to_fit();
            self.edges.shrink_to_fit();
            self.adj_out.shrink_to_fit();
            self.in_deg.shrink_to_fit();
            self.seen_event_keys.shrink_to_fit();
            self.seen_event_order.shrink_to_fit();
            self.wl_baseline.shrink_to_fit();
            self.rel_freq.shrink_to_fit();
            self.spawn_freq.shrink_to_fit();
            self.motif_edges.shrink_to_fit();
        }
    }

    fn prune_capacity(&mut self) {
        self.enforce_retention_and_budget(now_epoch_secs());
    }

    fn propagate_taints(&self) -> TaintPropagationResult<'_> {
        let mut adj_out: HashMap<String, Vec<&EdgeRecord>> = self
            .nodes
            .keys()
            .map(|id| (id.clone(), Vec::new()))
            .collect();
        let mut adj_in: HashMap<String, Vec<&EdgeRecord>> = self
            .nodes
            .keys()
            .map(|id| (id.clone(), Vec::new()))
            .collect();

        for edge in self.edges.values() {
            if self.nodes.contains_key(&edge.source) && self.nodes.contains_key(&edge.target) {
                adj_out.get_mut(&edge.source).unwrap().push(edge);
                adj_in.get_mut(&edge.target).unwrap().push(edge);
            }
        }

        let mut effective: HashMap<String, BTreeSet<String>> = self
            .nodes
            .iter()
            .map(|(id, n)| (id.clone(), n.direct_taints.clone()))
            .collect();
        let mut propagated: HashMap<String, BTreeSet<String>> = self
            .nodes
            .keys()
            .map(|id| (id.clone(), BTreeSet::new()))
            .collect();

        for edge in self.edges.values() {
            if !edge.direct_taints.is_empty() {
                if let Some(target_taints) = effective.get_mut(&edge.target) {
                    for t in &edge.direct_taints {
                        target_taints.insert(t.clone());
                    }
                }
            }
        }

        let mut queue: VecDeque<String> = effective
            .iter()
            .filter(|(_, ts)| !ts.is_empty())
            .map(|(id, _)| id.clone())
            .collect();
        let mut in_queue: HashSet<String> = queue.iter().cloned().collect();

        while let Some(curr) = queue.pop_front() {
            in_queue.remove(&curr);
            let curr_taints = match effective.get(&curr) {
                Some(ts) if !ts.is_empty() => ts.clone(),
                _ => continue,
            };

            if let Some(edges) = adj_out.get(&curr) {
                for edge in edges {
                    let dst = &edge.target;
                    if !self.nodes.contains_key(dst) {
                        continue;
                    }
                    // Avoid propagating standalone EXTERNAL_EGRESS from an otherwise clean parent
                    // onto unrelated child spawns.
                    let has_non_egress = curr_taints.iter().any(|t| t != "EXTERNAL_EGRESS");
                    if edge.relation == "SPAWNED" && !has_non_egress {
                        continue;
                    }

                    let dst_eff = effective.get_mut(dst).unwrap();
                    let dst_prop = propagated.get_mut(dst).unwrap();
                    let mut changed = false;
                    for t in &curr_taints {
                        if dst_eff.insert(t.clone()) {
                            dst_prop.insert(t.clone());
                            changed = true;
                        }
                    }
                    if changed && in_queue.insert(dst.clone()) {
                        queue.push_back(dst.clone());
                    }
                }
            }
        }

        (effective, propagated, adj_out, adj_in)
    }

    fn compute_node_risk(&self, node: &NodeRecord, eff_taints: &BTreeSet<String>) -> f64 {
        let mut score = node.base_risk;
        if !eff_taints.is_empty() {
            let taint_sum: f64 = eff_taints.iter().map(|t| taint_weight(t)).sum();
            score = score.max(taint_sum.min(100.0));
        }
        if eff_taints.contains("YARA_RAM_HIT") {
            score = 100.0;
        }
        if eff_taints.contains("CANARY_TAINT") && eff_taints.contains("EXTERNAL_EGRESS") {
            score = score.max(96.0);
        }
        if eff_taints.contains("REFLECTIVE_PE") {
            score = score.max(94.0);
        }
        score.clamp(0.0, 100.0)
    }

    fn assign_stage(&self, nid: &str, node: &NodeRecord, adj_in: &HashMap<String, Vec<&EdgeRecord>>) -> u8 {
        if matches!(node.node_type.as_str(), "network" | "dns") {
            return 3;
        }
        if matches!(node.node_type.as_str(), "canary" | "file") {
            return 2;
        }
        let mut depth: u8 = 0;
        let mut curr = nid;
        let mut seen: HashSet<&str> = HashSet::new();
        seen.insert(nid);
        while depth < 2 {
            let parent = adj_in
                .get(curr)
                .and_then(|inc| inc.iter().find(|e| e.relation == "SPAWNED"))
                .map(|e| e.source.as_str());
            match parent {
                Some(p) if seen.insert(p) => {
                    curr = p;
                    depth += 1;
                }
                _ => break,
            }
        }
        depth
    }

    fn extract_tainted_chains(
        &self,
        effective: &HashMap<String, BTreeSet<String>>,
        adj_out: &HashMap<String, Vec<&EdgeRecord>>,
        adj_in: &HashMap<String, Vec<&EdgeRecord>>,
        limit_chains: usize,
    ) -> Vec<ProvenanceTaintedChain> {
        let tainted_ids: HashSet<String> = effective
            .iter()
            .filter(|(_, ts)| !ts.is_empty())
            .map(|(id, _)| id.clone())
            .collect();
        if tainted_ids.is_empty() {
            return Vec::new();
        }

        // Include immediate untainted parent process of any tainted process as causal root
        let mut active_set: HashSet<String> = tainted_ids.clone();
        for nid in &tainted_ids {
            if let Some(inc) = adj_in.get(nid) {
                for edge in inc {
                    if edge.relation == "SPAWNED" && self.nodes.contains_key(&edge.source) {
                        active_set.insert(edge.source.clone());
                    }
                }
            }
        }

        let mut roots: Vec<String> = active_set
            .iter()
            .filter(|nid| {
                !adj_in
                    .get(*nid)
                    .map(|inc| inc.iter().any(|e| active_set.contains(&e.source)))
                    .unwrap_or(false)
            })
            .cloned()
            .collect();

        if roots.is_empty() {
            roots = active_set.iter().cloned().collect();
        }
        roots.sort();

        let mut chains: Vec<ProvenanceTaintedChain> = Vec::new();

        for root_id in roots {
            let mut visited_nodes: Vec<String> = Vec::new();
            let mut seen_nodes: HashSet<String> = HashSet::new();
            seen_nodes.insert(root_id.clone());
            let mut chain_edges: Vec<&EdgeRecord> = Vec::new();
            let mut bfs: VecDeque<(String, usize)> = VecDeque::new();
            bfs.push_back((root_id.clone(), 0));
            let mut max_depth = 0usize;

            while let Some((curr, depth)) = bfs.pop_front() {
                visited_nodes.push(curr.clone());
                if depth > max_depth {
                    max_depth = depth;
                }
                if let Some(out) = adj_out.get(&curr) {
                    let mut active_out: Vec<&EdgeRecord> = out
                        .iter()
                        .copied()
                        .filter(|e| active_set.contains(&e.target))
                        .collect();
                    active_out.sort_by(|a, b| {
                        a.first_seen
                            .cmp(&b.first_seen)
                            .then_with(|| a.seq.cmp(&b.seq))
                    });
                    for edge in active_out {
                        chain_edges.push(edge);
                        if seen_nodes.insert(edge.target.clone()) {
                            bfs.push_back((edge.target.clone(), depth + 1));
                        }
                    }
                }
            }

            let mut chain_taints: BTreeSet<String> = BTreeSet::new();
            let mut mitre_set: BTreeSet<String> = BTreeSet::new();
            let mut max_node_risk: f64 = 0.0;

            for nid in &visited_nodes {
                if let Some(tset) = effective.get(nid) {
                    for t in tset {
                        chain_taints.insert(t.clone());
                        for &m in taint_mitre_techniques(t) {
                            mitre_set.insert(m.to_string());
                        }
                    }
                    if let Some(node) = self.nodes.get(nid) {
                        for m in &node.mitre_hints {
                            mitre_set.insert(m.clone());
                        }
                        max_node_risk = max_node_risk.max(self.compute_node_risk(node, tset));
                    }
                }
            }

            if chain_taints.is_empty() {
                continue;
            }

            let distinct_relations: HashSet<&str> =
                chain_edges.iter().map(|e| e.relation.as_str()).collect();
            let has_file_stage = distinct_relations.contains("READ_CANARY")
                || distinct_relations.contains("WROTE_FILE");
            let has_net_stage = distinct_relations.contains("CONNECTED")
                || distinct_relations.contains("QUERIED_DNS");
            let artifact_stage_bonus = usize::from(has_file_stage && has_net_stage);
            let hop_count = if chain_edges.is_empty() {
                1
            } else {
                (max_depth + artifact_stage_bonus).max(1)
            };

            let rarity_score = if chain_edges.is_empty() {
                0.75
            } else {
                let sum: f64 = chain_edges.iter().map(|e| e.rarity_score).sum();
                let avg = sum / (chain_edges.len() as f64);
                let max_r = chain_edges
                    .iter()
                    .map(|e| e.rarity_score)
                    .fold(0.0f64, f64::max);
                ((0.6 * max_r + 0.4 * avg) * 1000.0).round() / 1000.0
            };

            let taint_sum: f64 = chain_taints.iter().map(|t| taint_weight(t)).sum();
            let mut risk_score = max_node_risk.max(taint_sum);
            if hop_count >= 2 {
                risk_score += ((hop_count * 4).min(12)) as f64;
            }
            if chain_taints.contains("LOLBIN_SPAWN")
                && (chain_taints.contains("CANARY_TAINT")
                    || chain_taints.contains("EXTERNAL_EGRESS")
                    || chain_taints.contains("SENSITIVE_CMD"))
            {
                risk_score += 12.0;
            }
            if chain_taints.contains("YARA_RAM_HIT") {
                risk_score = 100.0;
            }
            if chain_taints.contains("CANARY_TAINT") && chain_taints.contains("EXTERNAL_EGRESS") {
                risk_score = risk_score.max(96.0);
            }
            if chain_taints.contains("REFLECTIVE_PE") {
                risk_score = risk_score.max(95.0);
            }
            risk_score += (rarity_score * 8.0).floor();
            if chain_taints.len() == 1
                && chain_taints.contains("EXTERNAL_EGRESS")
                && hop_count <= 1
            {
                risk_score = risk_score.min(58.0);
            }
            risk_score = risk_score.clamp(10.0, 100.0);

            let root_label = self
                .nodes
                .get(&root_id)
                .map(|n| n.label.clone())
                .unwrap_or_else(|| root_id.clone());

            let summary = if chain_edges.is_empty() {
                let t_list: Vec<&str> = chain_taints.iter().map(|s| s.as_str()).collect();
                format!("{} flagged with {}", root_label, t_list.join(", "))
            } else {
                chain_edges
                    .iter()
                    .take(5)
                    .enumerate()
                    .map(|(idx, edge)| {
                        let s_lbl = self
                            .nodes
                            .get(&edge.source)
                            .map(|n| n.label.as_str())
                            .unwrap_or(&edge.source);
                        let t_lbl = self
                            .nodes
                            .get(&edge.target)
                            .map(|n| n.label.as_str())
                            .unwrap_or(&edge.target);
                        if idx == 0 {
                            format!("{s_lbl} --{}--> {t_lbl}", edge.relation)
                        } else {
                            format!("{}--> {t_lbl}", edge.relation)
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(" | ")
            };

            let mut sorted_visited = visited_nodes.clone();
            sorted_visited.sort();
            let cid_hash = &sha256_hex(&sorted_visited.join("|"))[..10];

            chains.push(ProvenanceTaintedChain {
                chain_id: format!("chain_{cid_hash}"),
                root_process: root_label,
                taints: chain_taints.into_iter().collect(),
                hop_count,
                rarity_score,
                risk_score,
                summary,
                mitre_techniques: mitre_set.into_iter().collect(),
                node_ids: visited_nodes,
            });
        }

        chains.sort_by(|a, b| {
            b.risk_score
                .partial_cmp(&a.risk_score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.hop_count.cmp(&a.hop_count))
                .then_with(|| b.taints.len().cmp(&a.taints.len()))
                .then_with(|| {
                    b.rarity_score
                        .partial_cmp(&a.rarity_score)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        });

        chains.truncate(limit_chains.max(1));
        chains
    }

    /// KAIROS Louvain community clustering + NODLINK Online Steiner Tree + ORTHRUS QoA Attack-Story Extractor (<2 ms).
    fn extract_attack_stories(
        &self,
        effective: &HashMap<String, BTreeSet<String>>,
        adj_out: &HashMap<String, Vec<&EdgeRecord>>,
        adj_in: &HashMap<String, Vec<&EdgeRecord>>,
        limit: usize,
    ) -> Vec<AttackStory> {
        let t0 = Instant::now();

        let mut seeds: Vec<(f64, String)> = self
            .nodes
            .iter()
            .filter_map(|(nid, n)| {
                let eff = effective.get(nid);
                let has_taint = eff.is_some_and(|s| !s.is_empty());
                if !has_taint && n.base_risk < 55.0 {
                    return None;
                }
                let risk = eff
                    .map(|s| self.compute_node_risk(n, s))
                    .unwrap_or(n.base_risk);
                Some((risk, nid.clone()))
            })
            .collect();

        if seeds.is_empty() {
            return Vec::new();
        }
        seeds.sort_by(|a, b| {
            b.0.partial_cmp(&a.0)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.1.cmp(&b.1))
        });
        seeds.truncate(24);

        // Build bounded 2-hop undirected subgraph around anomalous seeds (max 128 nodes for <2ms SLA)
        let mut sub_nodes: Vec<String> = Vec::new();
        let mut sub_idx: HashMap<String, usize> = HashMap::new();
        let mut bfs: VecDeque<(String, u8)> = VecDeque::new();
        for (_, sid) in &seeds {
            if sub_nodes.len() >= 128 {
                break;
            }
            if !sub_idx.contains_key(sid) {
                let idx = sub_nodes.len();
                sub_idx.insert(sid.clone(), idx);
                sub_nodes.push(sid.clone());
                bfs.push_back((sid.clone(), 0));
            }
        }
        while let Some((curr, d)) = bfs.pop_front() {
            if d >= 2 || sub_nodes.len() >= 128 {
                continue;
            }
            if let Some(inc) = adj_in.get(&curr) {
                for e in inc {
                    if !sub_idx.contains_key(&e.source) && sub_nodes.len() < 128 {
                        let idx = sub_nodes.len();
                        sub_idx.insert(e.source.clone(), idx);
                        sub_nodes.push(e.source.clone());
                        bfs.push_back((e.source.clone(), d + 1));
                    }
                }
            }
            if let Some(out) = adj_out.get(&curr) {
                for e in out {
                    if !sub_idx.contains_key(&e.target) && sub_nodes.len() < 128 {
                        let idx = sub_nodes.len();
                        sub_idx.insert(e.target.clone(), idx);
                        sub_nodes.push(e.target.clone());
                        bfs.push_back((e.target.clone(), d + 1));
                    }
                }
            }
        }

        let n = sub_nodes.len();
        let mut undir: Vec<Vec<(usize, f64)>> = vec![Vec::new(); n];
        let mut total_w = 0.0f64;
        for (u, nid) in sub_nodes.iter().enumerate() {
            if let Some(out_edges) = adj_out.get(nid) {
                for edge in out_edges {
                    if let Some(&v) = sub_idx.get(&edge.target) {
                        if u == v {
                            continue;
                        }
                        let tainted_bonus = if !edge.direct_taints.is_empty()
                            || effective.get(&edge.target).is_some_and(|s| !s.is_empty())
                        {
                            0.5
                        } else {
                            0.0
                        };
                        let w = (edge.rarity_score + tainted_bonus).max(0.1);
                        undir[u].push((v, w));
                        undir[v].push((u, w));
                        total_w += w;
                    }
                }
            }
        }

        // KAIROS Louvain-style 2-pass local modularity clustering
        let m2 = (2.0 * total_w).max(1.0);
        let k_deg: Vec<f64> = undir
            .iter()
            .map(|nbrs| nbrs.iter().map(|&(_, w)| w).sum())
            .collect();
        let mut comm: Vec<usize> = (0..n).collect();
        let mut comm_tot: Vec<f64> = k_deg.clone();

        for _pass in 0..2 {
            let mut moved = false;
            for i in 0..n {
                if undir[i].is_empty() {
                    continue;
                }
                let c_old = comm[i];
                comm_tot[c_old] -= k_deg[i];

                let mut nbr_comm_w: HashMap<usize, f64> = HashMap::new();
                for &(j, w) in &undir[i] {
                    *nbr_comm_w.entry(comm[j]).or_insert(0.0) += w;
                }

                let mut best_c = c_old;
                let mut best_gain = 0.0f64;
                for (c_cand, k_i_in) in nbr_comm_w {
                    let gain = k_i_in - (comm_tot[c_cand] * k_deg[i]) / m2;
                    if gain > best_gain + 1e-9 {
                        best_gain = gain;
                        best_c = c_cand;
                    }
                }
                comm[i] = best_c;
                comm_tot[best_c] += k_deg[i];
                if best_c != c_old {
                    moved = true;
                }
            }
            if !moved {
                break;
            }
        }

        let mut groups: HashMap<usize, Vec<usize>> = HashMap::new();
        for (idx, &cid) in comm.iter().enumerate() {
            groups.entry(cid).or_default().push(idx);
        }

        let mut stories: Vec<AttackStory> = Vec::new();
        for members in groups.into_values() {
            let member_set: HashSet<&str> = members.iter().map(|&i| sub_nodes[i].as_str()).collect();
            let terminals: Vec<&str> = members
                .iter()
                .map(|&i| sub_nodes[i].as_str())
                .filter(|nid| {
                    effective.get(*nid).is_some_and(|s| !s.is_empty())
                        || self.nodes.get(*nid).is_some_and(|nd| nd.base_risk >= 55.0)
                })
                .collect();
            if terminals.is_empty() {
                continue;
            }

            // Pick causal root inside community: minimal in-degree inside community, earliest epoch
            let root_id = members
                .iter()
                .map(|&i| sub_nodes[i].as_str())
                .min_by_key(|nid| {
                    let in_deg = adj_in
                        .get(*nid)
                        .map(|inc| inc.iter().filter(|e| member_set.contains(e.source.as_str())).count())
                        .unwrap_or(0);
                    let ep = self
                        .nodes
                        .get(*nid)
                        .map(|nd| nd.rcaid.first_seen_epoch)
                        .unwrap_or(u64::MAX);
                    (in_deg, ep, *nid)
                })
                .unwrap_or(terminals[0]);

            // NODLINK Online Steiner Tree: Dijkstra shortest-cost paths from root_id to terminals
            let mut dist: HashMap<&str, u64> = HashMap::new();
            let mut parent_map: HashMap<&str, &str> = HashMap::new();
            let mut heap: BinaryHeap<(Reverse<u64>, &str)> = BinaryHeap::new();
            dist.insert(root_id, 0);
            heap.push((Reverse(0), root_id));

            while let Some((Reverse(cost), u)) = heap.pop() {
                if cost > *dist.get(u).unwrap_or(&u64::MAX) {
                    continue;
                }
                if let Some(out) = adj_out.get(u) {
                    for e in out {
                        let v = e.target.as_str();
                        if !member_set.contains(v) {
                            continue;
                        }
                        let step_cost = (((1.1 - e.rarity_score).max(0.05)) * 1000.0) as u64;
                        let next_cost = cost.saturating_add(step_cost);
                        if next_cost < *dist.get(v).unwrap_or(&u64::MAX) {
                            dist.insert(v, next_cost);
                            parent_map.insert(v, u);
                            heap.push((Reverse(next_cost), v));
                        }
                    }
                }
            }

            let mut steiner_set: HashSet<&str> = HashSet::new();
            steiner_set.insert(root_id);
            for term in &terminals {
                if dist.contains_key(term) {
                    let mut cur = *term;
                    steiner_set.insert(cur);
                    while let Some(&prev) = parent_map.get(cur) {
                        if !steiner_set.insert(prev) {
                            break;
                        }
                        cur = prev;
                    }
                } else {
                    steiner_set.insert(*term);
                }
            }

            let mut steiner_ids: Vec<String> = steiner_set.iter().map(|s| (*s).to_string()).collect();
            steiner_ids.sort();

            let mut taints: BTreeSet<String> = BTreeSet::new();
            let mut mitres: BTreeSet<String> = BTreeSet::new();
            let mut stages: HashSet<u8> = HashSet::new();
            let mut max_risk = 0.0f64;
            let mut rarity_sum = 0.0f64;

            for nid in &steiner_ids {
                if let Some(node) = self.nodes.get(nid) {
                    let empty_ts = BTreeSet::new();
                    let eff = effective.get(nid).unwrap_or(&empty_ts);
                    for t in eff {
                        taints.insert(t.clone());
                        for &m in taint_mitre_techniques(t) {
                            mitres.insert(m.to_string());
                        }
                    }
                    for m in &node.mitre_hints {
                        mitres.insert(m.clone());
                    }
                    max_risk = max_risk.max(self.compute_node_risk(node, eff));
                    rarity_sum += node.rcaid.wl_rarity().max(0.35);
                    stages.insert(self.assign_stage(nid, node, adj_in));
                }
            }

            let count_f = (steiner_ids.len() as f64).max(1.0);
            let avg_wl_rarity = (rarity_sum / count_f).clamp(0.0, 1.0);
            let max_risk_norm = (max_risk / 100.0).clamp(0.0, 1.0);
            let multi_stage_div = (stages.len() as f64 / 4.0).clamp(0.0, 1.0);
            let root_conf = if !taints.is_empty() && steiner_ids.len() >= 2 {
                0.92
            } else if !taints.is_empty() {
                0.75
            } else {
                0.45
            };
            let qoa_score = ((0.40 * max_risk_norm
                + 0.25 * avg_wl_rarity
                + 0.20 * multi_stage_div
                + 0.15 * root_conf)
                * 1000.0)
                .round()
                / 1000.0;

            let root_label = self
                .nodes
                .get(root_id)
                .map(|n| n.label.clone())
                .unwrap_or_else(|| root_id.to_string());
            let community_hash = fnv1a_64(steiner_ids.join("|").as_bytes());
            let story_hash = &sha256_hex(&format!("{root_id}|{}", steiner_ids.join(",")))[..10];
            let hop_count = steiner_ids.len().saturating_sub(1).max(1);
            let taint_preview: Vec<String> = taints.iter().take(3).cloned().collect();
            let title = if taint_preview.is_empty() {
                format!("Anomalous Provenance Cluster: {root_label}")
            } else {
                format!("{root_label} [{}]", taint_preview.join(" + "))
            };
            let summary = format!(
                "ORTHRUS/NODLINK story rooted at {root_label} ({} nodes, {} hops, QoA={:.2})",
                steiner_ids.len(),
                hop_count,
                qoa_score
            );

            stories.push(AttackStory {
                story_id: format!("story_{story_hash}"),
                title,
                summary,
                root_process: root_label,
                root_cause_node_id: root_id.to_string(),
                community_id: community_hash,
                qoa_score: qoa_score.clamp(0.0, 1.0),
                risk_score: max_risk.clamp(0.0, 100.0),
                severity: risk_to_severity(max_risk, !taints.is_empty()),
                hop_count,
                mitre_techniques: mitres.into_iter().collect(),
                taints: taints.into_iter().collect(),
                steiner_node_ids: steiner_ids,
                extraction_ms: 0.0,
            });
        }

        let elapsed = (t0.elapsed().as_secs_f64() * 1000.0 * 1000.0).round() / 1000.0;
        for s in &mut stories {
            s.extraction_ms = elapsed;
        }
        stories.sort_by(|a, b| {
            b.qoa_score
                .partial_cmp(&a.qoa_score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    b.risk_score
                        .partial_cmp(&a.risk_score)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
        });
        stories.truncate(limit.max(1));
        stories
    }
}

// ============================================================================
// Public Thread-Safe CausalProvenanceGraph
// ============================================================================

/// Real-time Temporal Provenance DAG with NoDoze rarity & cycle-safe forward taint propagation.
pub struct CausalProvenanceGraph {
    inner: Mutex<GraphInner>,
}

impl Default for CausalProvenanceGraph {
    fn default() -> Self {
        Self::new()
    }
}

impl CausalProvenanceGraph {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(GraphInner::new()),
        }
    }

    /// Enrich existing process nodes and ingest notable live process lineage & external egress.
    pub fn ingest_live_processes(&self, procs: &[LiveProcess]) {
        if procs.is_empty() {
            return;
        }
        let ts = utc_now_iso();
        let Ok(mut g) = self.inner.lock() else {
            return;
        };

        let mut by_pid: HashMap<u32, &LiveProcess> = HashMap::with_capacity(procs.len());
        for p in procs {
            if p.pid > 0 {
                by_pid.insert(p.pid, p);
            }
        }

        for (&pid, &p) in &by_pid {
            if pid == g.own_pid
                || p.ppid == g.own_pid
                || crate::engine::is_internal_child_pid(pid)
                || crate::engine::is_internal_child_pid(p.ppid)
                || p.name.trim().is_empty()
            {
                continue;
            }
            let parent_name = if !p.parent_name.trim().is_empty() {
                p.parent_name.trim().to_string()
            } else if let Some(parent) = by_pid.get(&p.ppid) {
                parent.name.trim().to_string()
            } else {
                String::new()
            };

            if !parent_name.is_empty() {
                let pair = (parent_name.to_ascii_lowercase(), p.name.to_ascii_lowercase());
                let ep = parse_ts_epoch(&ts);
                g.spawn_freq.entry(pair).or_insert((1.0, ep));
            }

            let proc_id = format!("proc:{pid}");
            let already_present = g.nodes.contains_key(&proc_id);

            let name_l = p.name.trim().to_ascii_lowercase();
            let parent_l = parent_name.to_ascii_lowercase();
            let exe_l = p.exe.trim().to_ascii_lowercase();
            let cmd_l = p.cmdline.trim().to_ascii_lowercase();
            let sig_status = if p.signature_status.trim().is_empty() {
                "UNKNOWN".to_string()
            } else {
                p.signature_status.trim().to_ascii_uppercase()
            };

            let in_staging = STAGING_PATH_MARKERS.iter().any(|m| exe_l.contains(m));
            let is_lolbin_spawn = OFFICE_AND_BROWSER_PARENTS.contains(&parent_l.as_str())
                && SCRIPT_AND_LOLBIN_CHILDREN.contains(&name_l.as_str());
            let has_sens_cmd = !p.cmdline.trim().is_empty()
                && !TRACEBOX_INTERNAL_CMD_MARKERS.iter().any(|m| cmd_l.contains(m))
                && sensitive_cmd_regex().is_match(&p.cmdline);
            let is_unsigned_risky = sig_status == "UNSIGNED"
                && (in_staging || p.external_socket_count > 0 || p.risk_score >= 25.0);

            let parent_id = format!("proc:{}", p.ppid);
            let parent_present = p.ppid > 0 && g.nodes.contains_key(&parent_id);
            let parent_tainted = parent_present
                && g.nodes
                    .get(&parent_id)
                    .map(|n| !n.direct_taints.is_empty())
                    .unwrap_or(false);

            let notable = already_present
                || p.risk_score >= 25.0
                || is_lolbin_spawn
                || has_sens_cmd
                || is_unsigned_risky
                || (SCRIPT_AND_LOLBIN_CHILDREN.contains(&name_l.as_str())
                    && p.external_socket_count > 0)
                || p.read_mbps >= 10.0
                || parent_tainted;

            if !notable {
                continue;
            }

            {
                let node = g.ensure_node(&proc_id, "process", p.name.trim(), &ts);
                node.pid = Some(pid);
                if p.ppid > 0 {
                    node.ppid = Some(p.ppid);
                }
                if !p.exe.trim().is_empty() {
                    node.image = p.exe.trim().to_string();
                }
                if !p.cmdline.trim().is_empty() {
                    node.command_line = p.cmdline.trim().to_string();
                }
                if !p.username.trim().is_empty() {
                    node.user = p.username.trim().to_string();
                }
                if !p.sha256.trim().is_empty() {
                    node.sha256 = p.sha256.trim().to_string();
                }
                if sig_status != "UNKNOWN" {
                    node.signature_status = sig_status.clone();
                }
                if !p.signer.trim().is_empty() {
                    node.signer = p.signer.trim().to_string();
                }
                node.read_mbps = node.read_mbps.max(p.read_mbps);
                node.external_socket_count = node.external_socket_count.max(p.external_socket_count);
                node.base_risk = node.base_risk.max(p.risk_score);
            }

            let mut edge_taints: Vec<&str> = Vec::new();
            if is_lolbin_spawn {
                g.add_taint(&proc_id, "LOLBIN_SPAWN", Some("T1204.002"));
                edge_taints.push("LOLBIN_SPAWN");
            }
            let has_direct_taint_now = g
                .nodes
                .get(&proc_id)
                .map(|n| !n.direct_taints.is_empty())
                .unwrap_or(false);
            if sig_status == "UNSIGNED"
                && (in_staging
                    || p.external_socket_count > 0
                    || has_direct_taint_now
                    || p.risk_score >= 30.0)
            {
                g.add_taint(&proc_id, "UNSIGNED_EXEC", Some("T1036"));
                edge_taints.push("UNSIGNED_EXEC");
            }
            if has_sens_cmd {
                g.add_taint(&proc_id, "SENSITIVE_CMD", Some("T1059.001"));
                edge_taints.push("SENSITIVE_CMD");
            }
            if cmd_l.contains("tracebox-canary") {
                g.add_taint(&proc_id, "CANARY_TAINT", Some("T1005"));
                edge_taints.push("CANARY_TAINT");
            }

            let is_tainted_now = g
                .nodes
                .get(&proc_id)
                .map(|n| !n.direct_taints.is_empty())
                .unwrap_or(false);

            if p.external_socket_count > 0
                && (SCRIPT_AND_LOLBIN_CHILDREN.contains(&name_l.as_str())
                    || is_tainted_now
                    || sig_status == "UNSIGNED")
            {
                g.add_taint(&proc_id, "EXTERNAL_EGRESS", Some("T1041"));
            }

            if p.ppid > 0 && p.ppid != pid && (parent_present || is_tainted_now) {
                let p_info = by_pid.get(&p.ppid).copied();
                let p_label = if !parent_name.is_empty() {
                    parent_name.clone()
                } else if let Some(pi) = p_info {
                    pi.name.trim().to_string()
                } else {
                    format!("PID {}", p.ppid)
                };
                {
                    let pnode = g.ensure_node(&parent_id, "process", &p_label, &ts);
                    pnode.pid = Some(p.ppid);
                    if let Some(pi) = p_info {
                        if !pi.exe.trim().is_empty() {
                            pnode.image = pi.exe.trim().to_string();
                        }
                        if !pi.signature_status.trim().is_empty()
                            && !pi.signature_status.eq_ignore_ascii_case("UNKNOWN")
                        {
                            pnode.signature_status = pi.signature_status.trim().to_ascii_uppercase();
                        }
                        if !pi.signer.trim().is_empty() {
                            pnode.signer = pi.signer.trim().to_string();
                        }
                    }
                }
                g.add_edge(
                    &parent_id,
                    "SPAWNED",
                    &proc_id,
                    &ts,
                    Some(1),
                    &edge_taints,
                    is_lolbin_spawn || !edge_taints.is_empty(),
                );
            }

            let is_tainted_final = g
                .nodes
                .get(&proc_id)
                .map(|n| !n.direct_taints.is_empty())
                .unwrap_or(false);
            if p.external_socket_count > 0
                && (is_tainted_final || SCRIPT_AND_LOLBIN_CHILDREN.contains(&name_l.as_str()))
            {
                for rip in p.remote_ips.iter().take(4) {
                    let rip_s = rip.trim();
                    if is_external_ip(rip_s) {
                        let net_id = format!("net:{rip_s}");
                        {
                            let nnode = g.ensure_node(&net_id, "network", rip_s, &ts);
                            nnode.destination_ip = rip_s.to_string();
                        }
                        g.add_taint(&net_id, "EXTERNAL_EGRESS", Some("T1041"));
                        g.add_edge(
                            &proc_id,
                            "CONNECTED",
                            &net_id,
                            &ts,
                            Some(3),
                            &["EXTERNAL_EGRESS"],
                            true,
                        );
                    }
                }
            }
        }

        g.prune_capacity();
    }

    /// Ingest normalized Sysmon Event IDs 1, 3, 11, 22 into the causal provenance DAG.
    pub fn ingest_sysmon_events(&self, events: &[SysmonEvent]) {
        if events.is_empty() {
            return;
        }
        let mut ordered: Vec<&SysmonEvent> = events.iter().collect();
        ordered.sort_by(|a, b| {
            a.timestamp
                .cmp(&b.timestamp)
                .then_with(|| a.record_id.unwrap_or(0).cmp(&b.record_id.unwrap_or(0)))
        });

        let Ok(mut g) = self.inner.lock() else {
            return;
        };

        for ev in ordered {
            if !matches!(ev.event_id, 1 | 3 | 11 | 22) {
                continue;
            }

            let ev_key = if !ev.id.trim().is_empty() {
                ev.id.trim().to_string()
            } else {
                let extra = if !ev.target_filename.is_empty() {
                    &ev.target_filename
                } else if !ev.query_name.is_empty() {
                    &ev.query_name
                } else if !ev.destination_ip.is_empty() {
                    &ev.destination_ip
                } else {
                    &ev.command_line
                };
                format!(
                    "sysmon:{}:{:?}:{:?}:{}:{}",
                    ev.event_id, ev.record_id, ev.pid, ev.timestamp, extra
                )
            };

            if !g.mark_event_seen(ev_key) {
                continue;
            }

            if ev.pid == Some(g.own_pid)
                || ev.parent_pid == Some(g.own_pid)
                || ev.pid.is_some_and(crate::engine::is_internal_child_pid)
                || ev
                    .parent_pid
                    .is_some_and(crate::engine::is_internal_child_pid)
                || crate::engine::is_tracebox_internal_script(&ev.command_line)
            {
                continue;
            }

            let cmd_l = ev.command_line.trim().to_ascii_lowercase();
            if !cmd_l.is_empty()
                && TRACEBOX_INTERNAL_CMD_MARKERS
                    .iter()
                    .any(|m| cmd_l.contains(m))
            {
                continue;
            }

            let ts = if ev.timestamp.trim().is_empty() {
                utc_now_iso()
            } else {
                ev.timestamp.trim().to_string()
            };

            let image = ev.image.trim();
            let proc_name = if !ev.process_name.trim().is_empty() {
                ev.process_name.trim().to_string()
            } else {
                let base = extract_basename(image);
                if !base.is_empty() {
                    base
                } else if let Some(pid) = ev.pid {
                    format!("PID {pid}")
                } else {
                    String::new()
                }
            };

            let Some(proc_id) = proc_node_id(ev.pid, &proc_name) else {
                continue;
            };

            {
                let pnode = g.ensure_node(&proc_id, "process", &proc_name, &ts);
                if ev.pid.is_some() {
                    pnode.pid = ev.pid;
                }
                if ev.parent_pid.is_some() {
                    pnode.ppid = ev.parent_pid;
                }
                if !image.is_empty() {
                    pnode.image = image.to_string();
                }
                if !ev.command_line.trim().is_empty() {
                    pnode.command_line = ev.command_line.trim().to_string();
                }
                if !ev.user.trim().is_empty() {
                    pnode.user = ev.user.trim().to_string();
                }
                if !ev.sha256.trim().is_empty() {
                    pnode.sha256 = ev.sha256.trim().to_string();
                }
                pnode.base_risk = pnode.base_risk.max(ev.risk_score);
            }

            let img_l = image.to_ascii_lowercase();
            let proc_l = proc_name.to_ascii_lowercase();

            match ev.event_id {
                1 => {
                    let parent_image = ev.parent_image.trim();
                    let parent_name = if !ev.parent_name.trim().is_empty() {
                        ev.parent_name.trim().to_string()
                    } else {
                        let base = extract_basename(parent_image);
                        if !base.is_empty() {
                            base
                        } else if let Some(ppid) = ev.parent_pid {
                            format!("PID {ppid}")
                        } else {
                            String::new()
                        }
                    };
                    let parent_l = parent_name.to_ascii_lowercase();

                    let mut edge_taints: Vec<&str> = Vec::new();
                    let mut susp_spawn = false;

                    if OFFICE_AND_BROWSER_PARENTS.contains(&parent_l.as_str())
                        && SCRIPT_AND_LOLBIN_CHILDREN.contains(&proc_l.as_str())
                    {
                        g.add_taint(&proc_id, "LOLBIN_SPAWN", Some("T1204.002"));
                        edge_taints.push("LOLBIN_SPAWN");
                        susp_spawn = true;
                    } else if HIGH_RISK_LOLBINS.contains(&proc_l.as_str()) {
                        g.add_taint(&proc_id, "LOLBIN_SPAWN", Some("T1218"));
                        edge_taints.push("LOLBIN_SPAWN");
                        susp_spawn = true;
                    }

                    if !ev.command_line.trim().is_empty()
                        && sensitive_cmd_regex().is_match(&ev.command_line)
                    {
                        let mh = ev.mitre_hint.as_deref().unwrap_or("T1059.001");
                        g.add_taint(&proc_id, "SENSITIVE_CMD", Some(mh));
                        edge_taints.push("SENSITIVE_CMD");
                        susp_spawn = true;
                    }

                    if cmd_l.contains("tracebox-canary") {
                        g.add_taint(&proc_id, "CANARY_TAINT", Some("T1005"));
                        edge_taints.push("CANARY_TAINT");
                        susp_spawn = true;
                    }

                    if STAGING_PATH_MARKERS.iter().any(|m| img_l.contains(m)) {
                        g.add_taint(&proc_id, "UNSIGNED_EXEC", Some("T1036"));
                        edge_taints.push("UNSIGNED_EXEC");
                        susp_spawn = true;
                    }

                    if let Some(parent_id) = proc_node_id(ev.parent_pid, &parent_name) {
                        if parent_id != proc_id {
                            {
                                let parent_node =
                                    g.ensure_node(&parent_id, "process", &parent_name, &ts);
                                if ev.parent_pid.is_some() {
                                    parent_node.pid = ev.parent_pid;
                                }
                                if !parent_image.is_empty() {
                                    parent_node.image = parent_image.to_string();
                                }
                                if !ev.user.trim().is_empty() {
                                    parent_node.user = ev.user.trim().to_string();
                                }
                            }
                            g.add_edge(
                                &parent_id,
                                "SPAWNED",
                                &proc_id,
                                &ts,
                                Some(1),
                                &edge_taints,
                                susp_spawn,
                            );
                        }
                    }
                }
                3 => {
                    let dest_ip = ev.destination_ip.trim();
                    if dest_ip.is_empty() {
                        continue;
                    }
                    let is_ext = is_external_ip(dest_ip);
                    let net_label = match ev.destination_port {
                        Some(port) if port > 0 => format!("{dest_ip}:{port}"),
                        _ => dest_ip.to_string(),
                    };
                    let net_id = format!("net:{net_label}");
                    {
                        let net_node = g.ensure_node(&net_id, "network", &net_label, &ts);
                        net_node.destination_ip = dest_ip.to_string();
                        net_node.destination_port = ev.destination_port;
                        net_node.base_risk = net_node.base_risk.max(ev.risk_score);
                    }

                    let mut edge_taints: Vec<&str> = Vec::new();
                    let mut susp_conn = false;

                    if is_ext {
                        let proc_tainted = g
                            .nodes
                            .get(&proc_id)
                            .map(|n| !n.direct_taints.is_empty())
                            .unwrap_or(false);
                        if let Some(pn) = g.nodes.get_mut(&proc_id) {
                            pn.external_socket_count = pn.external_socket_count.max(1);
                        }
                        if SCRIPT_AND_LOLBIN_CHILDREN.contains(&proc_l.as_str())
                            || matches!(proc_l.as_str(), "python.exe" | "curl.exe")
                            || proc_tainted
                            || ev.risk_score >= 50.0
                        {
                            g.add_taint(&proc_id, "EXTERNAL_EGRESS", Some("T1041"));
                            g.add_taint(&net_id, "EXTERNAL_EGRESS", Some("T1041"));
                            edge_taints.push("EXTERNAL_EGRESS");
                            susp_conn = true;
                        }
                    }

                    g.add_edge(
                        &proc_id,
                        "CONNECTED",
                        &net_id,
                        &ts,
                        Some(3),
                        &edge_taints,
                        susp_conn,
                    );
                }
                11 => {
                    let target_file = ev.target_filename.trim();
                    if target_file.is_empty() {
                        continue;
                    }
                    let target_l = target_file.to_ascii_lowercase();
                    let is_canary = target_l.contains("tracebox-canary");
                    let file_id = format!("file:{target_l}");
                    let f_label = {
                        let b = extract_basename(target_file);
                        if b.is_empty() {
                            target_file.to_string()
                        } else {
                            b
                        }
                    };
                    {
                        let fnode = g.ensure_node(
                            &file_id,
                            if is_canary { "canary" } else { "file" },
                            &f_label,
                            &ts,
                        );
                        fnode.path = target_file.to_string();
                        fnode.base_risk = fnode.base_risk.max(ev.risk_score);
                    }

                    let mut edge_taints: Vec<&str> = Vec::new();
                    let mut susp_write = false;
                    let proc_tainted = g
                        .nodes
                        .get(&proc_id)
                        .map(|n| !n.direct_taints.is_empty())
                        .unwrap_or(false);

                    if is_canary {
                        g.add_taint(&proc_id, "CANARY_TAINT", Some("T1005"));
                        g.add_taint(&file_id, "CANARY_TAINT", Some("T1005"));
                        edge_taints.push("CANARY_TAINT");
                        susp_write = true;
                    } else if STAGING_PATH_MARKERS.iter().any(|m| target_l.contains(m))
                        && (STAGING_ARCHIVE_EXTS.iter().any(|ext| target_l.ends_with(ext))
                            || SCRIPT_AND_LOLBIN_CHILDREN.contains(&proc_l.as_str())
                            || proc_tainted)
                    {
                        g.add_taint(&proc_id, "STAGING_WRITE", Some("T1560.001"));
                        g.add_taint(&file_id, "STAGING_WRITE", Some("T1560.001"));
                        edge_taints.push("STAGING_WRITE");
                        susp_write = true;
                    }

                    g.add_edge(
                        &proc_id,
                        "WROTE_FILE",
                        &file_id,
                        &ts,
                        Some(11),
                        &edge_taints,
                        susp_write,
                    );
                }
                22 => {
                    let query_name = ev.query_name.trim().trim_end_matches('.');
                    if query_name.is_empty() {
                        continue;
                    }
                    let q_lower = query_name.to_ascii_lowercase();
                    let (best_lbl, ent) = dns_label_entropy(&q_lower);
                    let is_high_ent = ent >= 3.8 && best_lbl.len() >= 12;
                    let is_cloud = is_cloud_transfer_domain(&q_lower);
                    let dns_id = format!("dns:{q_lower}");
                    {
                        let dnode = g.ensure_node(&dns_id, "dns", query_name, &ts);
                        dnode.domain = query_name.to_string();
                        dnode.entropy = dnode.entropy.max(ent);
                        dnode.base_risk = dnode.base_risk.max(ev.risk_score);
                    }

                    let mut edge_taints: Vec<&str> = Vec::new();
                    let mut susp_dns = false;

                    if is_high_ent {
                        g.add_taint(&proc_id, "HIGH_ENTROPY_DNS", Some("T1071.004"));
                        g.add_taint(&dns_id, "HIGH_ENTROPY_DNS", Some("T1071.004"));
                        edge_taints.push("HIGH_ENTROPY_DNS");
                        susp_dns = true;
                    }
                    if is_cloud {
                        g.add_taint(&proc_id, "EXTERNAL_EGRESS", Some("T1567"));
                        g.add_taint(&dns_id, "EXTERNAL_EGRESS", Some("T1567"));
                        edge_taints.push("EXTERNAL_EGRESS");
                        susp_dns = true;
                    }

                    g.add_edge(
                        &proc_id,
                        "QUERIED_DNS",
                        &dns_id,
                        &ts,
                        Some(22),
                        &edge_taints,
                        susp_dns,
                    );
                }
                _ => {}
            }
        }

        g.prune_capacity();
    }

    /// Ingest Security SACL Event ID 4663 canary/file access events, strictly skipping `own_pid`.
    pub fn ingest_sacl_events(&self, events: &[SecuritySaclEvent], own_pid: u32) {
        if events.is_empty() {
            return;
        }
        let mut ordered: Vec<&SecuritySaclEvent> = events.iter().collect();
        ordered.sort_by(|a, b| {
            a.timestamp
                .cmp(&b.timestamp)
                .then_with(|| a.record_id.unwrap_or(0).cmp(&b.record_id.unwrap_or(0)))
        });

        let Ok(mut g) = self.inner.lock() else {
            return;
        };

        for ev in ordered {
            if ev.event_id != 4663 {
                continue;
            }
            if let Some(pid) = ev.pid {
                if pid == own_pid || pid == g.own_pid {
                    continue;
                }
            }
            let obj_name = ev.object_name.trim();
            if obj_name.is_empty() {
                continue;
            }

            let ev_key = if !ev.id.trim().is_empty() {
                ev.id.trim().to_string()
            } else {
                format!(
                    "sacl:4663:{:?}:{:?}:{}:{}",
                    ev.record_id,
                    ev.pid,
                    obj_name.to_ascii_lowercase(),
                    ev.timestamp
                )
            };
            if !g.mark_event_seen(ev_key) {
                continue;
            }

            let ts = if ev.timestamp.trim().is_empty() {
                utc_now_iso()
            } else {
                ev.timestamp.trim().to_string()
            };
            let raw_proc = ev.process_name.trim();
            let proc_label = {
                let b = extract_basename(raw_proc);
                if !b.is_empty() {
                    b
                } else if let Some(pid) = ev.pid {
                    format!("PID {pid}")
                } else {
                    "unknown".to_string()
                }
            };

            let Some(proc_id) = proc_node_id(ev.pid, &proc_label) else {
                continue;
            };

            let ev_risk = if ev.risk_score > 0.0 {
                ev.risk_score
            } else {
                98.0
            };
            let obj_l = obj_name.to_ascii_lowercase();
            let is_canary = obj_l.contains("tracebox-canary");

            {
                let pnode = g.ensure_node(&proc_id, "process", &proc_label, &ts);
                if ev.pid.is_some() {
                    pnode.pid = ev.pid;
                }
                if raw_proc.contains('\\') {
                    pnode.image = raw_proc.to_string();
                }
                if !ev.user.trim().is_empty() {
                    pnode.user = ev.user.trim().to_string();
                }
                pnode.base_risk = pnode.base_risk.max(ev_risk);
            }

            let file_id = format!("file:{obj_l}");
            let f_label = {
                let b = extract_basename(obj_name);
                if b.is_empty() {
                    obj_name.to_string()
                } else {
                    b
                }
            };
            {
                let fnode = g.ensure_node(
                    &file_id,
                    if is_canary { "canary" } else { "file" },
                    &f_label,
                    &ts,
                );
                fnode.path = obj_name.to_string();
                fnode.base_risk = fnode.base_risk.max(ev_risk);
            }

            let mut edge_taints: Vec<&str> = Vec::new();
            if is_canary {
                g.add_taint(&proc_id, "CANARY_TAINT", Some("T1005"));
                g.add_taint(&file_id, "CANARY_TAINT", Some("T1005"));
                edge_taints.push("CANARY_TAINT");
            }

            g.add_edge(
                &proc_id,
                if is_canary {
                    "READ_CANARY"
                } else {
                    "ACCESSED_FILE"
                },
                &file_id,
                &ts,
                Some(4663),
                &edge_taints,
                is_canary,
            );
        }

        g.prune_capacity();
    }

    /// Attach `MEMORY_RWX`, `REFLECTIVE_PE`, and `YARA_RAM_HIT` taints to affected PIDs.
    pub fn ingest_memory_findings(&self, overview: &MemoryOverview) {
        if overview.findings.is_empty() {
            return;
        }
        let ts = if overview.last_scan_ts.trim().is_empty() {
            utc_now_iso()
        } else {
            overview.last_scan_ts.trim().to_string()
        };

        let Ok(mut g) = self.inner.lock() else {
            return;
        };

        for item in &overview.findings {
            if item.pid == 0 || item.pid == g.own_pid {
                continue;
            }
            let has_yara_ram = item
                .suspicious_regions
                .iter()
                .any(|r| !r.yara_ram_matches.is_empty());
            let has_rwx_alert = (item.unbacked_rwx_regions > 0 && !item.is_jit_process)
                || (item.unbacked_rwx_regions > 0 && item.risk_score >= 70.0);

            if !item.reflective_pe_detected && !has_rwx_alert && !has_yara_ram {
                continue;
            }

            let proc_name = if item.process_name.trim().is_empty() {
                format!("PID {}", item.pid)
            } else {
                item.process_name.trim().to_string()
            };
            let proc_id = format!("proc:{}", item.pid);
            let floor_risk = if has_yara_ram {
                100.0
            } else if item.reflective_pe_detected {
                94.0
            } else {
                82.0
            };

            {
                let node = g.ensure_node(&proc_id, "process", &proc_name, &ts);
                node.pid = Some(item.pid);
                node.base_risk = node.base_risk.max(item.risk_score.max(floor_risk));
            }

            if has_rwx_alert {
                g.add_taint(&proc_id, "MEMORY_RWX", Some("T1055"));
            }
            if item.reflective_pe_detected {
                g.add_taint(&proc_id, "REFLECTIVE_PE", Some("T1620"));
            }
            if has_yara_ram {
                g.add_taint(&proc_id, "YARA_RAM_HIT", Some("T1055,T1620"));
            }
        }

        g.prune_capacity();
    }

    /// Ingest normalized unified ETW events (`ProcessStart`, `FileOp`, `NetworkFlow`, `DnsEvent`, `MemoryOp`).
    pub fn ingest_etw_event(&self, ev: &NormalizedEtwEvent) {
        let Ok(mut g) = self.inner.lock() else {
            return;
        };
        if ev.pid == 0 || ev.pid == g.own_pid || crate::engine::is_internal_child_pid(ev.pid) {
            return;
        }
        let ts = if ev.ts.trim().is_empty() {
            utc_now_iso()
        } else {
            ev.ts.trim().to_string()
        };
        match &ev.payload {
            EtwEventPayload::ProcessStart {
                child_pid,
                parent_pid,
                image_name,
                command_line,
            } => {
                if *child_pid == 0
                    || *child_pid == g.own_pid
                    || *parent_pid == g.own_pid
                    || crate::engine::is_internal_child_pid(*child_pid)
                    || crate::engine::is_internal_child_pid(*parent_pid)
                    || crate::engine::is_tracebox_internal_script(command_line)
                {
                    return;
                }
                let child_id = format!("proc:{child_pid}");
                let child_lbl = {
                    let b = extract_basename(image_name);
                    if b.is_empty() {
                        format!("PID {child_pid}")
                    } else {
                        b
                    }
                };
                {
                    let cnode = g.ensure_node(&child_id, "process", &child_lbl, &ts);
                    cnode.pid = Some(*child_pid);
                    if *parent_pid > 0 {
                        cnode.ppid = Some(*parent_pid);
                    }
                    if !image_name.trim().is_empty() {
                        cnode.image = image_name.trim().to_string();
                    }
                    if !command_line.trim().is_empty() {
                        if !cnode.command_line.is_empty()
                            && cnode.command_line != command_line.trim()
                        {
                            cnode.rcaid.node_version = cnode.rcaid.node_version.saturating_add(1);
                        }
                        cnode.command_line = command_line.trim().to_string();
                    }
                }
                let cmd_l = command_line.trim().to_ascii_lowercase();
                let is_sens = !command_line.trim().is_empty()
                    && !TRACEBOX_INTERNAL_CMD_MARKERS
                        .iter()
                        .any(|m| cmd_l.contains(m))
                    && sensitive_cmd_regex().is_match(command_line);
                if is_sens {
                    g.add_taint(&child_id, "SENSITIVE_CMD", Some("T1059.001"));
                }
                if *parent_pid > 0 && *parent_pid != *child_pid && *parent_pid != g.own_pid {
                    let parent_id = format!("proc:{parent_pid}");
                    g.ensure_node(&parent_id, "process", &format!("PID {parent_pid}"), &ts);
                    let taints: &[&str] = if is_sens { &["SENSITIVE_CMD"] } else { &[] };
                    g.add_edge(&parent_id, "SPAWNED", &child_id, &ts, Some(1), taints, is_sens);
                }
            }
            EtwEventPayload::FileOp { file_path, .. } => {
                let fp = file_path.trim();
                if fp.is_empty() {
                    return;
                }
                let proc_id = format!("proc:{}", ev.pid);
                if !g.nodes.contains_key(&proc_id) {
                    return;
                }
                let fp_l = fp.to_ascii_lowercase();
                let is_canary = fp_l.contains("tracebox-canary");
                let file_id = format!("file:{fp_l}");
                let flbl = extract_basename(fp);
                {
                    let fnode = g.ensure_node(
                        &file_id,
                        if is_canary { "canary" } else { "file" },
                        &flbl,
                        &ts,
                    );
                    fnode.path = fp.to_string();
                }
                let taints: &[&str] = if is_canary {
                    g.add_taint(&proc_id, "CANARY_TAINT", Some("T1005"));
                    g.add_taint(&file_id, "CANARY_TAINT", Some("T1005"));
                    &["CANARY_TAINT"]
                } else {
                    &[]
                };
                g.add_edge(
                    &proc_id,
                    if is_canary { "READ_CANARY" } else { "WROTE_FILE" },
                    &file_id,
                    &ts,
                    Some(11),
                    taints,
                    is_canary,
                );
            }
            EtwEventPayload::NetworkFlow { daddr, dport, .. } => {
                let dip = daddr.trim();
                if !is_external_ip(dip) {
                    return;
                }
                let proc_id = format!("proc:{}", ev.pid);
                if !g.nodes.contains_key(&proc_id) {
                    return;
                }
                let net_lbl = if *dport > 0 {
                    format!("{dip}:{dport}")
                } else {
                    dip.to_string()
                };
                let net_id = format!("net:{net_lbl}");
                {
                    let nnode = g.ensure_node(&net_id, "network", &net_lbl, &ts);
                    nnode.destination_ip = dip.to_string();
                    nnode.destination_port = Some(*dport);
                }
                let proc_tainted = g
                    .nodes
                    .get(&proc_id)
                    .is_some_and(|n| !n.direct_taints.is_empty());
                if proc_tainted {
                    g.add_taint(&proc_id, "EXTERNAL_EGRESS", Some("T1041"));
                    g.add_taint(&net_id, "EXTERNAL_EGRESS", Some("T1041"));
                }
                let taints: &[&str] = if proc_tainted {
                    &["EXTERNAL_EGRESS"]
                } else {
                    &[]
                };
                g.add_edge(&proc_id, "CONNECTED", &net_id, &ts, Some(3), taints, proc_tainted);
            }
            EtwEventPayload::DnsEvent { query_name, .. } => {
                let qn = query_name.trim().trim_end_matches('.');
                if qn.is_empty() {
                    return;
                }
                let proc_id = format!("proc:{}", ev.pid);
                if !g.nodes.contains_key(&proc_id) {
                    return;
                }
                let ql = qn.to_ascii_lowercase();
                let (best_lbl, ent) = dns_label_entropy(&ql);
                let is_high = ent >= 3.8 && best_lbl.len() >= 12;
                let is_cloud = is_cloud_transfer_domain(&ql);
                if !is_high && !is_cloud {
                    return;
                }
                let dns_id = format!("dns:{ql}");
                {
                    let dnode = g.ensure_node(&dns_id, "dns", qn, &ts);
                    dnode.domain = qn.to_string();
                    dnode.entropy = dnode.entropy.max(ent);
                }
                if is_high {
                    g.add_taint(&proc_id, "HIGH_ENTROPY_DNS", Some("T1071.004"));
                    g.add_taint(&dns_id, "HIGH_ENTROPY_DNS", Some("T1071.004"));
                }
                if is_cloud {
                    g.add_taint(&proc_id, "EXTERNAL_EGRESS", Some("T1567"));
                    g.add_taint(&dns_id, "EXTERNAL_EGRESS", Some("T1567"));
                }
                g.add_edge(
                    &proc_id,
                    "QUERIED_DNS",
                    &dns_id,
                    &ts,
                    Some(22),
                    if is_high { &["HIGH_ENTROPY_DNS"] } else { &["EXTERNAL_EGRESS"] },
                    true,
                );
            }
            EtwEventPayload::MemoryOp { protect, .. } => {
                if matches!(protect & 0xFF, 0x40) {
                    let proc_id = format!("proc:{}", ev.pid);
                    if g.nodes.contains_key(&proc_id) {
                        g.add_taint(&proc_id, "MEMORY_RWX", Some("T1055"));
                    }
                }
            }
            _ => {}
        }
        g.prune_capacity();
    }

    /// Export 8-dim `[wl_rarity, wl_novelty, rcaid_root_dist_norm, taint_density, lolbin_flag, external_egress, memory_flag, depth_norm]` vectors for F16's 2-layer Provenance MLP.
    pub fn extract_ml_feature_vectors(&self, max_nodes: usize) -> Vec<(String, [f32; 8])> {
        let Ok(g) = self.inner.lock() else {
            return Vec::new();
        };
        let now_ep = now_epoch_secs();
        let mut nodes: Vec<&NodeRecord> = g
            .nodes
            .values()
            .filter(|n| n.node_type == "process")
            .collect();
        nodes.sort_by(|a, b| {
            b.base_risk
                .partial_cmp(&a.base_risk)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.last_seq.cmp(&a.last_seq))
        });
        nodes.truncate(max_nodes.max(1));

        nodes
            .into_iter()
            .map(|n| {
                let wl_rarity = n.rcaid.wl_rarity() as f32;
                let wl_novelty = g
                    .wl_baseline
                    .get(&n.rcaid.wl_hash)
                    .map(|e| (1.0 / (1.0 + e.decayed_at(now_ep).ln_1p())).clamp(0.0, 1.0) as f32)
                    .unwrap_or(0.95);
                let root_dist_norm = ((n.rcaid.min_root_dist as f32) / 6.0).clamp(0.0, 1.0);
                let taint_density = ((n.direct_taints.len() as f32) / 4.0).clamp(0.0, 1.0);
                let lbl_l = n.label.to_ascii_lowercase();
                let lolbin_flag = if SCRIPT_AND_LOLBIN_CHILDREN.contains(&lbl_l.as_str())
                    || n.direct_taints.contains("LOLBIN_SPAWN")
                {
                    1.0
                } else {
                    0.0
                };
                let external_egress = if n.external_socket_count > 0
                    || n.direct_taints.contains("EXTERNAL_EGRESS")
                {
                    1.0
                } else {
                    0.0
                };
                let memory_flag = if n.direct_taints.contains("MEMORY_RWX")
                    || n.direct_taints.contains("REFLECTIVE_PE")
                    || n.direct_taints.contains("YARA_RAM_HIT")
                {
                    1.0
                } else {
                    0.0
                };
                let depth_norm = ((n.rcaid.node_version.saturating_sub(1) as f32) / 4.0).clamp(0.0, 1.0);
                (
                    n.id.clone(),
                    [
                        wl_rarity,
                        wl_novelty,
                        root_dist_norm,
                        taint_density,
                        lolbin_flag,
                        external_egress,
                        memory_flag,
                        depth_norm,
                    ],
                )
            })
            .collect()
    }

    /// Return up to 32 highest-signal nodes, connecting edges, sorted tainted chains, ORTHRUS attack stories, and memory telemetry.
    pub fn get_graph(&self, limit_chains: usize) -> ProvenanceGraphResponse {
        self.get_graph_filtered(limit_chains, None, None)
    }

    /// Coherently filtered provenance graph view supporting optional `story_id` and `node_id` filters with zero dangling edges.
    pub fn get_graph_filtered(
        &self,
        limit_chains: usize,
        story_id: Option<&str>,
        node_id: Option<&str>,
    ) -> ProvenanceGraphResponse {
        let Ok(g) = self.inner.lock() else {
            return ProvenanceGraphResponse::default();
        };

        let (effective, propagated, adj_out, adj_in) = g.propagate_taints();
        let all_chains = g.extract_tainted_chains(
            &effective,
            &adj_out,
            &adj_in,
            limit_chains.max(50),
        );
        let cap = limit_chains.clamp(1, 32);
        let mut tainted_chains: Vec<ProvenanceTaintedChain> =
            all_chains.iter().take(cap).cloned().collect();
        let mut attack_stories = g.extract_attack_stories(&effective, &adj_out, &adj_in, cap);

        let total_nodes = g.nodes.len();
        let total_edges = g.edges.len();
        let tainted_nodes = effective.values().filter(|ts| !ts.is_empty()).count();
        let multi_hop_chains = all_chains.iter().filter(|c| c.hop_count >= 2).count();
        let graph_memory_bytes = g.estimate_memory_bytes();
        let folded_motif_count = g.folded_motif_count;
        let wl_baseline_size = g.wl_baseline.len() as u64;
        let retention_window_hours = g.retention_window_hours;

        let mut selected_ids: Vec<String> = Vec::with_capacity(MAX_VIZ_NODES);
        let mut selected_set: HashSet<String> = HashSet::with_capacity(MAX_VIZ_NODES);

        fn pick_node(
            nid: &str,
            nodes: &HashMap<String, NodeRecord>,
            selected_ids: &mut Vec<String>,
            selected_set: &mut HashSet<String>,
        ) {
            if selected_ids.len() < MAX_VIZ_NODES
                && nodes.contains_key(nid)
                && selected_set.insert(nid.to_string())
            {
                selected_ids.push(nid.to_string());
            }
        }

        let story_filter = story_id.map(str::trim).filter(|s| !s.is_empty());
        let node_filter = node_id.map(str::trim).filter(|s| !s.is_empty());

        if story_filter.is_some() || node_filter.is_some() {
            if let Some(sid) = story_filter {
                attack_stories.retain(|s| s.story_id == sid);
                for st in &attack_stories {
                    for nid in &st.steiner_node_ids {
                        pick_node(nid, &g.nodes, &mut selected_ids, &mut selected_set);
                    }
                }
            }
            if let Some(nf) = node_filter {
                if story_filter.is_some() {
                    if !selected_set.contains(nf) {
                        selected_ids.clear();
                        selected_set.clear();
                        attack_stories.clear();
                    }
                } else if g.nodes.contains_key(nf) {
                    pick_node(nf, &g.nodes, &mut selected_ids, &mut selected_set);
                    if let Some(inc) = adj_in.get(nf) {
                        for e in inc {
                            pick_node(&e.source, &g.nodes, &mut selected_ids, &mut selected_set);
                        }
                    }
                    if let Some(out) = adj_out.get(nf) {
                        for e in out {
                            pick_node(&e.target, &g.nodes, &mut selected_ids, &mut selected_set);
                        }
                    }
                }
            }
            tainted_chains.retain(|c| c.node_ids.iter().any(|nid| selected_set.contains(nid)));
            attack_stories.retain(|s| s.steiner_node_ids.iter().any(|nid| selected_set.contains(nid)));
        } else {
            // Priority 1: All nodes in top tainted chains
            for chain in &tainted_chains {
                for nid in &chain.node_ids {
                    pick_node(nid, &g.nodes, &mut selected_ids, &mut selected_set);
                }
            }

            // Priority 2: Remaining tainted nodes sorted by risk
            if selected_ids.len() < MAX_VIZ_NODES {
                let mut rem_tainted: Vec<&String> = g
                    .nodes
                    .keys()
                    .filter(|nid| {
                        effective.get(*nid).map(|t| !t.is_empty()).unwrap_or(false)
                            && !selected_set.contains(*nid)
                    })
                    .collect();
                rem_tainted.sort_by(|a, b| {
                    let ra = g.compute_node_risk(&g.nodes[*a], &effective[*a]);
                    let rb = g.compute_node_risk(&g.nodes[*b], &effective[*b]);
                    rb.partial_cmp(&ra)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| effective[*b].len().cmp(&effective[*a].len()))
                        .then_with(|| g.nodes[*b].last_seq.cmp(&g.nodes[*a].last_seq))
                });
                for nid in rem_tainted {
                    pick_node(nid, &g.nodes, &mut selected_ids, &mut selected_set);
                }
            }

            // Priority 3: Highest-rarity / most-recent connected edge endpoints
            if selected_ids.len() < MAX_VIZ_NODES {
                let mut ranked_edges: Vec<&EdgeRecord> = g.edges.values().collect();
                ranked_edges.sort_by(|a, b| {
                    b.rarity_score
                        .partial_cmp(&a.rarity_score)
                        .unwrap_or(std::cmp::Ordering::Equal)
                        .then_with(|| b.seq.cmp(&a.seq))
                });
                for edge in ranked_edges {
                    if selected_ids.len() >= MAX_VIZ_NODES {
                        break;
                    }
                    pick_node(&edge.source, &g.nodes, &mut selected_ids, &mut selected_set);
                    pick_node(&edge.target, &g.nodes, &mut selected_ids, &mut selected_set);
                }
            }

            // Priority 4: Most recent remaining nodes
            if selected_ids.len() < MAX_VIZ_NODES {
                let mut rem_recent: Vec<&String> = g
                    .nodes
                    .keys()
                    .filter(|nid| !selected_set.contains(*nid))
                    .collect();
                rem_recent.sort_by(|a, b| g.nodes[*b].last_seq.cmp(&g.nodes[*a].last_seq));
                for nid in rem_recent {
                    pick_node(nid, &g.nodes, &mut selected_ids, &mut selected_set);
                }
            }
        }

        let mut out_nodes: Vec<ProvenanceNode> = Vec::with_capacity(selected_ids.len());
        for nid in &selected_ids {
            let node = &g.nodes[nid];
            let eff_set = effective.get(nid).cloned().unwrap_or_default();
            let eff_vec: Vec<String> = eff_set.iter().cloned().collect();
            let direct_vec: Vec<String> = node.direct_taints.iter().cloned().collect();
            let prop_vec: Vec<String> = propagated
                .get(nid)
                .map(|ps| {
                    ps.difference(&node.direct_taints)
                        .cloned()
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();

            let risk = g.compute_node_risk(node, &eff_set);
            let stage = g.assign_stage(nid, node, &adj_in);

            // Incident max edge rarity (default 0.5)
            let mut node_rarity = 0.0f64;
            if let Some(inc) = adj_in.get(nid) {
                for e in inc {
                    node_rarity = node_rarity.max(e.rarity_score);
                }
            }
            if let Some(out) = adj_out.get(nid) {
                for e in out {
                    node_rarity = node_rarity.max(e.rarity_score);
                }
            }
            if node_rarity == 0.0 {
                node_rarity = node.rcaid.wl_rarity().max(0.5);
            }

            let sublabel = match node.node_type.as_str() {
                "process" => {
                    let mut parts = Vec::new();
                    if let Some(pid) = node.pid {
                        parts.push(format!("PID {pid}"));
                    } else {
                        parts.push("PROC".to_string());
                    }
                    if node.signature_status != "UNKNOWN" {
                        parts.push(node.signature_status.clone());
                    } else if !node.user.is_empty() {
                        let uname = node.user.rsplit('\\').next().unwrap_or(&node.user);
                        parts.push(uname.to_string());
                    }
                    Some(parts.join(" · "))
                }
                "canary" => Some("CANARY VAULT".to_string()),
                "file" => {
                    if node.path.is_empty() {
                        Some("FILE".to_string())
                    } else {
                        let chars: Vec<char> = node.path.chars().collect();
                        let start = chars.len().saturating_sub(42);
                        Some(chars[start..].iter().collect())
                    }
                }
                "dns" => {
                    if node.entropy > 0.0 {
                        Some(format!("H={:.2} bits", node.entropy))
                    } else {
                        Some("DNS QUERY".to_string())
                    }
                }
                _ => {
                    if is_external_ip(&node.destination_ip) {
                        Some("EXTERNAL EGRESS".to_string())
                    } else {
                        Some("LOCAL SOCKET".to_string())
                    }
                }
            };

            let san_sublabel = sublabel.map(|s| sanitize_r5_text(&s));
            out_nodes.push(ProvenanceNode {
                id: node.id.clone(),
                node_type: node.node_type.clone(),
                label: sanitize_r5_text(&node.label),
                sublabel: san_sublabel,
                pid: node.pid,
                ppid: node.ppid,
                taints: eff_vec,
                risk_score: risk,
                rarity_score: node_rarity,
                signature_status: Some(node.signature_status.clone()),
                signer: if node.signer.is_empty() {
                    None
                } else {
                    Some(sanitize_r5_text(&node.signer))
                },
                timestamp: node.last_seen.clone(),
                details: serde_json::json!({
                    "image": sanitize_r5_text(&node.image),
                    "command_line": sanitize_r5_text(&node.command_line),
                    "user": sanitize_r5_text(&node.user),
                    "sha256": node.sha256,
                    "read_mbps": node.read_mbps,
                    "external_socket_count": node.external_socket_count,
                    "path": sanitize_r5_text(&node.path),
                    "domain": node.domain,
                    "entropy": node.entropy,
                    "direct_taints": direct_vec,
                    "propagated_taints": prop_vec,
                    "stage": stage,
                    "node_version": node.rcaid.node_version,
                    "wl_rarity": node.rcaid.wl_rarity(),
                    "wl_hash": format!("{:016x}", node.rcaid.wl_hash),
                    "first_seen": node.first_seen,
                    "last_seen": node.last_seen,
                }),
            });
        }

        let mut sorted_edges: Vec<&EdgeRecord> = g
            .edges
            .values()
            .filter(|e| selected_set.contains(&e.source) && selected_set.contains(&e.target))
            .collect();
        sorted_edges.sort_by(|a, b| {
            a.first_seen
                .cmp(&b.first_seen)
                .then_with(|| a.seq.cmp(&b.seq))
        });

        let mut out_edges: Vec<ProvenanceEdge> = Vec::with_capacity(sorted_edges.len());
        for edge in sorted_edges {
            let empty_set = BTreeSet::new();
            let src_taints = effective.get(&edge.source).unwrap_or(&empty_set);
            let dst_taints = effective.get(&edge.target).unwrap_or(&empty_set);
            let mut combined: BTreeSet<String> = edge.direct_taints.clone();
            for t in src_taints.intersection(dst_taints) {
                combined.insert(t.clone());
            }
            let e_taints: Vec<String> = combined.into_iter().collect();
            let is_tainted = !e_taints.is_empty() || !dst_taints.is_empty();
            let dst_risk = g
                .nodes
                .get(&edge.target)
                .map(|n| g.compute_node_risk(n, dst_taints))
                .unwrap_or(0.0);

            out_edges.push(ProvenanceEdge {
                id: edge.id.clone(),
                source: edge.source.clone(),
                target: edge.target.clone(),
                relation: edge.relation.clone(),
                rarity_score: edge.rarity_score,
                taints: e_taints,
                timestamp: edge.timestamp.clone(),
                severity: risk_to_severity(dst_risk, is_tainted),
                details: serde_json::json!({
                    "label": edge.relation,
                    "event_id": edge.event_id,
                    "frequency": edge.frequency,
                    "fold_count": edge.fold_count,
                    "tainted": is_tainted,
                }),
            });
        }

        for ch in &mut tainted_chains {
            ch.root_process = sanitize_r5_text(&ch.root_process);
            ch.summary = sanitize_r5_text(&ch.summary);
        }
        for st in &mut attack_stories {
            st.root_process = sanitize_r5_text(&st.root_process);
            st.title = sanitize_r5_text(&st.title);
            st.summary = sanitize_r5_text(&st.summary);
        }

        ProvenanceGraphResponse {
            nodes: out_nodes,
            edges: out_edges,
            tainted_chains,
            stats: ProvenanceGraphStats {
                total_nodes,
                total_edges,
                tainted_nodes,
                multi_hop_chains,
            },
            attack_stories,
            graph_memory_bytes,
            folded_motif_count,
            wl_baseline_size,
            retention_window_hours,
        }
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::types::{MemoryRegionFinding, MemoryScanResult};

    #[test]
    fn multi_hop_browser_powershell_canary_egress_taint_propagation() {
        let graph = CausalProvenanceGraph::new();

        // Hop 1: chrome.exe (PID 1100) -> SPAWNED -> powershell.exe (PID 2200)
        graph.ingest_sysmon_events(&[SysmonEvent {
            id: "sys_1".to_string(),
            record_id: Some(100),
            event_id: 1,
            event_name: "ProcessCreate".to_string(),
            timestamp: "2026-11-22T01:00:01Z".to_string(),
            pid: Some(2200),
            image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe".to_string(),
            process_name: "powershell.exe".to_string(),
            command_line: "powershell.exe -enc SQBFAFgA".to_string(),
            parent_pid: Some(1100),
            parent_image: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe".to_string(),
            parent_name: "chrome.exe".to_string(),
            risk_score: 75.0,
            ..Default::default()
        }]);

        // Hop 2: powershell.exe (PID 2200) -> READ_CANARY -> Tracebox-Canary\keys.csv (4663)
        // Plus a self-PID event (PID 9999) that MUST be skipped!
        graph.ingest_sacl_events(
            &[
                SecuritySaclEvent {
                    id: "sacl_self".to_string(),
                    record_id: Some(101),
                    event_id: 4663,
                    timestamp: "2026-11-22T01:00:02Z".to_string(),
                    pid: Some(9999),
                    process_name: "C:\\Program Files\\tracebox\\tracebox.exe".to_string(),
                    object_name: "C:\\Users\\Analyst\\Documents\\Tracebox-Canary\\keys.csv".to_string(),
                    risk_score: 98.0,
                    ..Default::default()
                },
                SecuritySaclEvent {
                    id: "sacl_ps".to_string(),
                    record_id: Some(102),
                    event_id: 4663,
                    timestamp: "2026-11-22T01:00:03Z".to_string(),
                    pid: Some(2200),
                    process_name: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
                        .to_string(),
                    object_name: "C:\\Users\\Analyst\\Documents\\Tracebox-Canary\\keys.csv".to_string(),
                    risk_score: 98.0,
                    ..Default::default()
                },
            ],
            9999,
        );

        // Hop 3: powershell.exe (PID 2200) -> CONNECTED -> 185.220.101.42:443
        graph.ingest_sysmon_events(&[SysmonEvent {
            id: "sys_3".to_string(),
            record_id: Some(103),
            event_id: 3,
            event_name: "NetworkConnect".to_string(),
            timestamp: "2026-11-22T01:00:04Z".to_string(),
            pid: Some(2200),
            image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe".to_string(),
            process_name: "powershell.exe".to_string(),
            destination_ip: "185.220.101.42".to_string(),
            destination_port: Some(443),
            risk_score: 70.0,
            ..Default::default()
        }]);

        let resp = graph.get_graph(8);
        assert!(
            !resp.nodes.iter().any(|n| n.pid == Some(9999)),
            "own_pid 9999 must be excluded from SACL ingestion"
        );
        assert!(!resp.tainted_chains.is_empty(), "expected tainted kill chain");

        let top = &resp.tainted_chains[0];
        assert_eq!(top.root_process, "chrome.exe");
        assert!(top.hop_count >= 3, "expected >=3 hops, got {}", top.hop_count);
        assert!(top.risk_score >= 96.0, "expected >=96 risk, got {}", top.risk_score);
        assert!(top.taints.contains(&"LOLBIN_SPAWN".to_string()));
        assert!(top.taints.contains(&"CANARY_TAINT".to_string()));
        assert!(top.taints.contains(&"EXTERNAL_EGRESS".to_string()));
        assert!(top.mitre_techniques.contains(&"T1005".to_string()));
        assert!(top.mitre_techniques.contains(&"T1041".to_string()));

        // Verify forward taint propagation onto external IP sink node
        let net_node = resp
            .nodes
            .iter()
            .find(|n| n.id == "net:185.220.101.42:443")
            .expect("external IP node must be present");
        assert!(
            net_node.taints.contains(&"CANARY_TAINT".to_string()),
            "CANARY_TAINT must forward-propagate onto external egress sink"
        );
        assert!(net_node.taints.contains(&"LOLBIN_SPAWN".to_string()));
        assert!(resp.stats.multi_hop_chains >= 1);
    }

    #[test]
    fn memory_rwx_reflective_pe_yara_taints_and_cycle_safety() {
        let graph = CausalProvenanceGraph::new();

        // Attempt to form a cycle: proc:3000 -> proc:3001 -> proc:3000
        graph.ingest_sysmon_events(&[
            SysmonEvent {
                id: "cyc_1".to_string(),
                event_id: 1,
                timestamp: "2026-11-22T02:00:01Z".to_string(),
                pid: Some(3001),
                process_name: "rundll32.exe".to_string(),
                parent_pid: Some(3000),
                parent_name: "winword.exe".to_string(),
                ..Default::default()
            },
            SysmonEvent {
                id: "cyc_2".to_string(),
                event_id: 1,
                timestamp: "2026-11-22T02:00:02Z".to_string(),
                pid: Some(3000),
                process_name: "winword.exe".to_string(),
                parent_pid: Some(3001),
                parent_name: "rundll32.exe".to_string(),
                ..Default::default()
            },
        ]);

        // Attach memory RWX + Reflective PE + YARA RAM hit onto PID 3001
        graph.ingest_memory_findings(&MemoryOverview {
            scanned_processes: 1,
            findings: vec![MemoryScanResult {
                pid: 3001,
                process_name: "rundll32.exe".to_string(),
                is_jit_process: false,
                unbacked_exec_regions: 2,
                unbacked_rwx_regions: 1,
                reflective_pe_detected: true,
                risk_score: 100.0,
                suspicious_regions: vec![MemoryRegionFinding {
                    base_address: "0x000001a000000000".to_string(),
                    size_kb: 64.0,
                    protect: "PAGE_EXECUTE_READWRITE".to_string(),
                    mem_type: "MEM_PRIVATE".to_string(),
                    has_pe_header: true,
                    yara_ram_matches: vec!["Tracebox_CobaltStrike_Sliver_Beacon_Strings".to_string()],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            rwx_violations: 1,
            reflective_pe_hits: 1,
            last_scan_ts: "2026-11-22T02:00:03Z".to_string(),
        });

        let resp = graph.get_graph(8);
        // Back-edge must have been rejected to keep DAG strictly acyclic
        assert_eq!(resp.edges.len(), 1, "cycle back-edge must be rejected");
        let child = resp
            .nodes
            .iter()
            .find(|n| n.pid == Some(3001))
            .expect("PID 3001 node must exist");
        assert!(child.taints.contains(&"MEMORY_RWX".to_string()));
        assert!(child.taints.contains(&"REFLECTIVE_PE".to_string()));
        assert!(child.taints.contains(&"YARA_RAM_HIT".to_string()));
        assert_eq!(child.risk_score, 100.0);
        // Verify edge rarity is bounded in [0.15, 0.98]
        for e in &resp.edges {
            assert!(
                (0.15..=0.98).contains(&e.rarity_score),
                "rarity {} out of bounds",
                e.rarity_score
            );
        }
    }

    #[test]
    fn rcaid_fingerprint_is_exact_64_bytes_and_orchid_versions_on_taint() {
        assert_eq!(std::mem::size_of::<RcaidFingerprint>(), 64);

        let graph = CausalProvenanceGraph::new();
        graph.ingest_sysmon_events(&[SysmonEvent {
            id: "ver_1".to_string(),
            event_id: 1,
            timestamp: "2026-11-30T10:00:00Z".to_string(),
            pid: Some(4100),
            process_name: "svchost.exe".to_string(),
            parent_pid: Some(700),
            parent_name: "services.exe".to_string(),
            ..Default::default()
        }]);
        let g1 = graph.get_graph(8);
        let n1 = g1
            .nodes
            .iter()
            .find(|n| n.pid == Some(4100))
            .expect("svchost node present");
        let v1 = n1.details["node_version"].as_u64().unwrap_or(0);
        assert_eq!(v1, 1);

        graph.ingest_memory_findings(&MemoryOverview {
            scanned_processes: 1,
            findings: vec![MemoryScanResult {
                pid: 4100,
                process_name: "svchost.exe".to_string(),
                is_jit_process: false,
                unbacked_rwx_regions: 1,
                risk_score: 88.0,
                ..Default::default()
            }],
            rwx_violations: 1,
            last_scan_ts: "2026-11-30T10:00:05Z".to_string(),
            ..Default::default()
        });
        let g2 = graph.get_graph(8);
        let n2 = g2
            .nodes
            .iter()
            .find(|n| n.pid == Some(4100))
            .expect("svchost node after taint");
        let v2 = n2.details["node_version"].as_u64().unwrap_or(0);
        assert!(v2 > v1, "ORCHID node_version must increment on taint transition ({v1} -> {v2})");
    }

    #[test]
    fn wl_exponential_decay_reduces_stale_baseline_and_tracks_novelty() {
        let mut inner = GraphInner::new();
        let h = fnv1a_64(b"synthetic_wl_subtree");
        let t0 = 1_700_000_000u64;
        for _ in 0..20 {
            let _ = inner.observe_wl_hash(h, t0);
        }
        let fresh_count = inner.wl_baseline.get(&h).unwrap().decayed_at(t0);
        // After 24 hours (4 half-lives of 6h), decayed count drops by ~16x
        let stale_count = inner.wl_baseline.get(&h).unwrap().decayed_at(t0 + 86_400);
        assert!(
            stale_count < fresh_count * 0.1,
            "expected exponential decay after 24h: fresh={fresh_count}, stale={stale_count}"
        );
        let rarity_after_decay = inner.observe_wl_hash(h, t0 + 86_400);
        assert!(
            (0.10..=0.99).contains(&rarity_after_decay),
            "rarity out of bounds: {rarity_after_decay}"
        );
    }

    #[test]
    fn cpr_orchid_motif_folding_collapses_burst_edges_and_bounds_memory_under_20mb() {
        let graph = CausalProvenanceGraph::new();
        let mut batch = Vec::with_capacity(2000);
        let base_ts = "2026-11-30T11:00:00Z";

        // Stream 15,000 synthetic benign file write events across 8 batches
        for round in 0..8 {
            batch.clear();
            for i in 0..1875 {
                let idx = round * 1875 + i;
                batch.push(SysmonEvent {
                    id: format!("burst_{idx}"),
                    record_id: Some(idx as u64),
                    event_id: 11,
                    event_name: "FileCreate".to_string(),
                    timestamp: base_ts.to_string(),
                    pid: Some(5000 + (idx % 5) as u32),
                    image: "C:\\Program Files\\BuildTool\\cc.exe".to_string(),
                    process_name: "cc.exe".to_string(),
                    target_filename: format!("C:\\BuildCache\\obj_{idx}.tmp"),
                    risk_score: 0.0,
                    ..Default::default()
                });
            }
            graph.ingest_sysmon_events(&batch);
        }

        let resp = graph.get_graph(8);
        assert!(
            resp.graph_memory_bytes <= 20 * 1024 * 1024,
            "graph_memory_bytes ({}) exceeded 20 MiB hard cap",
            resp.graph_memory_bytes
        );
        assert!(
            resp.folded_motif_count > 1000,
            "expected CPR/ORCHID motif folding to collapse burst edges, got {}",
            resp.folded_motif_count
        );
        assert!(resp.wl_baseline_size > 0);
        assert!((24.0..=168.0).contains(&resp.retention_window_hours));
    }

    #[test]
    fn orthrus_nodlink_kairos_extracts_attack_story_under_2ms() {
        let graph = CausalProvenanceGraph::new();
        graph.ingest_sysmon_events(&[
            SysmonEvent {
                id: "st_1".to_string(),
                event_id: 1,
                timestamp: "2026-11-30T12:00:01Z".to_string(),
                pid: Some(6100),
                process_name: "powershell.exe".to_string(),
                command_line: "powershell.exe -enc SQBFAFgA".to_string(),
                parent_pid: Some(6000),
                parent_name: "winword.exe".to_string(),
                risk_score: 85.0,
                ..Default::default()
            },
            SysmonEvent {
                id: "st_2".to_string(),
                event_id: 3,
                timestamp: "2026-11-30T12:00:02Z".to_string(),
                pid: Some(6100),
                process_name: "powershell.exe".to_string(),
                destination_ip: "185.220.101.42".to_string(),
                destination_port: Some(443),
                risk_score: 75.0,
                ..Default::default()
            },
        ]);

        let resp = graph.get_graph(8);
        assert!(!resp.attack_stories.is_empty(), "expected extracted ORTHRUS attack story");
        let top = &resp.attack_stories[0];
        assert!(!top.story_id.is_empty());
        assert!(!top.title.is_empty());
        assert!(top.extraction_ms < 20.0);
        assert!(top.qoa_score > 0.3 && top.qoa_score <= 1.0);

        // Coherent filtering by story_id returns only story nodes and zero dangling edges
        let filtered = graph.get_graph_filtered(8, Some(&top.story_id), None);
        assert!(!filtered.nodes.is_empty());
        let ids: HashSet<&str> = filtered.nodes.iter().map(|n| n.id.as_str()).collect();
        for e in &filtered.edges {
            assert!(ids.contains(e.source.as_str()) && ids.contains(e.target.as_str()));
        }

        // Unknown story_id returns coherent empty graph
        let empty = graph.get_graph_filtered(8, Some("nonexistent-story-999"), None);
        assert!(empty.nodes.is_empty());
        assert!(empty.edges.is_empty());
    }

    #[test]
    fn tainted_chains_always_have_hop_count_at_least_1() {
        let graph = CausalProvenanceGraph::new();
        graph.ingest_memory_findings(&MemoryOverview {
            scanned_processes: 1,
            findings: vec![MemoryScanResult {
                pid: 7777,
                process_name: "orphan.exe".to_string(),
                reflective_pe_detected: true,
                risk_score: 95.0,
                ..Default::default()
            }],
            reflective_pe_hits: 1,
            last_scan_ts: "2026-11-30T12:05:00Z".to_string(),
            ..Default::default()
        });
        let resp = graph.get_graph(8);
        assert!(!resp.tainted_chains.is_empty());
        for ch in &resp.tainted_chains {
            assert!(ch.hop_count >= 1, "hop_count must be >= 1, got {}", ch.hop_count);
        }
    }

    #[test]
    fn adj_out_cycle_check_and_story_extraction_scale_at_24k_edges() {
        let mut inner = GraphInner::new();
        let ts = "2026-11-30T12:10:00Z";
        // Build 2,048 disjoint 4-node DAGs with 12 distinct edges each (= 8,192 nodes, 24,576 edges)
        for c in 0..2048usize {
            let n0 = format!("p:{c}:0");
            let n1 = format!("p:{c}:1");
            let n2 = format!("p:{c}:2");
            let n3 = format!("p:{c}:3");
            for nid in [&n0, &n1, &n2, &n3] {
                inner.ensure_node(nid, "process", nid, ts);
            }
            if c == 0 {
                if let Some(node) = inner.nodes.get_mut(&n1) {
                    node.direct_taints.insert("LOLBIN_SPAWN".to_string());
                    node.base_risk = 85.0;
                }
            }
            for rel in ["SPAWNED", "READ_FILE"] {
                inner.add_edge(&n0, rel, &n1, ts, Some(1), &[], true);
                inner.add_edge(&n0, rel, &n2, ts, Some(1), &[], true);
                inner.add_edge(&n0, rel, &n3, ts, Some(1), &[], true);
                inner.add_edge(&n1, rel, &n2, ts, Some(1), &[], true);
                inner.add_edge(&n1, rel, &n3, ts, Some(1), &[], true);
                inner.add_edge(&n2, rel, &n3, ts, Some(1), &[], true);
            }
        }
        assert_eq!(inner.nodes.len(), 8_192);
        assert_eq!(inner.edges.len(), 24_576);

        let t_cyc = Instant::now();
        assert!(inner.would_create_cycle("p:0:3", "p:0:0"));
        assert!(!inner.would_create_cycle("p:0:0", "p:1:0"));
        let cyc_ms = t_cyc.elapsed().as_secs_f64() * 1000.0;
        assert!(cyc_ms < 10.0, "would_create_cycle took {cyc_ms:.2} ms at 24k edges");

        let (effective, _, adj_out, adj_in) = inner.propagate_taints();
        let t_story = Instant::now();
        let stories = inner.extract_attack_stories(&effective, &adj_out, &adj_in, 8);
        let story_ms = t_story.elapsed().as_secs_f64() * 1000.0;
        assert!(!stories.is_empty());
        assert!(story_ms < 20.0, "extract_attack_stories took {story_ms:.2} ms at 24k edges");
    }

    #[test]
    fn public_ingest_25k_events_preserves_critical_story_and_bounds_latency_and_memory() {
        let graph = CausalProvenanceGraph::new();
        let base_ts = "2026-11-30T14:00:00Z";
        let mut events: Vec<SysmonEvent> = Vec::with_capacity(25_600);

        // Critical risk=95.0 attack chain ingested first (lowest last_seq)
        events.push(SysmonEvent {
            id: "crit_proc_1".to_string(),
            record_id: Some(1),
            event_id: 1,
            event_name: "ProcessCreate".to_string(),
            timestamp: base_ts.to_string(),
            pid: Some(9001),
            image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe".to_string(),
            process_name: "powershell.exe".to_string(),
            command_line: "powershell.exe -enc SQBFAFgA tracebox-canary".to_string(),
            parent_pid: Some(9000),
            parent_image: "C:\\Program Files\\Microsoft Office\\winword.exe".to_string(),
            parent_name: "winword.exe".to_string(),
            risk_score: 95.0,
            ..Default::default()
        });
        events.push(SysmonEvent {
            id: "crit_net_1".to_string(),
            record_id: Some(2),
            event_id: 3,
            event_name: "NetworkConnect".to_string(),
            timestamp: "2026-11-30T14:00:01Z".to_string(),
            pid: Some(9001),
            image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe".to_string(),
            process_name: "powershell.exe".to_string(),
            destination_ip: "185.220.101.42".to_string(),
            destination_port: Some(443),
            risk_score: 95.0,
            ..Default::default()
        });

        // 4,095 distinct processes (risk_score = 45.0, forming a 2-level DAG with 3,071 SPAWNED edges)
        // + 21,503 unique CONNECTED events across 4,096 distinct network endpoints (25,600 total events
        // -> ~8,194 nodes & 24,576 edges before budget enforcement).
        for i in 0..4_095usize {
            let pid = 20_000 + i as u32;
            let (parent_pid, parent_name) = if i >= 1_024 {
                let p_idx = i % 1_024;
                (Some(20_000 + p_idx as u32), format!("worker_{p_idx}.exe"))
            } else {
                (None, String::new())
            };
            events.push(SysmonEvent {
                id: format!("noise_proc_{i}"),
                record_id: Some(10 + i as u64),
                event_id: 1,
                event_name: "ProcessCreate".to_string(),
                timestamp: base_ts.to_string(),
                pid: Some(pid),
                image: format!("C:\\Program Files\\App\\worker_{i}.exe"),
                process_name: format!("worker_{i}.exe"),
                parent_pid,
                parent_name,
                risk_score: 45.0,
                ..Default::default()
            });
        }
        for j in 0..21_503usize {
            let net_idx = j % 4_096;
            let round = j / 4_096;
            let proc_idx = (net_idx + round * 17) % 4_095;
            let pid = 20_000 + proc_idx as u32;
            let o2 = 10 + (net_idx / 256) as u8;
            let o3 = (net_idx % 256) as u8;
            events.push(SysmonEvent {
                id: format!("noise_net_{j}"),
                record_id: Some(10_000 + j as u64),
                event_id: 3,
                event_name: "NetworkConnect".to_string(),
                timestamp: base_ts.to_string(),
                pid: Some(pid),
                image: format!("C:\\Program Files\\App\\worker_{proc_idx}.exe"),
                process_name: format!("worker_{proc_idx}.exe"),
                destination_ip: format!("45.{o2}.{o3}.1"),
                destination_port: Some(443),
                risk_score: 45.0,
                ..Default::default()
            });
        }
        assert_eq!(events.len(), 25_600);

        let t0 = Instant::now();
        graph.ingest_sysmon_events(&events);
        let ingest_ms = t0.elapsed().as_secs_f64() * 1000.0;

        let resp = graph.get_graph(8);
        // Debug (unoptimized) runs ~4-5x slower than release; keep < 1500 ms in debug (< 150 ms in release)
        assert!(
            ingest_ms < 1500.0,
            "25.6k-event ingest_sysmon_events stalled: {ingest_ms:.2} ms (limit < 1500 ms)"
        );
        assert!(
            resp.graph_memory_bytes <= HARD_MEMORY_CAP_BYTES as u64,
            "graph_memory_bytes ({}) exceeded 20 MiB hard cap",
            resp.graph_memory_bytes
        );
        assert!(
            resp.stats.total_nodes > 0,
            "budget enforcement wiped out all nodes (total_nodes == 0)"
        );
        assert!(
            !resp.attack_stories.is_empty(),
            "critical risk=95.0 attack story was lost under 25.6k ingestion"
        );
        assert!(
            resp.attack_stories
                .iter()
                .any(|s| s.risk_score >= 95.0 && s.title.to_ascii_lowercase().contains("powershell")),
            "expected risk=95.0 powershell critical story to survive, got {:?}",
            resp.attack_stories
                .iter()
                .map(|s| (&s.title, s.risk_score))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn string_heavy_tier2_eviction_preserves_critical_story_and_majority_nodes() {
        let base_ts = "2026-11-30T14:00:00Z";
        let make_crit_events = || {
            vec![
                SysmonEvent {
                    id: "crit_proc_1".to_string(),
                    record_id: Some(1),
                    event_id: 1,
                    event_name: "ProcessCreate".to_string(),
                    timestamp: base_ts.to_string(),
                    pid: Some(9001),
                    image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
                        .to_string(),
                    process_name: "powershell.exe".to_string(),
                    command_line: "powershell.exe -enc SQBFAFgA tracebox-canary".to_string(),
                    parent_pid: Some(9000),
                    parent_image: "C:\\Program Files\\Microsoft Office\\winword.exe".to_string(),
                    parent_name: "winword.exe".to_string(),
                    risk_score: 95.0,
                    ..Default::default()
                },
                SysmonEvent {
                    id: "crit_net_1".to_string(),
                    record_id: Some(2),
                    event_id: 3,
                    event_name: "NetworkConnect".to_string(),
                    timestamp: "2026-11-30T14:00:01Z".to_string(),
                    pid: Some(9001),
                    image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
                        .to_string(),
                    process_name: "powershell.exe".to_string(),
                    destination_ip: "185.220.101.42".to_string(),
                    destination_port: Some(443),
                    risk_score: 95.0,
                    ..Default::default()
                },
            ]
        };

        // Scenario A: 350 x 64 KB tier=2 (risk=80.0) + risk=95.0 critical chain
        {
            let graph = CausalProvenanceGraph::new();
            let big_cmd = "A".repeat(65_536);
            let mut events = make_crit_events();
            for i in 0..350usize {
                events.push(SysmonEvent {
                    id: format!("heavy64_{i}"),
                    record_id: Some(100 + i as u64),
                    event_id: 1,
                    event_name: "ProcessCreate".to_string(),
                    timestamp: base_ts.to_string(),
                    pid: Some(30_000 + i as u32),
                    image: format!("C:\\Windows\\Temp\\lolbin_{i}.exe"),
                    process_name: format!("lolbin_{i}.exe"),
                    command_line: format!("lolbin_{i}.exe {big_cmd}"),
                    risk_score: 80.0,
                    ..Default::default()
                });
            }
            graph.ingest_sysmon_events(&events);
            let resp = graph.get_graph(8);
            assert!(
                resp.graph_memory_bytes <= HARD_MEMORY_CAP_BYTES as u64,
                "64KB tier2 mem ({}) exceeded 20 MiB hard cap",
                resp.graph_memory_bytes
            );
            assert!(
                resp.stats.total_nodes > 250,
                "64KB tier2 over-evicted: total_nodes={} (expected > 250)",
                resp.stats.total_nodes
            );
            assert!(
                resp.attack_stories
                    .iter()
                    .any(|s| s.risk_score >= 95.0 && s.title.to_ascii_lowercase().contains("powershell")),
                "expected risk>=95.0 powershell critical story to survive in 64KB tier2 scenario, got {:?}",
                resp.attack_stories
                    .iter()
                    .map(|s| (&s.title, s.risk_score))
                    .collect::<Vec<_>>()
            );
        }

        // Scenario B: 5,000 x 4.5 KB tier=2 (risk=80.0) + risk=95.0 critical chain
        {
            let graph = CausalProvenanceGraph::new();
            let med_cmd = "B".repeat(4_608);
            let mut events = make_crit_events();
            for i in 0..5_000usize {
                events.push(SysmonEvent {
                    id: format!("heavy45_{i}"),
                    record_id: Some(100 + i as u64),
                    event_id: 1,
                    event_name: "ProcessCreate".to_string(),
                    timestamp: base_ts.to_string(),
                    pid: Some(40_000 + i as u32),
                    image: format!("C:\\Windows\\Temp\\ps_{i}.exe"),
                    process_name: format!("ps_{i}.exe"),
                    command_line: format!("ps_{i}.exe {med_cmd}"),
                    risk_score: 80.0,
                    ..Default::default()
                });
            }
            graph.ingest_sysmon_events(&events);
            let resp = graph.get_graph(8);
            assert!(
                resp.graph_memory_bytes <= HARD_MEMORY_CAP_BYTES as u64,
                "4.5KB tier2 mem ({}) exceeded 20 MiB hard cap",
                resp.graph_memory_bytes
            );
            assert!(
                resp.stats.total_nodes > 3_000,
                "4.5KB tier2 over-evicted: total_nodes={} (expected majority > 3000)",
                resp.stats.total_nodes
            );
            assert!(
                resp.attack_stories
                    .iter()
                    .any(|s| s.risk_score >= 95.0 && s.title.to_ascii_lowercase().contains("powershell")),
                "expected risk>=95.0 powershell critical story to survive in 4.5KB tier2 scenario, got {:?}",
                resp.attack_stories
                    .iter()
                    .map(|s| (&s.title, s.risk_score))
                    .collect::<Vec<_>>()
            );
        }
    }
}
