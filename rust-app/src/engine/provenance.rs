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

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};

use regex::Regex;
use sha2::{Digest, Sha256};

use crate::engine::types::{
    utc_now_iso, LiveProcess, MemoryOverview, ProvenanceEdge, ProvenanceGraphResponse,
    ProvenanceGraphStats, ProvenanceNode, ProvenanceTaintedChain, SecuritySaclEvent, SysmonEvent,
};

const MAX_VIZ_NODES: usize = 32;
const DEFAULT_MAX_NODES: usize = 400;
const DEFAULT_MAX_EDGES: usize = 1200;
const MAX_SEEN_EVENTS: usize = 25_000;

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
    ("antigravity.exe", "antigravity.exe", 50),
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
    format!("edge_{}", &sha256_hex(&format!("{src}|{rel}|{dst}"))[..12])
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
}

type EdgeKey = (String, String, String);

struct GraphInner {
    max_nodes: usize,
    max_edges: usize,
    own_pid: u32,
    nodes: HashMap<String, NodeRecord>,
    edges: HashMap<EdgeKey, EdgeRecord>,
    seen_event_keys: HashSet<String>,
    seen_event_order: VecDeque<String>,
    spawn_freq: HashMap<(String, String), u64>,
    rel_freq: HashMap<(String, String, String), u64>,
    seq_counter: u64,
}

impl GraphInner {
    fn new() -> Self {
        let mut spawn_freq = HashMap::new();
        for &(parent, child, count) in BENIGN_SPAWN_PRIORS {
            spawn_freq.insert((parent.to_string(), child.to_string()), count);
        }

        Self {
            max_nodes: DEFAULT_MAX_NODES,
            max_edges: DEFAULT_MAX_EDGES,
            own_pid: std::process::id(),
            nodes: HashMap::new(),
            edges: HashMap::new(),
            seen_event_keys: HashSet::new(),
            seen_event_order: VecDeque::with_capacity(1024),
            spawn_freq,
            rel_freq: HashMap::new(),
            seq_counter: 0,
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
        let entry = self.nodes.entry(node_id.to_string()).or_insert_with(|| {
            NodeRecord {
                id: node_id.to_string(),
                node_type: node_type.to_string(),
                label: if label.is_empty() {
                    node_id.to_string()
                } else {
                    label.to_string()
                },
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
            }
        });

        if ts > entry.last_seen.as_str() {
            entry.last_seen = ts.to_string();
        }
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
                node.direct_taints.insert(taint.to_string());
                for &m in taint_mitre_techniques(taint) {
                    node.mitre_hints.insert(m.to_string());
                }
            }
            if let Some(mh) = mitre_hint {
                for mat in mitre_extract_regex().find_iter(&mh.to_ascii_uppercase()) {
                    node.mitre_hints.insert(mat.as_str().to_string());
                }
            }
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
            for (esrc, _, edst) in self.edges.keys() {
                if esrc.as_str() == curr {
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

    /// NoDoze inverse-frequency edge rarity: `1.0 / (1.0 + ln(1 + count))` scaled to `[0.15, 0.98]`.
    fn compute_edge_rarity(
        &self,
        src_label: &str,
        relation: &str,
        dst_label: &str,
        suspicious_transition: bool,
    ) -> (f64, u64) {
        let src_l = src_label.to_ascii_lowercase();
        let dst_l = dst_label.to_ascii_lowercase();

        let count = if relation == "SPAWNED" {
            self.spawn_freq
                .get(&(src_l, dst_l))
                .copied()
                .unwrap_or(1)
        } else {
            self.rel_freq
                .get(&(src_l, relation.to_string(), dst_l))
                .copied()
                .unwrap_or(1)
        }
        .max(1);

        let inv_freq = 1.0 / (1.0 + (count as f64).ln_1p());
        let mut rarity = (inv_freq * 1.40).clamp(0.15, 0.98);
        if suspicious_transition {
            rarity = (rarity + 0.12).max(0.88).min(0.98);
        }
        let rounded = (rarity * 1000.0).round() / 1000.0;
        (rounded, count)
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
        let key: EdgeKey = (src_id.to_string(), relation.to_string(), dst_id.to_string());
        let src_label = self
            .nodes
            .get(src_id)
            .map(|n| n.label.to_ascii_lowercase())
            .unwrap_or_else(|| src_id.to_ascii_lowercase());
        let dst_label = self
            .nodes
            .get(dst_id)
            .map(|n| n.label.to_ascii_lowercase())
            .unwrap_or_else(|| dst_id.to_ascii_lowercase());

        if self.edges.contains_key(&key) {
            let seq = self.next_seq();
            let now_susp = {
                let existing = self.edges.get_mut(&key).unwrap();
                if ts > existing.timestamp.as_str() {
                    existing.timestamp = ts.to_string();
                }
                existing.seq = seq;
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
            let (rarity, freq) =
                self.compute_edge_rarity(&src_label, relation, &dst_label, now_susp);
            if let Some(existing) = self.edges.get_mut(&key) {
                existing.frequency = freq;
                existing.rarity_score = rarity;
            }
            return;
        }

        if self.would_create_cycle(src_id, dst_id) {
            return;
        }

        if relation == "SPAWNED" {
            *self
                .spawn_freq
                .entry((src_label.clone(), dst_label.clone()))
                .or_insert(0) += 1;
        } else {
            *self
                .rel_freq
                .entry((src_label.clone(), relation.to_string(), dst_label.clone()))
                .or_insert(0) += 1;
        }

        let (rarity, freq) =
            self.compute_edge_rarity(&src_label, relation, &dst_label, suspicious_transition);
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
            },
        );
    }

    fn prune_capacity(&mut self) {
        if self.nodes.len() > self.max_nodes {
            let mut candidates: Vec<(u64, String)> = self
                .nodes
                .iter()
                .filter(|(_, n)| n.direct_taints.is_empty() && n.base_risk < 40.0)
                .map(|(nid, n)| (n.last_seq, nid.clone()))
                .collect();
            candidates.sort_by_key(|c| c.0);
            let excess = self.nodes.len() - self.max_nodes;
            let to_remove: HashSet<String> = candidates
                .into_iter()
                .take(excess)
                .map(|(_, id)| id)
                .collect();

            if !to_remove.is_empty() {
                for nid in &to_remove {
                    self.nodes.remove(nid);
                }
                self.edges
                    .retain(|(s, _, t), _| !to_remove.contains(s) && !to_remove.contains(t));
            }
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
            for (_, k) in edge_candidates.into_iter().take(excess) {
                self.edges.remove(&k);
            }
        }
    }

    fn propagate_taints(
        &self,
    ) -> (
        HashMap<String, BTreeSet<String>>,
        HashMap<String, BTreeSet<String>>,
        HashMap<String, Vec<&EdgeRecord>>,
        HashMap<String, Vec<&EdgeRecord>>,
    ) {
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
                0
            } else {
                max_depth + artifact_stage_bonus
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
            if pid == g.own_pid || p.name.trim().is_empty() {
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
                g.spawn_freq.entry(pair).or_insert(1);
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

            if ev.pid == Some(g.own_pid) || ev.parent_pid == Some(g.own_pid) {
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

    /// Return up to 32 highest-signal nodes, connecting edges, sorted tainted chains, and stats.
    pub fn get_graph(&self, limit_chains: usize) -> ProvenanceGraphResponse {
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
        let cap = limit_chains.max(1);
        let tainted_chains: Vec<ProvenanceTaintedChain> =
            all_chains.iter().take(cap).cloned().collect();

        let total_nodes = g.nodes.len();
        let total_edges = g.edges.len();
        let tainted_nodes = effective.values().filter(|ts| !ts.is_empty()).count();
        let multi_hop_chains = all_chains.iter().filter(|c| c.hop_count >= 2).count();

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
                node_rarity = 0.5;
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

            out_nodes.push(ProvenanceNode {
                id: node.id.clone(),
                node_type: node.node_type.clone(),
                label: node.label.clone(),
                sublabel,
                pid: node.pid,
                ppid: node.ppid,
                taints: eff_vec,
                risk_score: risk,
                rarity_score: node_rarity,
                signature_status: Some(node.signature_status.clone()),
                signer: if node.signer.is_empty() {
                    None
                } else {
                    Some(node.signer.clone())
                },
                timestamp: node.last_seen.clone(),
                details: serde_json::json!({
                    "image": node.image,
                    "command_line": node.command_line,
                    "user": node.user,
                    "sha256": node.sha256,
                    "read_mbps": node.read_mbps,
                    "external_socket_count": node.external_socket_count,
                    "path": node.path,
                    "domain": node.domain,
                    "entropy": node.entropy,
                    "direct_taints": direct_vec,
                    "propagated_taints": prop_vec,
                    "stage": stage,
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
                    "tainted": is_tainted,
                }),
            });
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
                    object_name: "C:\\Users\\V\\Documents\\Tracebox-Canary\\keys.csv".to_string(),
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
                    object_name: "C:\\Users\\V\\Documents\\Tracebox-Canary\\keys.csv".to_string(),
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
}
