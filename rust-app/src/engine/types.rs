use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

pub fn utc_now_iso() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

// ============================================================================
// Host, Metrics, Posture & Overview
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HostInfo {
    pub hostname: String,
    pub os: String,
    pub local_ip: String,
    pub subnet: String,
    pub tailscale_ip: Option<String>,
    pub asn: Option<String>,
    pub city: Option<String>,
    pub is_admin: bool,
    pub netpulse_connected: bool,
    pub netpulse_capture_mode: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LiveMetrics {
    pub net_tx_bps: f64,
    pub net_rx_bps: f64,
    pub disk_read_bps: f64,
    pub disk_write_bps: f64,
    pub total_processes: usize,
    pub networked_processes: usize,
    pub active_sockets: usize,
    pub external_endpoints_live: usize,
    pub external_endpoints_vault: usize,
    pub lan_devices: usize,
    pub dns_cache_count: usize,
    pub dns_high_entropy_count: usize,
    pub exposed_ports_count: usize,
    pub canary_files_armed: usize,
    pub canary_trips: usize,
    pub active_detections: usize,
    pub enforced_actions: usize,
    pub avg_enforcer_ms: f64,
    pub audit_chain_valid: bool,
    pub audit_chain_length: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TimeseriesPoint {
    pub ts: String,
    pub net_tx_kbps: f64,
    pub net_rx_kbps: f64,
    pub disk_read_mbps: f64,
    pub disk_write_mbps: f64,
    pub active_sockets: usize,
    pub anomaly_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KernelPosture {
    pub sysmon_active: bool,
    pub sysmon_events_count: usize,
    pub sacl_4663_active: bool,
    pub sec_tail_active: bool,
    pub netpulse_raw_packet: bool,
    pub crowdsec_active: bool,
    pub crowdsec_bouncer_active: bool,
    pub rdp_hardened: bool,
    pub alerting_configured: bool,
    pub unsigned_process_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FrontierStatus {
    pub yarax_rules: usize,
    pub yarax_matches: usize,
    pub sigma_rules: usize,
    pub sigma_hits: usize,
    pub memory_rwx_alerts: usize,
    pub provenance_tainted_chains: usize,
    pub persistence_entries: usize,
    pub persistence_drift: usize,
    pub hardening_score_pct: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LiveOverviewResponse {
    pub host: HostInfo,
    pub metrics: LiveMetrics,
    pub timeseries: Vec<TimeseriesPoint>,
    pub kernel_posture: KernelPosture,
    pub frontier_status: FrontierStatus,
}

// ============================================================================
// Topology
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TopologyNode {
    pub id: String,
    pub stage: u8,
    #[serde(rename = "type")]
    pub node_type: String,
    pub label: String,
    pub sublabel: Option<String>,
    pub risk: Option<f64>,
    pub status: Option<String>,
    pub details: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TopologyEdge {
    pub id: Option<String>,
    pub source: String,
    pub target: String,
    pub label: Option<String>,
    pub severity: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TopologyGraph {
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
}

// ============================================================================
// Processes, Binary Intel & Containment
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LiveProcess {
    pub pid: u32,
    pub ppid: u32,
    pub parent_name: String,
    pub name: String,
    pub exe: String,
    pub cmdline: String,
    pub username: String,
    pub status: String,
    pub cpu_percent: f64,
    pub memory_mb: f64,
    pub read_mbps: f64,
    pub write_mbps: f64,
    pub total_read_mb: f64,
    pub total_write_mb: f64,
    pub socket_count: usize,
    pub external_socket_count: usize,
    pub remote_ips: Vec<String>,
    pub risk_score: f64,
    pub risk_reasons: Vec<String>,
    pub is_protected: bool,
    pub is_script_interpreter: bool,
    pub create_time: Option<f64>,
    pub signature_status: String,
    pub signer: String,
    pub sha256: String,
    pub malwarebazaar_status: String,
    pub malwarebazaar_family: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BinaryIntelRecord {
    pub exe_path: String,
    pub sha256: String,
    pub signature_status: String,
    pub signer: String,
    pub malwarebazaar_status: String,
    pub malwarebazaar_family: Option<String>,
    pub mtime_secs: i64,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProcessControlResult {
    pub status: String,
    pub pid: u32,
    pub process_name: Option<String>,
    pub latency_ms: Option<f64>,
    pub kill_latency_ms: Option<f64>,
    pub audit_hash: Option<String>,
    pub cmdline: Option<String>,
    pub parent_pid: Option<u32>,
    pub exe_sha256: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProbeResult {
    pub status: String,
    pub probe: String,
    pub pid: Option<u32>,
    pub killed: Option<bool>,
    pub killed_pid: Option<u32>,
    pub file_path: Option<String>,
    pub canary_file: Option<String>,
    pub latency_ms: f64,
    pub detection_id: Option<String>,
    pub audit_hash: Option<String>,
    pub message: String,
    pub details: Option<Value>,
}

// ============================================================================
// Network, DNS, Ports & NetPulse Vault
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EndpointGeo {
    pub country: Option<String>,
    #[serde(rename = "countryCode")]
    pub country_code: Option<String>,
    pub city: Option<String>,
    pub org: Option<String>,
    pub isp: Option<String>,
    pub asn: Option<String>,
    pub proxy: Option<bool>,
    pub hosting: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkEndpoint {
    pub ip: String,
    pub domain: Option<String>,
    pub cloud_provider: Option<String>,
    pub org: Option<String>,
    pub country: Option<String>,
    pub country_code: Option<String>,
    pub city: Option<String>,
    pub geo: Option<EndpointGeo>,
    pub processes: Vec<String>,
    pub ports: Vec<u16>,
    pub hit_count: usize,
    pub connection_count: usize,
    pub beacon_score: f64,
    pub score: f64,
    pub max_score: f64,
    pub severity: String,
    pub reasons: Vec<String>,
    pub last_seen: Option<String>,
    pub first_seen: Option<String>,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LanDevice {
    pub ip: String,
    pub mac: Option<String>,
    pub vendor: Option<String>,
    pub hostname: Option<String>,
    pub severity: String,
    pub status: String,
    pub is_self: bool,
    pub is_gateway: bool,
    pub last_seen: Option<String>,
    pub open_ports: Vec<u16>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DnsCacheEntry {
    pub entry: String,
    pub domain: String,
    pub data: String,
    pub resolved_ips: Vec<String>,
    pub ttl: u32,
    pub status: String,
    pub entropy: f64,
    pub label_length: usize,
    pub risk_score: f64,
    pub is_high_entropy: bool,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ListeningPort {
    pub port: u16,
    pub protocol: String,
    pub address: String,
    pub pid: Option<u32>,
    pub process_name: String,
    pub exposure: String,
    pub risk_score: f64,
    pub risk_note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AnalyticsBucket {
    pub name: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkThroughputSample {
    pub ts: String,
    pub tx_kbps: f64,
    pub rx_kbps: f64,
    pub bytes_sent: u64,
    pub bytes_recv: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetworkAnalytics {
    pub by_country: Vec<AnalyticsBucket>,
    pub by_provider: Vec<AnalyticsBucket>,
    pub throughput_history: Vec<NetworkThroughputSample>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LiveNetworkResponse {
    pub live_endpoints: Vec<NetworkEndpoint>,
    pub vault_endpoints: Vec<NetworkEndpoint>,
    pub lan_devices: Vec<LanDevice>,
    pub dns_cache: Vec<DnsCacheEntry>,
    pub listening_ports: Vec<ListeningPort>,
    pub analytics: NetworkAnalytics,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FirewallRuleResult {
    pub status: String,
    pub ip: String,
    pub action: String,
    pub powershell_cmd: String,
    pub applied: bool,
    pub is_admin: bool,
    pub rule_name: String,
    pub audit_hash: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wfp_filter_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wfp_filter_ids: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latency_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_path: Option<String>,
}

// ============================================================================
// Canary Vault, Windows Event Logs, Sysmon & SACL 4663
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CanaryFile {
    pub path: String,
    pub name: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub last_modified: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CanaryProcessHint {
    pub pid: u32,
    pub name: String,
    pub cmdline: String,
    pub read_mbps: f64,
    pub exe: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CanaryTrip {
    pub id: String,
    pub ts: String,
    pub event_type: String,
    pub file_path: String,
    pub file_name: String,
    pub is_canary_dir: bool,
    pub recent_active_processes: Vec<CanaryProcessHint>,
    pub audit_hash: Option<String>,
    pub action_taken: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DeceptionStatus {
    pub watched_dirs: Vec<String>,
    pub canary_files: Vec<CanaryFile>,
    pub trips: Vec<CanaryTrip>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WindowsEventLog {
    pub id: String,
    pub event_id: u32,
    pub source: String,
    pub level: String,
    pub timestamp: String,
    pub message: String,
    pub risk_score: f64,
    pub mitre_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SysmonEvent {
    pub id: String,
    pub record_id: Option<u64>,
    pub event_id: u32,
    pub event_name: String,
    pub timestamp: String,
    pub pid: Option<u32>,
    pub image: String,
    pub process_name: String,
    pub command_line: String,
    pub parent_pid: Option<u32>,
    pub parent_image: String,
    pub parent_name: String,
    pub hashes: String,
    pub sha256: String,
    pub target_filename: String,
    pub destination_ip: String,
    pub destination_port: Option<u16>,
    pub query_name: String,
    pub user: String,
    pub risk_score: f64,
    pub risk_reasons: Vec<String>,
    pub mitre_hint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SysmonEventsResponse {
    pub active: bool,
    pub events: Vec<SysmonEvent>,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SecuritySaclEvent {
    pub id: String,
    pub record_id: Option<u64>,
    pub event_id: u32,
    pub event_name: String,
    pub timestamp: String,
    pub pid: Option<u32>,
    pub process_name: String,
    pub object_name: String,
    pub access_mask: String,
    pub accesses: String,
    pub user: String,
    pub source_ip: String,
    pub task_name: String,
    pub message: String,
    pub risk_score: f64,
    pub mitre_hint: Option<String>,
    pub details: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SecuritySaclResponse {
    pub active: bool,
    pub events: Vec<SecuritySaclEvent>,
    pub count: usize,
}

// ============================================================================
// Off-Host Alerting
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AlertingConfig {
    pub webhook_url: String,
    pub webhook_url_masked: String,
    pub configured: bool,
    pub channel: String,
    pub provider: String,
    pub enabled: bool,
    pub notify_on_critical: bool,
    pub deadman_enabled: bool,
    pub min_severity: String,
    pub last_sent_ts: Option<String>,
    pub sent_count: u64,
    pub last_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AlertingConfigUpdate {
    pub webhook_url: String,
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub notify_on_critical: bool,
    #[serde(default = "default_true")]
    pub deadman_enabled: bool,
    pub min_severity: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AlertTestResult {
    pub ok: bool,
    pub sent: bool,
    pub status: String,
    pub channel: Option<String>,
    pub status_code: Option<u16>,
    pub message: String,
    pub error: Option<String>,
    pub timestamp: String,
    pub audit_hash: Option<String>,
}

// ============================================================================
// Detections, Policies, Audit Ledger & AI SOC
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LiveDetection {
    pub id: String,
    pub detection_id: String,
    pub ts: String,
    #[serde(rename = "type")]
    pub det_type: String,
    pub category: String,
    pub severity: String,
    pub title: String,
    pub summary: String,
    pub source: String,
    pub subject_type: String,
    pub subject_id: String,
    pub risk_score: f64,
    pub action: String,
    pub status: String,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub ip: Option<String>,
    pub remote_ip: Option<String>,
    pub file_path: Option<String>,
    pub policy_id: Option<String>,
    pub mitre_hint: Option<String>,
    pub mitre_techniques: Vec<String>,
    pub audit_hash: Option<String>,
    pub dedupe_key: String,
    pub hit_count: u64,
    pub details: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MitreMapping {
    pub id: String,
    pub name: String,
    pub tactic: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OaicAssessment {
    pub likely_notifiable: bool,
    pub risk_level: String,
    pub rationale: String,
    pub statutory_window: String,
    pub recommended_regulators: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EnterpriseTranslationRow {
    pub home_control: String,
    pub enterprise_equivalent: String,
    pub vendor_or_standard: String,
    pub regulatory_alignment: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RealDossier {
    pub mode: String,
    pub generated_at: String,
    pub generation_ms: f64,
    pub subject_type: String,
    pub subject_id: String,
    pub executive_summary: String,
    pub technical_findings: Vec<String>,
    pub mitre_attack_mapping: Vec<MitreMapping>,
    pub oaic_ndb_assessment: OaicAssessment,
    pub recommended_actions: Vec<String>,
    pub windows_firewall_ps1: String,
    pub sysmon_xml_snippet: String,
    pub generated_tetragon_yaml: String,
    pub generated_sigma_yaml: String,
    pub enterprise_translation: Vec<EnterpriseTranslationRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuntimePolicy {
    pub policy_id: String,
    pub name: String,
    pub description: String,
    pub enabled: bool,
    pub action: String,
    #[serde(rename = "match")]
    pub match_spec: Value,
    pub created_from_prompt: Option<String>,
    pub windows_firewall_ps1: Option<String>,
    pub tetragon_yaml: Option<String>,
    pub sigma_yaml: Option<String>,
    pub created_at: String,
    pub hits: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PolicyCompileResult {
    pub policy: RuntimePolicy,
    pub windows_firewall_ps1: String,
    pub tetragon_yaml: String,
    pub sigma_yaml: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuditVerifyResult {
    pub valid: bool,
    pub count: usize,
    pub head_hash: String,
    pub checked_at: String,
    pub broken_at_seq: Option<i64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuditEntry {
    pub seq: i64,
    pub entry_id: String,
    pub ts: String,
    pub event_type: String,
    pub actor: String,
    pub subject_id: String,
    pub summary: String,
    pub payload: Value,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WsEnvelope {
    #[serde(rename = "type")]
    pub msg_type: String,
    pub payload: Value,
}

// ============================================================================
// Frontier v3/v5 Engines: Memory + In-RAM YARA-X, Provenance, Sigma, Persistence
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MemoryRegionFinding {
    pub base_address: String,
    pub size_kb: f64,
    pub protect: String,
    pub mem_type: String,
    pub has_pe_header: bool,
    pub shellcode_indicator: bool,
    pub reason: String,
    pub snippet_hex: String,
    #[serde(default)]
    pub yara_ram_matches: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MemoryScanResult {
    pub pid: u32,
    pub process_name: String,
    pub is_jit_process: bool,
    pub total_regions: usize,
    pub unbacked_exec_regions: usize,
    pub unbacked_rwx_regions: usize,
    pub reflective_pe_detected: bool,
    pub risk_score: f64,
    pub risk_reasons: Vec<String>,
    pub suspicious_regions: Vec<MemoryRegionFinding>,
    pub scan_ms: f64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MemoryOverview {
    pub scanned_processes: usize,
    pub findings: Vec<MemoryScanResult>,
    pub rwx_violations: usize,
    pub reflective_pe_hits: usize,
    pub last_scan_ts: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct YaraXMatch {
    pub rule: String,
    pub namespace: String,
    pub meta: Value,
    pub file_path: String,
    pub severity: String,
    pub mitre: String,
    pub ts: String,
    pub target: Option<String>,
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct YaraXStatus {
    pub engine: String,
    pub rules_loaded: usize,
    pub rule_names: Vec<String>,
    pub total_scans: u64,
    pub total_matches: u64,
    pub recent_matches: Vec<YaraXMatch>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct YaraXScanResult {
    pub target: String,
    pub target_type: String,
    pub scanned_files: usize,
    pub matches: Vec<YaraXMatch>,
    pub scan_ms: f64,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProvenanceNode {
    pub id: String,
    #[serde(rename = "type")]
    pub node_type: String,
    pub label: String,
    pub sublabel: Option<String>,
    pub pid: Option<u32>,
    pub ppid: Option<u32>,
    pub taints: Vec<String>,
    pub risk_score: f64,
    pub rarity_score: f64,
    pub signature_status: Option<String>,
    pub signer: Option<String>,
    pub timestamp: String,
    pub details: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProvenanceEdge {
    pub id: String,
    pub source: String,
    pub target: String,
    pub relation: String,
    pub rarity_score: f64,
    pub taints: Vec<String>,
    pub timestamp: String,
    pub severity: String,
    pub details: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProvenanceTaintedChain {
    pub chain_id: String,
    pub root_process: String,
    pub taints: Vec<String>,
    pub hop_count: usize,
    pub rarity_score: f64,
    pub risk_score: f64,
    pub summary: String,
    pub mitre_techniques: Vec<String>,
    pub node_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AttackStory {
    pub story_id: String,
    pub title: String,
    pub summary: String,
    pub root_process: String,
    pub root_cause_node_id: String,
    pub community_id: u64,
    pub qoa_score: f64,
    pub risk_score: f64,
    pub severity: String,
    pub hop_count: usize,
    pub mitre_techniques: Vec<String>,
    pub taints: Vec<String>,
    pub steiner_node_ids: Vec<String>,
    pub extraction_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProvenanceGraphStats {
    pub total_nodes: usize,
    pub total_edges: usize,
    pub tainted_nodes: usize,
    pub multi_hop_chains: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProvenanceGraphResponse {
    pub nodes: Vec<ProvenanceNode>,
    pub edges: Vec<ProvenanceEdge>,
    pub tainted_chains: Vec<ProvenanceTaintedChain>,
    pub stats: ProvenanceGraphStats,
    pub attack_stories: Vec<AttackStory>,
    pub graph_memory_bytes: u64,
    pub folded_motif_count: u64,
    pub wl_baseline_size: u64,
    pub retention_window_hours: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SigmaRuleSummary {
    pub id: String,
    pub title: String,
    pub level: String,
    pub logsource: Value,
    pub mitre: Vec<String>,
    pub hits: u64,
    pub enabled: bool,
    pub description: String,
    pub status: String,
    #[serde(default)]
    pub rule_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation_type: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SigmaHit {
    pub id: String,
    pub hit_id: String,
    pub rule_id: String,
    pub rule_title: String,
    pub level: String,
    pub severity: String,
    pub mitre: Vec<String>,
    pub ts: String,
    pub timestamp: String,
    pub source_type: String,
    pub summary: String,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub event_id: Option<String>,
    pub details: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SigmaStatus {
    pub rules_loaded: usize,
    pub total_evaluations: u64,
    pub total_hits: u64,
    pub rules: Vec<SigmaRuleSummary>,
    pub recent_hits: Vec<SigmaHit>,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SigmaRuleAddResult {
    pub status: String,
    pub rule: SigmaRuleSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PersistenceEntry {
    pub id: String,
    pub category: String,
    pub name: String,
    pub command: String,
    pub location: String,
    pub signer: String,
    pub risk_score: f64,
    pub risk_reasons: Vec<String>,
    pub is_new_drift: bool,
    pub mitre: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HardeningCheck {
    pub id: String,
    pub name: String,
    pub category: String,
    pub passed: bool,
    pub detail: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HardeningPosture {
    pub score_pct: u32,
    pub passed: usize,
    pub total: usize,
    pub checks: Vec<HardeningCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PersistenceResponse {
    pub scanned_at: String,
    pub total_entries: usize,
    pub drift_count: usize,
    pub suspicious_count: usize,
    pub by_category: HashMap<String, usize>,
    pub entries: Vec<PersistenceEntry>,
    pub hardening: HardeningPosture,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct PersistenceBaselineResult {
    pub status: String,
    pub locked_entries: usize,
    pub baseline_count: usize,
    pub audit_hash: String,
    pub message: String,
}

// ============================================================================
// tracebox v1.0 Types (Credential Guard, Allowlist, Toast, Wire DPI)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AllowlistEntry {
    pub value: String,
    pub note: String,
    pub added_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AllowlistConfig {
    pub domains: Vec<AllowlistEntry>,
    pub processes: Vec<AllowlistEntry>,
    pub signers: Vec<AllowlistEntry>,
    pub ips: Vec<AllowlistEntry>,
    pub toast_enabled: bool,
    pub suppressed_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AllowlistMutationRequest {
    pub kind: String, // "domain" | "process" | "signer" | "ip"
    pub value: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct VaultTarget {
    pub id: String,
    pub name: String,
    pub category: String, // "browser" | "ssh" | "cloud" | "docker" | "crypto"
    pub path: String,
    pub exists: bool,
    pub watched: bool,
    pub sacl_armed: bool,
    pub trusted_owners: Vec<String>,
    pub access_alerts: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CredentialVaultAlert {
    pub id: String,
    pub ts: String,
    pub vault_name: String,
    pub vault_category: String,
    pub file_path: String,
    pub source: String, // "sacl_4663" | "notify_watcher"
    pub pid: Option<u32>,
    pub process_name: String,
    pub signature_status: String,
    pub auto_suspended: bool,
    pub action_detail: String,
    pub risk_score: f64,
    pub mitre: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CredentialVaultStatus {
    pub enabled: bool,
    pub auto_suspend_unauthorized: bool,
    pub discovered_vaults: usize,
    pub watched_vaults: usize,
    pub sacl_armed_vaults: usize,
    pub total_alerts: u64,
    pub total_auto_suspended: u64,
    pub vaults: Vec<VaultTarget>,
    pub recent_alerts: Vec<CredentialVaultAlert>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CredentialVaultConfigUpdate {
    pub enabled: Option<bool>,
    pub auto_suspend_unauthorized: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WireDpiFlow {
    pub protocol: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub local_port: u16,
    pub direction: String,
    pub sni: Option<String>,
    pub ja4: Option<String>,
    pub ja4_threat: Option<String>,
    pub detail: String,
    pub cleartext_http: bool,
    pub beacon_score: f64,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub packet_count: u64,
    pub last_seen: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WireDpiEvent {
    pub ts: String,
    pub protocol: String,
    pub direction: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub bytes: usize,
    pub detail: String,
    pub ja4: Option<String>,
    pub threat_flag: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WireDpiSnapshot {
    pub capture_mode: String, // "RawPacketActive" | "SocketFallbackNeedsAdmin" | "Unavailable"
    pub local_ip: String,
    pub total_packets: u64,
    pub tx_bps: u64,
    pub rx_bps: u64,
    pub tls_sni_count: usize,
    pub ja4_count: usize,
    pub ja4_threat_hits: usize,
    pub wire_dns_count: usize,
    pub flows: Vec<WireDpiFlow>,
    pub recent_events: Vec<WireDpiEvent>,
}

// ============================================================================
// tracebox v2.0 Wave 1 Types (Native WFP, Unified ETW, Process Integrity, Profile 99)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WfpRuleSpec {
    pub ip: Option<String>,
    pub remote_port: Option<u16>,
    pub protocol: Option<u8>,
    pub app_path: Option<String>,
    pub rule_name: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WfpFilterRecord {
    pub filter_id: u64,
    pub filter_key: String,
    pub layer: String,
    pub rule_name: String,
    pub ip: Option<String>,
    pub remote_port: Option<u16>,
    pub protocol: Option<u8>,
    pub app_path: Option<String>,
    pub created_at: String,
    pub latency_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WfpDropEvent {
    pub ts: String,
    pub filter_id: u64,
    pub layer_id: u16,
    pub direction: String,
    pub is_loopback: bool,
    pub ip_protocol: u8,
    pub local_ip: Option<String>,
    pub remote_ip: Option<String>,
    pub local_port: u16,
    pub remote_port: u16,
    pub app_path: Option<String>,
    pub tracebox_rule_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WfpStatusSnapshot {
    pub backend: String,
    pub session_active: bool,
    pub is_admin: bool,
    pub net_events_subscribed: bool,
    pub active_filter_count: usize,
    pub total_rules_enforced: u64,
    pub total_drops_observed: u64,
    pub tracebox_drops_observed: u64,
    pub avg_enforcement_ms: f64,
    pub last_enforcement_ms: Option<f64>,
    pub last_error: Option<String>,
    pub active_filters: Vec<WfpFilterRecord>,
    pub recent_drops: Vec<WfpDropEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EtwEventPayload {
    ProcessStart {
        child_pid: u32,
        parent_pid: u32,
        image_name: String,
        command_line: String,
    },
    ProcessStop {
        child_pid: u32,
        exit_code: i32,
    },
    ImageLoad {
        image_base: u64,
        image_size: u64,
        file_name: String,
    },
    ThreadStart {
        thread_id: u32,
        start_addr: u64,
        win32_start_addr: u64,
    },
    FileOp {
        op: String,
        file_path: String,
        file_object: u64,
    },
    NetworkFlow {
        is_v6: bool,
        proto: String,
        saddr: String,
        sport: u16,
        daddr: String,
        dport: u16,
        size: u32,
    },
    ApiAudit {
        target_pid: u32,
        desired_access: u32,
        api_name: String,
    },
    MemoryOp {
        op: String,
        base_addr: u64,
        region_size: u64,
        protect: u32,
    },
    DnsEvent {
        query_name: String,
        query_type: u32,
        query_status: u32,
        query_results: String,
    },
    DpapiOp {
        op: String,
        key_guid: String,
        data_description: String,
        status: u32,
    },
    Win32kApi {
        api_name: String,
        target_pid: u32,
    },
    AmsiScan {
        app_name: String,
        content_name: String,
        scan_result: u32,
        content_preview: String,
    },
    DotNetLoad {
        assembly_name: String,
        is_dynamic: bool,
    },
    PowerShellScript {
        script_block_id: String,
        script_text: String,
        path: String,
    },
    RpcOrWmi {
        operation: String,
        target: String,
        namespace: String,
    },
    Generic {
        fields: Value,
    },
}

impl Default for EtwEventPayload {
    fn default() -> Self {
        Self::Generic { fields: Value::Null }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NormalizedEtwEvent {
    pub ts: String,
    pub provider: String,
    pub event_id: u16,
    pub opcode: u8,
    pub pid: u32,
    pub tid: u32,
    pub stack_ips: Vec<u64>,
    pub payload: EtwEventPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EtwSpineStatus {
    pub active: bool,
    pub session_name: String,
    pub elevation_required: bool,
    pub stack_walk_enabled: bool,
    pub providers_configured: usize,
    pub providers_active: Vec<String>,
    pub events_total: u64,
    pub events_dropped: u64,
    pub last_event_ts: Option<String>,
    pub fallback_mode: String,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProcessIntegrityVerdict {
    pub pid: u32,
    pub create_time_100ns: u64,
    pub process_name: String,
    pub exe_path: String,
    pub canonical_path_ok: bool,
    pub signature_valid: bool,
    pub signer_cn: String,
    pub peb_image_base_ok: bool,
    pub ppl_skipped: bool,
    pub unbacked_thread_count: usize,
    pub untrusted_dlls: Vec<String>,
    pub cdp_flags_detected: Vec<String>,
    pub cdp_loopback_ports: Vec<u16>,
    pub parent_pid: u32,
    pub parent_name: String,
    pub parent_sane: bool,
    pub trusted: bool,
    pub failure_reasons: Vec<String>,
    pub checked_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Profile99Status {
    pub armed: bool,
    pub browser: String,
    pub profile_dir: String,
    pub files: Vec<String>,
    pub local_state_untouched: bool,
    pub alerts_count: u64,
    pub last_trip_ts: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_hash: Option<String>,
}

// ============================================================================
// Wave 2 Types (Wire DPI v2, Anti-Evasion Memory v2, BYOVD/WDAC, Surveillance)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WireAnomalyAlert {
    pub id: String,
    pub ts: String,
    /// "ja4_mismatch" | "shadow_doh" | "lots_exfiltration" | "rtt_proxy_anomaly"
    pub category: String,
    pub severity: String,
    pub title: String,
    pub summary: String,
    pub pid: Option<u32>,
    pub process_name: Option<String>,
    pub signer_cn: Option<String>,
    pub remote_ip: String,
    pub remote_port: u16,
    pub domain_or_sni: Option<String>,
    pub ja4: Option<String>,
    pub rtt_tcp_ms: Option<f64>,
    pub rtt_tls_ms: Option<f64>,
    pub rtt_ratio: Option<f64>,
    pub out_in_ratio: Option<f64>,
    #[serde(default)]
    pub pqc: bool,
    pub mitre: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WireRttSample {
    pub ts: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub rtt_tcp_ms: f64,
    pub rtt_tls_ms: f64,
    pub rtt_ratio: f64,
    pub anomalous: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WireStatusV2 {
    pub backend: String,
    pub capture_mode: String,
    pub elevation_required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    pub pktmon_active: bool,
    pub sio_rcvall_active: bool,
    pub ipv6_supported: bool,
    pub wintun_supported: bool,
    pub loopback_supported: bool,
    pub dns_client_etw_active: bool,
    pub total_packets: u64,
    pub ipv4_packets: u64,
    pub ipv6_packets: u64,
    pub dropped_packets: u64,
    pub active_flows: usize,
    pub quic_v1_count: u64,
    pub quic_v2_count: u64,
    pub quic_initial_decrypted: u64,
    pub quic_decrypt_errors: u64,
    pub pqc_x25519mlkem768_count: u64,
    pub pqc_client_hellos: u64,
    pub tcp_reassembled_client_hellos: u64,
    pub quic_reassembled_client_hellos: u64,
    pub reassembly_buffer_cap_bytes: usize,
    pub reassembly_active_streams: usize,
    pub ja4_core_spec: String,
    pub ja4_count: usize,
    pub ja4db_entries: usize,
    pub ja4_mismatch_alerts: u64,
    pub lots_exfiltration_alerts: u64,
    pub shadow_doh_alerts: u64,
    pub rtt_proxy_anomalies: u64,
    pub max_rtt_ratio: f64,
    pub avg_rtt_ratio: f64,
    pub alerts: Vec<WireAnomalyAlert>,
    pub rtt_samples: Vec<WireRttSample>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AntiEvasionFinding {
    pub id: String,
    pub ts: String,
    /// "cow_stomping" | "hwbp_amsi_etw" | "veh_hook" | "sleeping_beacon" | "poolparty_tp" | "etw_call_spoof"
    pub detector: String,
    pub pid: u32,
    pub process_name: String,
    pub severity: String,
    pub risk_score: f64,
    pub mitre: String,
    pub address: String,
    pub module_or_target: String,
    pub summary: String,
    pub details: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AntiEvasionOverview {
    pub scanned_at: String,
    pub scanned_processes: usize,
    pub ppl_skipped_count: usize,
    pub cow_stomping_hits: usize,
    pub hwbp_hits: usize,
    pub veh_hook_hits: usize,
    pub sleeping_beacon_hits: usize,
    pub poolparty_hits: usize,
    pub call_stack_spoof_hits: usize,
    pub total_findings: usize,
    pub findings: Vec<AntiEvasionFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LoadedDriverEntry {
    pub base_address: String,
    pub base_name: String,
    pub file_path: String,
    pub original_filename: Option<String>,
    pub sha256: Option<String>,
    pub signature_valid: bool,
    pub signer_cn: String,
    pub loldrivers_match_id: Option<String>,
    pub cve: Option<String>,
    pub severity: Option<String>,
    pub capability: Option<String>,
    pub match_confidence: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ByovdFinding {
    pub id: String,
    pub ts: String,
    pub driver_name: String,
    pub file_path: String,
    pub sha256: String,
    pub cve: String,
    pub severity: String,
    pub confidence: String,
    pub loads_despite_hvci: bool,
    pub source: String,
    pub summary: String,
    pub mitre: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DriverEventRecord {
    pub ts: String,
    pub source: String,
    pub event_id: u32,
    pub driver_name: String,
    pub image_path: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ByovdStatusResponse {
    pub scanned_at: String,
    pub loldrivers_index_count: usize,
    pub loaded_drivers_count: usize,
    pub suspicious_drivers_count: usize,
    pub byovd_alerts_count: usize,
    pub hvci_enabled: bool,
    pub vbs_enabled: bool,
    pub vulnerable_driver_blocklist_enabled: bool,
    pub wdac_sipolicy_present: bool,
    pub wdac_driversipolicy_present: bool,
    pub wdac_active_cip_count: usize,
    pub wdac_posture_status: String,
    pub sipolicy_age_days: Option<u64>,
    pub loaded_drivers: Vec<LoadedDriverEntry>,
    pub byovd_alerts: Vec<ByovdFinding>,
    pub recent_driver_events: Vec<DriverEventRecord>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct EnforceWdacRequest {
    #[serde(default)]
    pub confirm: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub mode: Option<String>,
    #[serde(default)]
    pub output_dir: Option<String>,
    #[serde(default)]
    pub output_path: Option<String>,
    #[serde(default)]
    pub policy_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EnforceWdacResponse {
    pub status: String,
    pub enforced: bool,
    pub dry_run: bool,
    pub audit_only: bool,
    pub is_admin: bool,
    pub wdac_posture_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_path: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ConsentCaptureEntry {
    pub capability: String,
    pub hive: String,
    pub app_id: String,
    pub exe_path: String,
    pub non_packaged: bool,
    pub active_now: bool,
    pub last_used_start_filetime: u64,
    pub last_used_stop_filetime: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClipperRollbackEvent {
    pub id: String,
    pub ts: String,
    pub asset_type: String,
    pub attacker_pid: u32,
    pub attacker_process: String,
    pub suspended: bool,
    pub rollback_ms: f64,
    pub original_preview: String,
    pub hijacked_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ClickFixEvent {
    pub id: String,
    pub ts: String,
    pub foreground_process: String,
    pub matched_indicator: String,
    pub preview: String,
    pub run_mru_triggered: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct KeyloggerEvent {
    pub id: String,
    pub ts: String,
    pub pid: u32,
    pub process_name: String,
    pub api_name: String,
    pub event_id: u16,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SurveillanceStatus {
    pub active: bool,
    pub elevation_required: bool,
    pub clipboard_listener_active: bool,
    pub win32k_keylogger_mode: String,
    pub consent_watcher_active: bool,
    pub rollback_sla_ms: u64,
    pub clipper_rollbacks: u64,
    pub last_rollback_ms: Option<f64>,
    pub clickfix_armed: bool,
    pub clickfix_detections: u64,
    pub keylogger_alerts: u64,
    pub consent_active_captures: Vec<ConsentCaptureEntry>,
    pub rollback_events: Vec<ClipperRollbackEvent>,
    pub clickfix_events: Vec<ClickFixEvent>,
    pub keylogger_events: Vec<KeyloggerEvent>,
}

// ============================================================================
// Wave 3 Types (F16 Inline ML, F17 Local LLM & SIGMERGE, F18 Split-Proxy)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MlClassificationRecord {
    pub ts: String,
    pub kind: String, // "cmdline" | "provenance_mlp"
    pub subject: String,
    pub pid: Option<u32>,
    pub score: f64,
    pub malicious: bool,
    pub obfuscation_layers: Vec<String>,
    pub deobfuscated_preview: String,
    pub latency_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct InlineClassifierStatus {
    pub enabled: bool,
    pub ready: bool,
    pub backend: String,
    pub cmdline_model: String,
    pub provenance_mlp_model: String,
    pub max_input_bytes: usize,
    pub model_bytes: u64,
    pub footprint_mb: f64,
    pub classifications_total: u64,
    pub cmdline_malicious_hits: u64,
    pub provenance_mlp_anomalies: u64,
    pub avg_latency_ms: f64,
    pub last_latency_ms: f64,
    pub inline_error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProvenanceMlpSummary {
    pub enabled: bool,
    pub model: String,
    pub architecture: String,
    pub weights_bytes: u64,
    pub vectors_scored: u64,
    pub anomalies_detected: u64,
    pub max_score: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct LocalLlmBridgeStatus {
    pub mode: String,
    pub probing_on_demand: bool,
    pub idle_ram_mb: f64,
    pub discovered: bool,
    pub discovered_provider: Option<String>,
    pub endpoint: Option<String>,
    pub active_model: Option<String>,
    pub available_models: Vec<String>,
    pub cloud_configured: bool,
    pub offline_fallback: bool,
    pub endpoints_probed: Vec<String>,
    pub last_probe_ts: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SigmergeStatus {
    pub ready: bool,
    pub max_refinement_passes: usize,
    pub backtests_total: u64,
    pub passed_backtests: u64,
    pub armed_rules: u64,
    pub rejected_rules: u64,
    pub archived_telemetry_events: usize,
    pub retention_window_hours: u64,
    pub last_backtest_ms: f64,
    pub last_armed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AiStatusResponse {
    pub enabled: bool,
    pub ready: bool,
    pub offline: bool,
    pub backend: String,
    pub mode: String,
    pub model_bytes: u64,
    pub footprint_mb: f64,
    pub avg_latency_ms: f64,
    pub last_latency_ms: f64,
    pub classifications_total: u64,
    pub inline_error: String,
    pub inline_classifier: InlineClassifierStatus,
    pub provenance_mlp: ProvenanceMlpSummary,
    pub llm_bridge: LocalLlmBridgeStatus,
    pub sigmerge: SigmergeStatus,
    pub recent_classifications: Vec<MlClassificationRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TelemetryArchiveEvent {
    pub id: i64,
    pub ts: String,
    pub ts_epoch: i64,
    pub source_type: String,
    pub process_name: String,
    pub image: String,
    pub parent_image: String,
    pub command_line: String,
    pub target_filename: String,
    pub query_name: String,
    pub destination_ip: String,
    pub destination_port: Option<u16>,
    pub event_id: Option<u32>,
    pub payload_json: String,
    pub dedupe_hash: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct BacktestRequest {
    #[serde(default)]
    pub yaml_content: Option<String>,
    #[serde(default)]
    pub rule_content: Option<String>,
    #[serde(default)]
    pub yara_content: Option<String>,
    #[serde(default)]
    pub rule: Option<String>,
    #[serde(default)]
    pub rule_type: Option<String>,
    #[serde(default = "default_true_opt")]
    pub arm: Option<bool>,
    #[serde(default = "default_true_opt")]
    pub auto_refine: Option<bool>,
    #[serde(default)]
    pub window_hours: Option<u64>,
}

fn default_true_opt() -> Option<bool> {
    Some(true)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BacktestSampleMatch {
    pub ts: String,
    pub source_type: String,
    pub process_name: String,
    pub image: String,
    pub command_line: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct BacktestReport {
    pub rule_id: String,
    pub rule_title: String,
    pub rule_type: String,
    pub tested_events: usize,
    pub fp_count: usize,
    pub false_positives: usize,
    pub fp: usize,
    pub zero_fp: bool,
    pub passed: bool,
    pub armed: bool,
    pub refinement_passes: usize,
    pub iterations_used: usize,
    pub filter_benign_clauses: Vec<String>,
    pub elapsed_ms: f64,
    pub sample_matches: Vec<BacktestSampleMatch>,
    pub refined_rule_content: Option<String>,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit_hash: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SplitProxyUpdateRequest {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub bind_addr: Option<String>,
    #[serde(default, alias = "socks_port")]
    pub socks5_port: Option<u16>,
    #[serde(default, alias = "http_connect_port")]
    pub http_port: Option<u16>,
    #[serde(default)]
    pub split_dns_port: Option<u16>,
    #[serde(default)]
    pub domains: Option<Vec<String>>,
    #[serde(default)]
    pub bypass_domains: Option<Vec<String>>,
    #[serde(default)]
    pub upstream_dns: Option<String>,
    #[serde(default)]
    pub exclude_mullvad_app: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SplitProxyStatus {
    pub enabled: bool,
    pub bind_addr: String,
    pub socks5_port: u16,
    pub http_port: u16,
    pub http_connect_port: u16,
    pub split_dns_port: u16,
    pub socks5_addr: String,
    pub http_addr: String,
    pub split_dns_addr: String,
    pub pac_url: String,
    pub domains: Vec<String>,
    pub bypass_domains: Vec<String>,
    pub upstream_dns: String,
    pub mullvad_app_excluded: bool,
    pub mullvad_exclusion_status: String,
    pub active_connections: u64,
    pub total_connections: u64,
    pub ssrf_blocked_count: u64,
    pub allowlist_blocked_count: u64,
    pub bytes_proxied: u64,
    pub dns_queries_resolved: u64,
    pub dns_queries_refused: u64,
}

// ============================================================================
// Wave 4 Types (F19 Sensor Backend, F20 Atomic Bench, F21 Forensics, F23 EDR Matrix)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FilterDecision {
    DropBenign,
    FastPathProvenance,
    FullInspect,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SensorStatusSnapshot {
    pub backend: String,
    pub active_backend: String,
    pub wesp_ready: bool,
    pub wesp_driver_present: bool,
    pub wesp_status: String,
    pub kernel_active: bool,
    pub etw_active: bool,
    pub elevation_required: bool,
    pub fallback_mode: String,
    pub evaluated: u64,
    pub dropped: u64,
    pub fast_path_provenance: u64,
    pub full_inspect: u64,
    pub drop_rate_pct: f64,
    pub drop_rate: f64,
    pub prefilter_rules_count: usize,
    pub decision_graph_depth: usize,
    pub decision_graph_nodes: usize,
    pub safety_invariants_locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_note: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct AtomicBenchRequest {
    #[serde(default)]
    pub techniques: Option<Vec<String>>,
    #[serde(default)]
    pub iterations: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AtomicTechniqueResult {
    pub technique_id: String,
    pub name: String,
    pub tactic: String,
    pub detected: bool,
    pub mttd_ms: f64,
    pub false_positives: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AtomicBenchReport {
    pub suite: String,
    pub generated_at: String,
    pub total_tests: usize,
    pub total_techniques: usize,
    pub detected: usize,
    pub detected_count: usize,
    pub detection_pct: f64,
    pub avg_mttd_ms: f64,
    pub max_mttd_ms: f64,
    pub mttd_ms: f64,
    pub false_positives: u64,
    pub fp_pct: f64,
    pub passed: bool,
    pub elapsed_ms: f64,
    pub sandbox_isolated: bool,
    pub techniques: Vec<AtomicTechniqueResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ForensicManifestEntry {
    pub path: String,
    pub sha256: String,
    pub size_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ForensicExportMeta {
    pub bundle_id: String,
    pub generated_at: String,
    pub manifest_sha256: String,
    pub signature_sha256: String,
    pub entry_count: usize,
    pub entries: Vec<ForensicManifestEntry>,
    pub total_bytes: usize,
    pub audit_chain_valid: bool,
    pub r5_sanitized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EdrTelemetryEntry {
    pub id: String,
    pub category: String,
    pub subcategory: String,
    pub status: String,
    pub weight: f64,
    pub source_sensor: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EdrBaselineComparison {
    pub name: String,
    pub weighted_score_pct: f64,
    pub yes_count: usize,
    pub partial_count: usize,
    pub no_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct EdrTelemetryScorecard {
    pub generated_at: String,
    pub elevation_required: bool,
    pub etw_active: bool,
    pub weighted_score_pct: f64,
    pub weighted_score: f64,
    pub total_categories: usize,
    pub yes_count: usize,
    pub via_config_count: usize,
    pub partial_count: usize,
    pub no_count: usize,
    pub entries: Vec<EdrTelemetryEntry>,
    pub comparison_baseline: Vec<EdrBaselineComparison>,
}

// ============================================================================
// GPU Compute Offload & Low-CPU Efficiency Telemetry
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CpuEfficiencyStatus {
    pub eco_qos_applied: bool,
    pub thread_priority_mode: String,
    pub watchdog_mode: String,
    pub watchdog_interval_ms: u64,
    pub watchdog_pid_diff_skips: u64,
    pub ws_active_clients: usize,
    pub telemetry_interval_ms: u64,
    pub memory_dirty_cache_hits: u64,
    pub memory_dirty_cache_misses: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GpuComputeStatus {
    pub enabled: bool,
    pub available: bool,
    pub backend: String,
    pub adapter_name: String,
    pub vendor: String,
    pub dedicated_vram_mb: u64,
    pub shader_model: String,
    pub min_offload_bytes: usize,
    pub buffers_offloaded: u64,
    pub cpu_fallback_buffers: u64,
    pub total_bytes_gpu_scanned: u64,
    pub total_mb_gpu_scanned: f64,
    pub total_pages_gpu_scanned: u64,
    pub pages_flagged_suspicious: u64,
    pub yara_regions_prefiltered_skipped: u64,
    pub last_dispatch_ms: f64,
    pub avg_throughput_gbps: f64,
    pub fallback_reason: Option<String>,
    pub cpu_efficiency: CpuEfficiencyStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GpuBenchmarkResult {
    pub backend_used: String,
    pub adapter_name: String,
    pub payload_mb: f64,
    pub page_count: usize,
    pub gpu_elapsed_ms: f64,
    pub cpu_elapsed_ms: f64,
    pub speedup_ratio: f64,
    pub gpu_throughput_gbps: f64,
    pub cpu_throughput_gbps: f64,
    pub max_entropy_delta: f64,
    pub flags_exact_match: bool,
    pub flagged_pages: usize,
}
