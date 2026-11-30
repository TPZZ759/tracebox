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
