export type ActiveTab = 'command' | 'edr' | 'network' | 'deception' | 'hunt' | 'mullvad' | 'aisoc'

export type ThreatHuntSubView = 'provenance' | 'memory' | 'sigma' | 'persistence'

export type SubjectType = 'detection' | 'process' | 'ip' | 'lan_device' | 'eventlog'

export interface HostInfo {
  hostname: string
  os: string
  local_ip: string
  subnet: string
  tailscale_ip?: string | null
  asn?: string | null
  city?: string | null
  is_admin: boolean
  netpulse_connected: boolean
  netpulse_capture_mode?: string | null
}

export interface LiveMetrics {
  net_tx_bps: number
  net_rx_bps: number
  disk_read_bps: number
  disk_write_bps: number
  total_processes: number
  networked_processes: number
  active_sockets: number
  external_endpoints_live: number
  external_endpoints_vault: number
  lan_devices: number
  dns_cache_count: number
  dns_high_entropy_count: number
  exposed_ports_count: number
  canary_files_armed: number
  canary_trips: number
  active_detections: number
  enforced_actions: number
  avg_enforcer_ms: number
  audit_chain_valid: boolean
  audit_chain_length: number
}

export interface TimeseriesPoint {
  ts: string
  net_tx_kbps: number
  net_rx_kbps: number
  disk_read_mbps: number
  disk_write_mbps: number
  active_sockets: number
  anomaly_score: number
}

export interface KernelPosture {
  sysmon_active: boolean
  sysmon_events_count: number
  sacl_4663_active: boolean
  sec_tail_active: boolean
  netpulse_raw_packet: boolean
  crowdsec_active: boolean
  crowdsec_bouncer_active: boolean
  rdp_hardened: boolean
  alerting_configured: boolean
  unsigned_process_count: number
}

export interface FrontierStatus {
  yarax_rules: number
  yarax_matches: number
  sigma_rules: number
  sigma_hits: number
  memory_rwx_alerts: number
  provenance_tainted_chains: number
  persistence_entries: number
  persistence_drift: number
  hardening_score_pct: number
}

export interface LiveOverviewResponse {
  host: HostInfo
  metrics: LiveMetrics
  timeseries: TimeseriesPoint[]
  kernel_posture: KernelPosture
  frontier_status: FrontierStatus
}

export interface TopologyNode {
  id: string
  stage: number
  type: 'process' | 'host' | 'canary' | 'endpoint' | string
  label: string
  sublabel?: string
  risk?: number
  status?: string
  details?: Record<string, unknown>
}

export interface TopologyEdge {
  id?: string
  source: string
  target: string
  label?: string
  severity?: string
}

export interface TopologyGraph {
  nodes: TopologyNode[]
  edges: TopologyEdge[]
}

export interface LiveProcess {
  pid: number
  ppid: number
  parent_name: string
  name: string
  exe: string
  cmdline: string
  username: string
  status: string
  cpu_percent: number
  memory_mb: number
  read_mbps: number
  write_mbps: number
  total_read_mb: number
  total_write_mb: number
  socket_count: number
  external_socket_count: number
  remote_ips: string[]
  risk_score: number
  risk_reasons: string[]
  is_protected: boolean
  is_script_interpreter: boolean
  create_time?: number | string | null
  signature_status?: 'VALID_SIGNED' | 'SIGNED_OTHER' | 'UNSIGNED' | 'UNKNOWN' | string
  signer?: string | null
  sha256?: string | null
  malwarebazaar_status?: 'CLEAN' | 'MALICIOUS' | 'UNCHECKED' | string
  malwarebazaar_family?: string | null
}

export interface ProcessControlResult {
  status: string
  pid: number
  process_name?: string
  latency_ms?: number
  kill_latency_ms?: number
  audit_hash?: string
  cmdline?: string
  parent_pid?: number
  exe_sha256?: string
  message?: string
}

export interface ProbeResult {
  status?: string
  probe?: string
  pid?: number
  killed?: boolean
  killed_pid?: number
  file_path?: string
  canary_file?: string
  latency_ms?: number
  detection_id?: string
  audit_hash?: string
  message?: string
  details?: Record<string, unknown>
}

export interface EndpointGeo {
  country?: string
  countryCode?: string
  city?: string
  org?: string
  isp?: string
  asn?: string
  proxy?: boolean
  hosting?: boolean
}

export interface NetworkEndpoint {
  ip: string
  domain?: string | null
  cloud_provider?: string | null
  org?: string | null
  country?: string | null
  country_code?: string | null
  city?: string | null
  geo?: EndpointGeo | null
  processes?: string[]
  ports?: number[]
  hit_count?: number
  connection_count?: number
  beacon_score?: number
  score?: number
  max_score?: number
  severity?: string
  reasons?: string[]
  last_seen?: string | number | null
  first_seen?: string | number | null
  bytes_sent?: number
  bytes_recv?: number
}

export interface LanDevice {
  ip: string
  mac?: string | null
  vendor?: string | null
  hostname?: string | null
  severity?: string
  status?: string
  isSelf?: boolean
  is_self?: boolean
  isGateway?: boolean
  is_gateway?: boolean
  last_seen?: string | number | null
  open_ports?: number[]
  source?: string
}

export interface DnsCacheEntry {
  entry: string
  domain?: string
  data?: string
  resolved_ips?: string[]
  ttl?: number
  status?: string | number
  entropy: number
  label_length: number
  risk_score: number
  is_high_entropy: boolean
  reason?: string
}

export interface ListeningPort {
  port: number
  protocol?: string
  address: string
  pid?: number | null
  process_name: string
  exposure: 'ALL_INTERFACES' | 'LOOPBACK' | 'TAILSCALE' | 'LAN' | string
  risk_score?: number
  risk_note?: string
}

export interface AnalyticsBucket {
  name: string
  count: number
}

export interface NetworkThroughputSample {
  ts: string | number
  tx_kbps?: number
  rx_kbps?: number
  bytes_sent?: number
  bytes_recv?: number
}

export interface NetworkAnalytics {
  by_country: AnalyticsBucket[]
  by_provider: AnalyticsBucket[]
  throughput_history: NetworkThroughputSample[]
}

export interface LiveNetworkResponse {
  live_endpoints: NetworkEndpoint[]
  vault_endpoints: NetworkEndpoint[]
  lan_devices: LanDevice[]
  dns_cache: DnsCacheEntry[]
  listening_ports: ListeningPort[]
  analytics: NetworkAnalytics
}

export interface FirewallRuleResult {
  status: string
  ip: string
  action?: string
  powershell_cmd: string
  applied?: boolean
  is_admin?: boolean
  rule_name?: string
  audit_hash?: string
  message?: string
}

export interface CanaryFile {
  path: string
  name: string
  size_bytes: number
  sha256: string
  last_modified: string
}

export interface CanaryTrip {
  id?: string
  ts: string
  event_type: string
  file_path: string
  file_name: string
  is_canary_dir?: boolean
  recent_active_processes?: Array<{
    pid?: number
    name?: string
    cmdline?: string
    read_mbps?: number
    exe?: string
  }>
  audit_hash?: string
  action_taken?: string
}

export interface DeceptionStatus {
  watched_dirs: string[]
  canary_files: CanaryFile[]
  trips: CanaryTrip[]
}

export interface WindowsEventLog {
  id: string
  event_id: number
  source: string
  level: string
  timestamp: string
  message: string
  risk_score: number
  mitre_hint?: string | null
}

export interface SysmonEvent {
  id: string
  record_id?: number | null
  event_id: number
  event_name: string
  timestamp: string
  pid?: number | null
  image?: string
  process_name?: string
  command_line?: string
  parent_pid?: number | null
  parent_image?: string
  parent_name?: string
  hashes?: string
  sha256?: string
  target_filename?: string
  destination_ip?: string
  destination_port?: number | null
  query_name?: string
  user?: string
  risk_score: number
  risk_reasons?: string[]
  mitre_hint?: string | null
}

export interface SysmonEventsResponse {
  active: boolean
  events: SysmonEvent[]
  count: number
}

export interface SecuritySaclEvent {
  id: string
  record_id?: number | null
  event_id: number
  event_name: string
  timestamp: string
  pid?: number | null
  process_name?: string
  object_name?: string
  access_mask?: string
  accesses?: string
  user?: string
  source_ip?: string
  task_name?: string
  message?: string
  risk_score: number
  mitre_hint?: string | null
  details?: Record<string, unknown>
}

export interface SecuritySaclResponse {
  active: boolean
  events: SecuritySaclEvent[]
  count: number
}

export interface AlertingConfig {
  webhook_url: string
  webhook_url_masked?: string
  configured?: boolean
  channel?: string
  enabled: boolean
  notify_on_critical: boolean
  deadman_enabled: boolean
  min_severity?: string
  last_sent_ts?: string | null
  sent_count: number
  last_error?: string | null
}

export interface AlertingConfigUpdate {
  webhook_url: string
  enabled: boolean
  notify_on_critical: boolean
  deadman_enabled: boolean
  min_severity?: string
}

export interface AlertTestResult {
  ok: boolean
  sent?: boolean
  status?: string
  channel?: string
  status_code?: number
  message?: string
  error?: string | null
  timestamp?: string
}

export interface LiveDetection {
  id: string
  ts: string
  type: string
  severity: string
  title: string
  summary: string
  risk_score: number
  action?: string
  pid?: number | null
  process_name?: string | null
  ip?: string | null
  file_path?: string | null
  mitre_hint?: string | null
  audit_hash?: string | null
  subject_id?: string | null
  details?: Record<string, unknown>
  _isNew?: boolean
}

export interface MitreMapping {
  id: string
  name: string
  tactic: string
  evidence: string
}

export interface OaicAssessment {
  likely_notifiable: boolean
  risk_level: string
  rationale: string
  statutory_window?: string
  recommended_regulators?: string[]
}

export interface EnterpriseTranslationRow {
  home_control: string
  enterprise_equivalent: string
  vendor_or_standard: string
  regulatory_alignment: string
}

export interface RealDossier {
  mode: string
  generated_at: string
  generation_ms?: number
  subject_type: SubjectType | string
  subject_id: string
  executive_summary: string
  technical_findings: string[]
  mitre_attack_mapping: MitreMapping[]
  oaic_ndb_assessment: OaicAssessment
  recommended_actions: string[]
  windows_firewall_ps1: string
  sysmon_xml_snippet: string
  generated_tetragon_yaml: string
  generated_sigma_yaml: string
  enterprise_translation: EnterpriseTranslationRow[]
}

export interface RuntimePolicyMatch {
  process_names?: string[]
  cmdline_contains?: string[]
  watched_paths?: string[]
  max_disk_read_mbps?: number
  max_dns_entropy?: number
  remote_ips?: string[]
  exposed_ports?: number[]
  script_external_socket?: boolean
  blocked_processes?: string[]
  max_bytes_out_mb?: number
  [key: string]: unknown
}

export interface RuntimePolicy {
  policy_id: string
  name: string
  description?: string
  enabled: boolean
  action: string
  match: RuntimePolicyMatch
  created_from_prompt?: string | null
  windows_firewall_ps1?: string | null
  tetragon_yaml?: string | null
  sigma_yaml?: string | null
  created_at?: string
  hits?: number
}

export interface PolicyCompileResult {
  policy: RuntimePolicy
  windows_firewall_ps1: string
  tetragon_yaml: string
  sigma_yaml: string
}

export interface AuditVerifyResult {
  valid: boolean
  count: number
  head_hash: string
  checked_at?: string
  broken_at_seq?: number
  error?: string
}

export interface AuditEntry {
  seq: number
  entry_id: string
  ts: string
  event_type: string
  actor: string
  subject_id: string
  summary: string
  payload?: Record<string, unknown>
  prev_hash: string
  entry_hash: string
}

export interface WsEnvelope {
  type:
    | 'metrics_tick'
    | 'live_detection'
    | 'enforcement_executed'
    | 'policy_updated'
    | string
  payload: Record<string, unknown>
}

/* ============================================================================
 * tracebox v1.0 Frontier Engines Types
 * ========================================================================== */

export interface MemoryRegionFinding {
  base_address: string
  size_kb: number
  protect: string
  mem_type: string
  has_pe_header: boolean
  shellcode_indicator?: boolean
  reason?: string
  snippet_hex?: string
}

export interface MemoryScanResult {
  pid: number
  process_name: string
  is_jit_process: boolean
  total_regions: number
  unbacked_exec_regions: number
  unbacked_rwx_regions: number
  reflective_pe_detected: boolean
  risk_score: number
  risk_reasons: string[]
  suspicious_regions: MemoryRegionFinding[]
  scan_ms: number
  error?: string | null
}

export interface MemoryOverview {
  scanned_processes: number
  findings: MemoryScanResult[]
  rwx_violations: number
  reflective_pe_hits: number
  last_scan_ts: string
}

export interface YaraXMatch {
  rule: string
  namespace: string
  meta: Record<string, unknown>
  file_path: string
  severity: string
  mitre: string
  ts?: string
  target?: string
  pid?: number | null
}

export interface YaraXStatus {
  engine: string
  rules_loaded: number
  rule_names: string[]
  total_scans: number
  total_matches: number
  recent_matches: YaraXMatch[]
}

export interface YaraXScanResult {
  target: string
  target_type?: string
  scanned_files: number
  matches: YaraXMatch[]
  scan_ms: number
  error?: string | null
}

export interface ProvenanceNode {
  id: string
  type: 'process' | 'file' | 'canary' | 'dns' | 'domain' | 'endpoint' | 'ip' | 'network' | string
  label: string
  sublabel?: string
  pid?: number | null
  ppid?: number | null
  taints: string[]
  risk_score: number
  rarity_score?: number
  signature_status?: string
  signer?: string | null
  timestamp?: string
  details?: Record<string, unknown>
}

export interface ProvenanceEdge {
  id: string
  source: string
  target: string
  relation: 'SPAWNED' | 'READ_CANARY' | 'WROTE_FILE' | 'QUERIED_DNS' | 'CONNECTED' | string
  rarity_score: number
  taints?: string[]
  timestamp?: string
  severity?: string
  details?: Record<string, unknown>
}

export interface ProvenanceTaintedChain {
  chain_id: string
  root_process: string
  taints: string[]
  hop_count: number
  rarity_score: number
  risk_score: number
  summary: string
  mitre_techniques: string[]
  node_ids: string[]
}

export interface ProvenanceGraphStats {
  total_nodes: number
  total_edges: number
  tainted_nodes: number
  multi_hop_chains: number
}

export interface ProvenanceGraphResponse {
  nodes: ProvenanceNode[]
  edges: ProvenanceEdge[]
  tainted_chains: ProvenanceTaintedChain[]
  stats: ProvenanceGraphStats
}

export interface SigmaRuleSummary {
  id: string
  title: string
  level: string
  logsource: Record<string, unknown>
  mitre: string[]
  hits: number
  enabled: boolean
  description?: string
  status?: string
}

export interface SigmaHit {
  id: string
  rule_id: string
  rule_title: string
  level: string
  mitre: string[]
  ts: string
  source_type?: string
  summary: string
  pid?: number | null
  process_name?: string | null
  event_id?: string | number | null
  details?: Record<string, unknown>
}

export interface SigmaStatus {
  rules_loaded: number
  total_evaluations: number
  total_hits: number
  rules: SigmaRuleSummary[]
  recent_hits: SigmaHit[]
}

export interface SigmaRuleAddResult {
  status: string
  rule: SigmaRuleSummary
}

export interface PersistenceEntry {
  id: string
  category: string
  name: string
  command: string
  location: string
  signer: string
  risk_score: number
  risk_reasons: string[]
  is_new_drift: boolean
  mitre: string
}

export interface HardeningCheck {
  id: string
  name: string
  category: string
  passed: boolean
  detail: string
  remediation: string
}

export interface HardeningPosture {
  score_pct: number
  passed: number
  total: number
  checks: HardeningCheck[]
}

export interface PersistenceResponse {
  scanned_at: string
  total_entries: number
  drift_count: number
  suspicious_count: number
  by_category: Record<string, number>
  entries: PersistenceEntry[]
  hardening: HardeningPosture
}

export interface PersistenceBaselineResult {
  status: string
  locked_entries?: number
  baseline_count?: number
  audit_hash?: string
  message?: string
}

/* ============================================================================
 * tracebox v1.0 Native Rust Desktop & Embedded Mullvad VPN Types
 * ========================================================================== */

export type MullvadObfuscationMode =
  | 'auto'
  | 'off'
  | 'wireguard-port'
  | 'udp2tcp'
  | 'shadowsocks'
  | 'quic'
  | 'lwo'
  | string

export interface MullvadDnsBlocking {
  custom_dns: boolean
  block_ads: boolean
  block_trackers: boolean
  block_malware: boolean
  block_adult_content: boolean
  block_gambling: boolean
  block_social_media: boolean
}

export interface MullvadSplitTunnel {
  enabled: boolean
  excluded_apps: string[]
}

export interface MullvadThreatDefense {
  armed: boolean
  auto_rotate_on_critical: boolean
  auto_lockdown_on_exfil: boolean
  auto_malware_dns_shield: boolean
  triggered_count: number
  last_trigger_ts: string | null
  last_trigger_reason: string | null
}

export interface MullvadActionLogEntry {
  ts: string
  action: string
  source: 'tray' | 'ui' | 'threat_guard' | string
  ok: boolean
  detail: string
}

export interface MullvadStatus {
  installed: boolean
  service_running: boolean
  cli_version: string | null
  state: 'connected' | 'connecting' | 'disconnected' | 'disconnecting' | 'blocked' | 'error' | string
  connected: boolean
  connecting: boolean
  blocked: boolean
  hostname: string | null
  country: string | null
  country_code: string | null
  city: string | null
  exit_ipv4: string | null
  exit_ipv6: string | null
  endpoint_address: string | null
  protocol: string | null
  tunnel_interface: string | null
  latitude: number | null
  longitude: number | null
  entry_hostname: string | null
  entry_city: string | null
  entry_country: string | null
  quantum_resistant: boolean
  daita: boolean
  multihop: boolean
  multihop_entry: string | null
  lockdown_mode: boolean
  auto_connect: boolean
  lan_sharing: boolean
  ipv6: boolean
  obfuscation_mode: MullvadObfuscationMode
  wg_public_key: string | null
  wg_key_created: string | null
  location_constraint: string | null
  dns_blocking: MullvadDnsBlocking
  split_tunnel: MullvadSplitTunnel
  threat_defense: MullvadThreatDefense
  action_log: MullvadActionLogEntry[]
  error: string | null
  updated_at: string
}

export interface MullvadRelayServer {
  hostname: string
  ipv4: string
  provider: string
  ownership: 'owned' | 'rented' | string
}

export interface MullvadRelayCity {
  code: string
  name: string
  relay_count: number
  relays: MullvadRelayServer[]
}

export interface MullvadRelayCountry {
  code: string
  name: string
  cities: MullvadRelayCity[]
}

export interface MullvadRelayListResponse {
  total_countries: number
  total_relays: number
  countries: MullvadRelayCountry[]
}

export interface MullvadCommandResponse {
  ok: boolean
  message: string
  status: MullvadStatus
}

export interface MullvadLocationRequest {
  country: string
  city?: string | null
  hostname?: string | null
}

export interface MullvadSettingsUpdate {
  lockdown_mode?: boolean
  auto_connect?: boolean
  lan_sharing?: boolean
  quantum_resistant?: boolean
  daita?: boolean
  multihop?: boolean
  multihop_entry_country?: string
  ipv6?: boolean
  obfuscation_mode?: MullvadObfuscationMode
}

export interface MullvadDnsUpdate {
  block_ads: boolean
  block_trackers: boolean
  block_malware: boolean
  block_adult_content: boolean
  block_gambling: boolean
  block_social_media: boolean
}

export interface MullvadSplitTunnelRequest {
  action: 'enable' | 'disable' | 'add' | 'remove' | 'clear'
  app_path?: string
}

export interface MullvadThreatDefenseUpdate {
  armed: boolean
  auto_rotate_on_critical: boolean
  auto_lockdown_on_exfil: boolean
  auto_malware_dns_shield: boolean
}

export interface EngineSupervisorStatus {
  status: string
  managed_by_rust: boolean
  engine_pid: number | null
  engine_url: string
  restarts: number
  last_health_ok: boolean
  uptime_secs: number
}

export interface DesktopStatus {
  runtime: 'pure-rust' | 'pure-rust' | 'rust-native' | 'web-dev' | string
  app_version: string
  pid: number | null
  tray_active: boolean
  window_visible: boolean
  autostart_enabled: boolean
  autostart_command: string | null
  engine_supervisor: EngineSupervisorStatus
  embedded_ui: boolean
  rust_uptime_secs: number
}

/* ============================================================================
 * tracebox v1.0 Types (Credential Guard, Allowlist, Toast, Wire DPI)
 * ========================================================================== */

export type AllowlistKind = 'domain' | 'process' | 'signer' | 'ip'

export interface AllowlistEntry {
  value: string
  note: string
  added_at: string
}

export interface AllowlistConfig {
  domains: AllowlistEntry[]
  processes: AllowlistEntry[]
  signers: AllowlistEntry[]
  ips: AllowlistEntry[]
  toast_enabled: boolean
  suppressed_count: number
}

export interface AllowlistMutationRequest {
  kind: AllowlistKind | string
  value: string
  note?: string
}

export interface VaultTarget {
  id: string
  name: string
  category: 'browser' | 'ssh' | 'cloud' | 'docker' | 'crypto' | string
  path: string
  exists: boolean
  watched: boolean
  sacl_armed: boolean
  trusted_owners: string[]
  access_alerts: number
}

export interface CredentialVaultAlert {
  id: string
  ts: string
  vault_name: string
  vault_category: string
  file_path: string
  source: 'sacl_4663' | 'notify_watcher' | string
  pid: number | null
  process_name: string
  signature_status: string
  auto_suspended: boolean
  action_detail: string
  risk_score: number
  mitre: string
}

export interface CredentialVaultStatus {
  enabled: boolean
  auto_suspend_unauthorized: boolean
  discovered_vaults: number
  watched_vaults: number
  sacl_armed_vaults: number
  total_alerts: number
  total_auto_suspended: number
  vaults: VaultTarget[]
  recent_alerts: CredentialVaultAlert[]
}

export interface CredentialVaultConfigUpdate {
  enabled?: boolean
  auto_suspend_unauthorized?: boolean
}

export interface WireDpiFlow {
  protocol: string
  remote_ip: string
  remote_port: number
  local_port: number
  direction: string
  sni: string | null
  ja4: string | null
  ja4_threat: string | null
  detail: string
  cleartext_http: boolean
  beacon_score: number
  tx_bytes: number
  rx_bytes: number
  packet_count: number
  last_seen: string
}

export interface WireDpiEvent {
  ts: string
  protocol: string
  direction: string
  remote_ip: string
  remote_port: number
  bytes: number
  detail: string
  ja4: string | null
  threat_flag: string | null
}

export interface WireDpiSnapshot {
  capture_mode: 'RawPacketActive' | 'SocketFallbackNeedsAdmin' | 'Unavailable' | string
  local_ip: string
  total_packets: number
  tx_bps: number
  rx_bps: number
  tls_sni_count: number
  ja4_count: number
  ja4_threat_hits: number
  wire_dns_count: number
  flows: WireDpiFlow[]
  recent_events: WireDpiEvent[]
}
