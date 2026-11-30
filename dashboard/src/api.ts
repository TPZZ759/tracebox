import type {
  AlertingConfig,
  AlertingConfigUpdate,
  AlertTestResult,
  AllowlistConfig,
  AllowlistEntry,
  AllowlistMutationRequest,
  AuditEntry,
  AuditVerifyResult,
  CanaryFile,
  CanaryTrip,
  CredentialVaultAlert,
  CredentialVaultConfigUpdate,
  CredentialVaultStatus,
  DeceptionStatus,
  DesktopStatus,
  DnsCacheEntry,
  EngineSupervisorStatus,
  FirewallRuleResult,
  FrontierStatus,
  HardeningCheck,
  KernelPosture,
  LanDevice,
  ListeningPort,
  LiveDetection,
  LiveMetrics,
  LiveNetworkResponse,
  LiveOverviewResponse,
  LiveProcess,
  MemoryOverview,
  MemoryRegionFinding,
  MemoryScanResult,
  MullvadActionLogEntry,
  MullvadCommandResponse,
  MullvadDnsBlocking,
  MullvadDnsUpdate,
  MullvadLocationRequest,
  MullvadRelayCity,
  MullvadRelayCountry,
  MullvadRelayListResponse,
  MullvadRelayServer,
  MullvadSettingsUpdate,
  MullvadSplitTunnel,
  MullvadSplitTunnelRequest,
  MullvadStatus,
  MullvadThreatDefense,
  MullvadThreatDefenseUpdate,
  NetworkEndpoint,
  PersistenceBaselineResult,
  PersistenceEntry,
  PersistenceResponse,
  PolicyCompileResult,
  ProbeResult,
  ProcessControlResult,
  ProvenanceEdge,
  ProvenanceGraphResponse,
  ProvenanceNode,
  ProvenanceTaintedChain,
  RealDossier,
  RuntimePolicy,
  SecuritySaclEvent,
  SecuritySaclResponse,
  SigmaHit,
  SigmaRuleAddResult,
  SigmaRuleSummary,
  SigmaStatus,
  SubjectType,
  SysmonEvent,
  SysmonEventsResponse,
  TimeseriesPoint,
  TopologyGraph,
  VaultTarget,
  WindowsEventLog,
  WireDpiEvent,
  WireDpiFlow,
  WireDpiSnapshot,
  YaraXMatch,
  YaraXScanResult,
  YaraXStatus,
} from './types'

const TRACEBOX_BASE = '/api/tracebox'

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  })
  const text = await res.text()
  let parsed: unknown = null
  try {
    parsed = text ? JSON.parse(text) : null
  } catch {
    parsed = text
  }
  if (!res.ok) {
    const detail =
      parsed && typeof parsed === 'object' && 'detail' in parsed
        ? String((parsed as Record<string, unknown>).detail)
        : parsed && typeof parsed === 'object' && 'error' in parsed
          ? String((parsed as Record<string, unknown>).error)
          : text || `HTTP ${res.status}`
    throw new Error(detail)
  }
  return parsed as T
}

function asNum(v: unknown, fallback = 0): number {
  const n = Number(v)
  return Number.isFinite(n) ? n : fallback
}

function asStr(v: unknown, fallback = ''): string {
  if (v === null || v === undefined) return fallback
  return String(v)
}

export function normalizeTimeseriesPoint(raw: Record<string, unknown>): TimeseriesPoint {
  const netTxKbps =
    raw.net_tx_kbps != null ? asNum(raw.net_tx_kbps) : asNum(raw.net_tx_bps) / 1024
  const netRxKbps =
    raw.net_rx_kbps != null ? asNum(raw.net_rx_kbps) : asNum(raw.net_rx_bps) / 1024
  const diskReadMbps =
    raw.disk_read_mbps != null
      ? asNum(raw.disk_read_mbps)
      : asNum(raw.disk_read_bps) / (1024 * 1024)
  const diskWriteMbps =
    raw.disk_write_mbps != null
      ? asNum(raw.disk_write_mbps)
      : asNum(raw.disk_write_bps) / (1024 * 1024)

  return {
    ts: asStr(raw.ts ?? raw.timestamp, new Date().toISOString()),
    net_tx_kbps: Math.max(0, netTxKbps),
    net_rx_kbps: Math.max(0, netRxKbps),
    disk_read_mbps: Math.max(0, diskReadMbps),
    disk_write_mbps: Math.max(0, diskWriteMbps),
    active_sockets: asNum(raw.active_sockets),
    anomaly_score: asNum(raw.anomaly_score),
  }
}

export function normalizeFrontierStatus(raw?: Record<string, unknown> | null): FrontierStatus {
  const src = raw && typeof raw === 'object' ? raw : {}
  return {
    yarax_rules: asNum(src.yarax_rules),
    yarax_matches: asNum(src.yarax_matches),
    sigma_rules: asNum(src.sigma_rules),
    sigma_hits: asNum(src.sigma_hits),
    memory_rwx_alerts: asNum(src.memory_rwx_alerts),
    provenance_tainted_chains: asNum(src.provenance_tainted_chains),
    persistence_entries: asNum(src.persistence_entries),
    persistence_drift: asNum(src.persistence_drift),
    hardening_score_pct: asNum(src.hardening_score_pct),
  }
}

export function normalizeKernelPosture(
  raw?: Record<string, unknown> | null,
  hostRaw?: Record<string, unknown> | null,
): KernelPosture {
  const src = raw && typeof raw === 'object' ? raw : {}
  const hostCapture = hostRaw?.netpulse_capture_mode ? String(hostRaw.netpulse_capture_mode) : ''
  return {
    sysmon_active: Boolean(src.sysmon_active),
    sysmon_events_count: asNum(src.sysmon_events_count),
    sacl_4663_active: Boolean(src.sacl_4663_active),
    sec_tail_active: Boolean(src.sec_tail_active),
    netpulse_raw_packet:
      src.netpulse_raw_packet != null
        ? Boolean(src.netpulse_raw_packet)
        : hostCapture.toLowerCase().includes('rawpacket'),
    crowdsec_active: Boolean(src.crowdsec_active),
    crowdsec_bouncer_active: Boolean(src.crowdsec_bouncer_active),
    rdp_hardened: Boolean(src.rdp_hardened),
    alerting_configured: Boolean(src.alerting_configured),
    unsigned_process_count: asNum(src.unsigned_process_count),
  }
}

export function normalizeMetrics(raw: Record<string, unknown>): LiveMetrics {
  return {
    net_tx_bps: asNum(raw.net_tx_bps),
    net_rx_bps: asNum(raw.net_rx_bps),
    disk_read_bps: asNum(raw.disk_read_bps),
    disk_write_bps: asNum(raw.disk_write_bps),
    total_processes: asNum(raw.total_processes),
    networked_processes: asNum(raw.networked_processes),
    active_sockets: asNum(raw.active_sockets),
    external_endpoints_live: asNum(raw.external_endpoints_live),
    external_endpoints_vault: asNum(raw.external_endpoints_vault),
    lan_devices: asNum(raw.lan_devices),
    dns_cache_count: asNum(raw.dns_cache_count),
    dns_high_entropy_count: asNum(raw.dns_high_entropy_count),
    exposed_ports_count: asNum(raw.exposed_ports_count),
    canary_files_armed: asNum(raw.canary_files_armed),
    canary_trips: asNum(raw.canary_trips),
    active_detections: asNum(raw.active_detections),
    enforced_actions: asNum(raw.enforced_actions),
    avg_enforcer_ms: asNum(raw.avg_enforcer_ms, 0.4),
    audit_chain_valid: raw.audit_chain_valid !== false,
    audit_chain_length: asNum(raw.audit_chain_length),
  }
}

export function normalizeDetection(raw: Record<string, unknown>): LiveDetection {
  const details =
    raw.details && typeof raw.details === 'object'
      ? (raw.details as Record<string, unknown>)
      : {}
  const title = asStr(
    raw.title ?? raw.summary ?? raw.message ?? raw.type ?? 'Live Host Detection',
  )
  const summary = asStr(
    raw.summary ?? raw.message ?? raw.description ?? raw.title ?? '',
  )
  const id = asStr(
    raw.id ?? raw.detection_id ?? raw.event_id,
    `det_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
  )
  return {
    id,
    ts: asStr(raw.ts ?? raw.timestamp ?? raw.created_at, new Date().toISOString()),
    type: asStr(raw.type ?? raw.sensor ?? raw.category, 'detection'),
    severity: asStr(raw.severity ?? raw.level, 'MEDIUM').toUpperCase(),
    title,
    summary,
    risk_score: asNum(raw.risk_score ?? raw.score),
    action: raw.action ? asStr(raw.action) : raw.decision ? asStr(raw.decision) : undefined,
    pid: raw.pid != null ? asNum(raw.pid) : details.pid != null ? asNum(details.pid) : null,
    process_name: raw.process_name
      ? asStr(raw.process_name)
      : details.process_name
        ? asStr(details.process_name)
        : null,
    ip: raw.ip ? asStr(raw.ip) : details.ip ? asStr(details.ip) : null,
    file_path: raw.file_path
      ? asStr(raw.file_path)
      : details.file_path
        ? asStr(details.file_path)
        : null,
    mitre_hint: raw.mitre_hint ? asStr(raw.mitre_hint) : null,
    audit_hash: raw.audit_hash ? asStr(raw.audit_hash) : null,
    subject_id: raw.subject_id ? asStr(raw.subject_id) : null,
    details,
  }
}

function normalizeProcess(raw: Record<string, unknown>): LiveProcess {
  return {
    pid: asNum(raw.pid),
    ppid: asNum(raw.ppid),
    parent_name: asStr(raw.parent_name, '—'),
    name: asStr(raw.name, 'unknown'),
    exe: asStr(raw.exe, ''),
    cmdline: asStr(raw.cmdline, ''),
    username: asStr(raw.username, ''),
    status: asStr(raw.status, 'running'),
    cpu_percent: asNum(raw.cpu_percent),
    memory_mb: asNum(raw.memory_mb),
    read_mbps: asNum(raw.read_mbps),
    write_mbps: asNum(raw.write_mbps),
    total_read_mb: asNum(raw.total_read_mb),
    total_write_mb: asNum(raw.total_write_mb),
    socket_count: asNum(raw.socket_count),
    external_socket_count: asNum(raw.external_socket_count),
    remote_ips: Array.isArray(raw.remote_ips) ? raw.remote_ips.map(String) : [],
    risk_score: asNum(raw.risk_score),
    risk_reasons: Array.isArray(raw.risk_reasons) ? raw.risk_reasons.map(String) : [],
    is_protected: Boolean(raw.is_protected),
    is_script_interpreter: Boolean(raw.is_script_interpreter),
    create_time: (raw.create_time as number | string | null) ?? null,
    signature_status: raw.signature_status ? asStr(raw.signature_status) : undefined,
    signer: raw.signer != null ? asStr(raw.signer) : null,
    sha256: raw.sha256 != null ? asStr(raw.sha256) : null,
    malwarebazaar_status: raw.malwarebazaar_status ? asStr(raw.malwarebazaar_status) : undefined,
    malwarebazaar_family: raw.malwarebazaar_family != null ? asStr(raw.malwarebazaar_family) : null,
  }
}

function normalizeEndpoint(raw: Record<string, unknown>): NetworkEndpoint {
  const geo =
    raw.geo && typeof raw.geo === 'object' ? (raw.geo as Record<string, unknown>) : null
  return {
    ip: asStr(raw.ip ?? raw.remote_ip),
    domain: raw.domain ? asStr(raw.domain) : raw.hostname ? asStr(raw.hostname) : null,
    cloud_provider: raw.cloud_provider ? asStr(raw.cloud_provider) : null,
    org: raw.org ? asStr(raw.org) : geo?.org ? asStr(geo.org) : null,
    country: raw.country ? asStr(raw.country) : geo?.country ? asStr(geo.country) : null,
    country_code: raw.country_code
      ? asStr(raw.country_code)
      : geo?.countryCode
        ? asStr(geo.countryCode)
        : null,
    city: raw.city ? asStr(raw.city) : geo?.city ? asStr(geo.city) : null,
    geo: geo
      ? {
          country: geo.country ? asStr(geo.country) : undefined,
          countryCode: geo.countryCode
            ? asStr(geo.countryCode)
            : geo.country_code
              ? asStr(geo.country_code)
              : undefined,
          city: geo.city ? asStr(geo.city) : undefined,
          org: geo.org ? asStr(geo.org) : undefined,
          isp: geo.isp ? asStr(geo.isp) : undefined,
          asn: geo.asn ? asStr(geo.asn) : undefined,
          proxy: Boolean(geo.proxy),
          hosting: Boolean(geo.hosting),
        }
      : null,
    processes: Array.isArray(raw.processes)
      ? raw.processes.map(String)
      : raw.process_name
        ? [asStr(raw.process_name)]
        : [],
    ports: Array.isArray(raw.ports)
      ? raw.ports.map((p) => asNum(p)).filter((p) => p > 0)
      : raw.port
        ? [asNum(raw.port)]
        : [],
    hit_count: asNum(raw.hit_count ?? raw.hits ?? raw.connection_count),
    connection_count: asNum(raw.connection_count ?? raw.hit_count),
    beacon_score: asNum(raw.beacon_score ?? raw.max_beacon_score ?? raw.rita_score),
    score: asNum(raw.score ?? raw.max_score ?? raw.risk_score),
    max_score: asNum(raw.max_score ?? raw.score ?? raw.risk_score),
    severity: asStr(raw.severity, 'normal'),
    reasons: Array.isArray(raw.reasons) ? raw.reasons.map(String) : [],
    last_seen:
      (raw.last_seen_iso as string | null) ||
      ((raw.last_seen as string | number | null) ?? null),
    first_seen:
      (raw.first_seen_iso as string | null) ||
      ((raw.first_seen as string | number | null) ?? null),
    bytes_sent:
      raw.bytes_sent != null
        ? asNum(raw.bytes_sent)
        : raw.total_tx_bytes != null
          ? asNum(raw.total_tx_bytes)
          : undefined,
    bytes_recv:
      raw.bytes_recv != null
        ? asNum(raw.bytes_recv)
        : raw.total_rx_bytes != null
          ? asNum(raw.total_rx_bytes)
          : undefined,
  }
}

function normalizeDnsEntry(raw: Record<string, unknown>): DnsCacheEntry {
  const entry = asStr(raw.entry ?? raw.domain ?? raw.name)
  const entropy = asNum(raw.entropy ?? raw.shannon_entropy)
  const labelLen = asNum(
    raw.label_length ?? raw.max_label_len ?? raw.max_label_length ?? entry.split('.')[0]?.length ?? 0,
  )
  const riskScore = asNum(raw.risk_score ?? raw.score)
  const isHigh =
    raw.is_high_entropy != null
      ? Boolean(raw.is_high_entropy)
      : Boolean(raw.suspicious) || entropy >= 3.8 || riskScore >= 50
  const resolved = Array.isArray(raw.resolved_ips)
    ? raw.resolved_ips.map(String)
    : Array.isArray(raw.records)
      ? raw.records.map(String)
      : raw.data
        ? [asStr(raw.data)]
        : []

  return {
    entry,
    domain: entry,
    data: raw.data ? asStr(raw.data) : resolved.join(', '),
    resolved_ips: resolved,
    ttl: raw.ttl != null ? asNum(raw.ttl) : raw.TimeToLive != null ? asNum(raw.TimeToLive) : undefined,
    status: (raw.status as string | number | undefined) ?? undefined,
    entropy,
    label_length: labelLen,
    risk_score: riskScore,
    is_high_entropy: isHigh,
    reason: raw.flag_reason ? asStr(raw.flag_reason) : raw.reason ? asStr(raw.reason) : undefined,
  }
}

function normalizeListeningPort(raw: Record<string, unknown>): ListeningPort {
  return {
    port: asNum(raw.port),
    protocol: asStr(raw.protocol, 'TCP'),
    address: asStr(raw.address ?? raw.ip ?? raw.local_address, '0.0.0.0'),
    pid: raw.pid != null ? asNum(raw.pid) : null,
    process_name: asStr(raw.process_name ?? raw.process, 'System'),
    exposure: asStr(raw.exposure, 'LOOPBACK'),
    risk_score: raw.risk_score != null ? asNum(raw.risk_score) : undefined,
    risk_note: raw.risk_note ? asStr(raw.risk_note) : '',
  }
}

function normalizePolicy(raw: Record<string, unknown>): RuntimePolicy {
  return {
    policy_id: asStr(raw.policy_id ?? raw.id, `pol_${Math.random().toString(36).slice(2, 8)}`),
    name: asStr(raw.name, 'Runtime Policy'),
    description: raw.description ? asStr(raw.description) : undefined,
    enabled: raw.enabled !== false,
    action: asStr(raw.action, 'ALERT_CRITICAL'),
    match:
      raw.match && typeof raw.match === 'object'
        ? (raw.match as RuntimePolicy['match'])
        : {},
    created_from_prompt: raw.created_from_prompt ? asStr(raw.created_from_prompt) : null,
    windows_firewall_ps1: raw.windows_firewall_ps1 ? asStr(raw.windows_firewall_ps1) : null,
    tetragon_yaml: raw.tetragon_yaml ? asStr(raw.tetragon_yaml) : null,
    sigma_yaml: raw.sigma_yaml ? asStr(raw.sigma_yaml) : null,
    created_at: raw.created_at ? asStr(raw.created_at) : undefined,
    hits: raw.hits != null ? asNum(raw.hits) : undefined,
  }
}

function extractSha256FromHashes(hashes?: string): string {
  if (!hashes) return ''
  const m = hashes.match(/SHA256=([0-9A-Fa-f]{64})/)
  return m ? m[1] : ''
}

function basenameWin(pathStr?: string): string {
  if (!pathStr) return ''
  const parts = pathStr.split(/[\\/]/)
  return parts[parts.length - 1] || pathStr
}

function defaultSysmonEventName(eventId: number): string {
  switch (eventId) {
    case 1:
      return 'ProcessCreate'
    case 3:
      return 'NetworkConnect'
    case 11:
      return 'FileCreate'
    case 22:
      return 'DnsQuery'
    default:
      return `Sysmon-${eventId}`
  }
}

function normalizeSysmonEvent(raw: Record<string, unknown>, idx = 0): SysmonEvent {
  const eventId = asNum(raw.event_id ?? raw.EventId)
  const image = asStr(raw.image ?? raw.Image, '')
  const parentImage = asStr(raw.parent_image ?? raw.ParentImage, '')
  const hashes = asStr(raw.hashes ?? raw.Hashes, '')
  const sha256 = asStr(raw.sha256, '') || extractSha256FromHashes(hashes)
  const recordId = raw.record_id != null ? asNum(raw.record_id) : null
  const pid = raw.pid != null ? asNum(raw.pid) : raw.process_id != null ? asNum(raw.process_id) : null
  const parentPid =
    raw.parent_pid != null
      ? asNum(raw.parent_pid)
      : raw.ppid != null
        ? asNum(raw.ppid)
        : null
  const destPort =
    raw.destination_port != null && raw.destination_port !== ''
      ? asNum(raw.destination_port)
      : null

  return {
    id: asStr(raw.id, `sysmon_${eventId}_${recordId ?? idx}_${asStr(raw.timestamp ?? raw.ts, '')}`),
    record_id: recordId,
    event_id: eventId,
    event_name: asStr(raw.event_name, defaultSysmonEventName(eventId)),
    timestamp: asStr(raw.timestamp ?? raw.ts, ''),
    pid,
    image,
    process_name: asStr(raw.process_name, basenameWin(image)),
    command_line: asStr(raw.command_line ?? raw.cmdline, ''),
    parent_pid: parentPid,
    parent_image: parentImage,
    parent_name: asStr(raw.parent_name, basenameWin(parentImage)),
    hashes,
    sha256,
    target_filename: asStr(raw.target_filename ?? raw.TargetFilename, ''),
    destination_ip: asStr(raw.destination_ip ?? raw.DestinationIp, ''),
    destination_port: destPort,
    query_name: asStr(raw.query_name ?? raw.QueryName, ''),
    user: asStr(raw.user ?? raw.User, ''),
    risk_score: asNum(raw.risk_score),
    risk_reasons: Array.isArray(raw.risk_reasons) ? raw.risk_reasons.map(String) : [],
    mitre_hint: raw.mitre_hint ? asStr(raw.mitre_hint) : null,
  }
}

function defaultSaclEventName(eventId: number): string {
  switch (eventId) {
    case 4663:
      return 'Canary Object Access (SACL)'
    case 4625:
      return 'Failed Logon'
    case 4698:
      return 'Scheduled Task Created'
    case 4720:
      return 'User Account Created'
    case 4732:
      return 'Local Group Member Added'
    default:
      return `Security-${eventId}`
  }
}

function parseMaybeHexPid(v: unknown): number | null {
  if (v === null || v === undefined || v === '') return null
  if (typeof v === 'number') return Number.isFinite(v) ? v : null
  const s = String(v).trim()
  if (!s) return null
  const parsed = s.toLowerCase().startsWith('0x') ? Number.parseInt(s, 16) : Number(s)
  return Number.isFinite(parsed) ? parsed : null
}

const ACCESS_TOKEN_LABELS: Record<string, string> = {
  '%%1537': 'DELETE',
  '%%1538': 'READ_CONTROL',
  '%%1539': 'WRITE_DAC',
  '%%1540': 'WRITE_OWNER',
  '%%1541': 'SYNCHRONIZE',
  '%%1542': 'ACCESS_SYS_SEC',
  '%%4416': 'ReadData',
  '%%4417': 'WriteData',
  '%%4418': 'AppendData',
  '%%4419': 'ReadEA',
  '%%4420': 'WriteEA',
  '%%4421': 'Execute/Traverse',
  '%%4422': 'DeleteChild',
  '%%4423': 'ReadAttributes',
  '%%4424': 'WriteAttributes',
}

function humanizeAccessTokens(raw: string): string {
  if (!raw) return ''
  return raw
    .replace(/%%\d+/g, (tok) => ACCESS_TOKEN_LABELS[tok] ?? tok)
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
}

function normalizeSecuritySaclEvent(raw: Record<string, unknown>, idx = 0): SecuritySaclEvent {
  const eventId = asNum(raw.event_id ?? raw.EventId ?? raw.Id)
  const recordId = raw.record_id != null ? asNum(raw.record_id) : null
  const pid = parseMaybeHexPid(raw.pid ?? raw.process_id ?? raw.ProcessId)
  const processName = asStr(raw.process_name ?? raw.image ?? raw.ProcessName ?? raw.caller_process, '')
  const objectName = asStr(
    raw.object_name ?? raw.object_path ?? raw.ObjectName ?? raw.target_filename ?? raw.file_path,
    '',
  )
  const accessMask = humanizeAccessTokens(asStr(raw.access_mask ?? raw.AccessMask, ''))
  const accesses = humanizeAccessTokens(asStr(raw.accesses ?? raw.AccessList ?? raw.access_list, ''))
  const user = asStr(
    raw.user ?? raw.subject_user ?? raw.SubjectUserName ?? raw.account_name ?? raw.target_user,
    '',
  )
  const sourceIp = asStr(raw.source_ip ?? raw.ip_address ?? raw.IpAddress, '')
  const taskName = asStr(raw.task_name ?? raw.TaskName, '')
  const message = humanizeAccessTokens(asStr(raw.message ?? raw.summary, ''))
  const details =
    raw.details && typeof raw.details === 'object' ? (raw.details as Record<string, unknown>) : undefined

  return {
    id: asStr(raw.id, `sacl_${eventId}_${recordId ?? idx}_${asStr(raw.timestamp ?? raw.ts, '')}`),
    record_id: recordId,
    event_id: eventId,
    event_name: asStr(raw.event_name, defaultSaclEventName(eventId)),
    timestamp: asStr(raw.timestamp ?? raw.ts ?? raw.TimeCreated, ''),
    pid,
    process_name: processName,
    object_name: objectName,
    access_mask: accessMask,
    accesses,
    user,
    source_ip: sourceIp,
    task_name: taskName,
    message,
    risk_score: asNum(raw.risk_score),
    mitre_hint: raw.mitre_hint ? asStr(raw.mitre_hint) : null,
    details,
  }
}

function normalizeAlertingConfig(raw: Record<string, unknown>): AlertingConfig {
  const src =
    raw.config && typeof raw.config === 'object'
      ? (raw.config as Record<string, unknown>)
      : raw
  const webhookUrl = asStr(src.webhook_url, '')
  const masked = src.webhook_url_masked ? asStr(src.webhook_url_masked) : undefined
  const rawChannel = src.channel ? asStr(src.channel) : src.provider ? asStr(src.provider) : ''
  return {
    webhook_url: webhookUrl,
    webhook_url_masked: masked,
    configured:
      src.configured != null ? Boolean(src.configured) : Boolean(webhookUrl || masked),
    channel: rawChannel && rawChannel.toLowerCase() !== 'none' ? rawChannel : undefined,
    enabled: Boolean(src.enabled),
    notify_on_critical: src.notify_on_critical !== false,
    deadman_enabled: src.deadman_enabled !== false,
    min_severity: src.min_severity ? asStr(src.min_severity) : 'CRITICAL',
    last_sent_ts: src.last_sent_ts ? asStr(src.last_sent_ts) : null,
    sent_count: asNum(src.sent_count),
    last_error: src.last_error ? asStr(src.last_error) : null,
  }
}

export const traceboxApi = {
  async getOverview(): Promise<LiveOverviewResponse> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/live/overview`)
    const hostRaw = (raw.host ?? {}) as Record<string, unknown>
    const metricsRaw = (raw.metrics ?? {}) as Record<string, unknown>
    const postureRaw = (raw.kernel_posture ?? {}) as Record<string, unknown>
    const frontierRaw = (raw.frontier_status ?? {}) as Record<string, unknown>
    const tsRaw = Array.isArray(raw.timeseries) ? raw.timeseries : []

    return {
      host: {
        hostname: asStr(hostRaw.hostname, 'LOCAL-HOST'),
        os: asStr(hostRaw.os, 'Windows 11'),
        local_ip: asStr(hostRaw.local_ip, '127.0.0.1'),
        subnet: asStr(hostRaw.subnet, '192.168.0.0/16'),
        tailscale_ip: hostRaw.tailscale_ip ? asStr(hostRaw.tailscale_ip) : null,
        asn: hostRaw.asn ? asStr(hostRaw.asn) : null,
        city: hostRaw.city ? asStr(hostRaw.city) : null,
        is_admin: Boolean(hostRaw.is_admin),
        netpulse_connected: Boolean(hostRaw.netpulse_connected),
        netpulse_capture_mode: hostRaw.netpulse_capture_mode
          ? asStr(hostRaw.netpulse_capture_mode)
          : null,
      },
      metrics: normalizeMetrics(metricsRaw),
      timeseries: tsRaw.map((p) => normalizeTimeseriesPoint(p as Record<string, unknown>)),
      kernel_posture: normalizeKernelPosture(postureRaw, hostRaw),
      frontier_status: normalizeFrontierStatus(frontierRaw),
    }
  },

  async getTopology(): Promise<TopologyGraph> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/live/topology`)
    const nodes = Array.isArray(raw.nodes) ? raw.nodes : []
    const edges = Array.isArray(raw.edges) ? raw.edges : []
    return {
      nodes: nodes.map((n) => {
        const obj = n as Record<string, unknown>
        return {
          id: asStr(obj.id),
          stage: asNum(obj.stage, 0),
          type: asStr(obj.type, 'process'),
          label: asStr(obj.label, 'unknown'),
          sublabel: obj.sublabel ? asStr(obj.sublabel) : undefined,
          risk: obj.risk != null ? asNum(obj.risk) : undefined,
          status: obj.status ? asStr(obj.status) : undefined,
          details:
            obj.details && typeof obj.details === 'object'
              ? (obj.details as Record<string, unknown>)
              : {},
        }
      }),
      edges: edges.map((e) => {
        const obj = e as Record<string, unknown>
        return {
          id: obj.id ? asStr(obj.id) : undefined,
          source: asStr(obj.source),
          target: asStr(obj.target),
          label: obj.label ? asStr(obj.label) : undefined,
          severity: obj.severity ? asStr(obj.severity) : 'normal',
        }
      }),
    }
  },

  async getProcesses(params?: {
    search?: string
    only_networked?: boolean
    only_suspicious?: boolean
    only_unsigned?: boolean
  }): Promise<{ processes: LiveProcess[]; total: number }> {
    const qs = new URLSearchParams()
    if (params?.search) qs.set('search', params.search)
    if (params?.only_networked) qs.set('only_networked', 'true')
    if (params?.only_suspicious) qs.set('only_suspicious', 'true')
    if (params?.only_unsigned) qs.set('only_unsigned', 'true')
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/live/processes${suffix}`)
    const list = Array.isArray(raw)
      ? raw
      : Array.isArray(raw.processes)
        ? raw.processes
        : []
    return {
      processes: list.map((p) => normalizeProcess(p as Record<string, unknown>)),
      total: Array.isArray(raw) ? raw.length : asNum(raw.total, list.length),
    }
  },

  async suspendProcess(pid: number, reason = 'Analyst manual containment'): Promise<ProcessControlResult> {
    return fetchJson<ProcessControlResult>(`${TRACEBOX_BASE}/runtime/process/${pid}/suspend`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    })
  },

  async resumeProcess(pid: number, reason = 'Analyst manual release'): Promise<ProcessControlResult> {
    return fetchJson<ProcessControlResult>(`${TRACEBOX_BASE}/runtime/process/${pid}/resume`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    })
  },

  async killProcess(pid: number, reason = 'Analyst manual termination'): Promise<ProcessControlResult> {
    return fetchJson<ProcessControlResult>(`${TRACEBOX_BASE}/runtime/process/${pid}/kill`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    })
  },

  async runCanaryTouchProbe(): Promise<ProbeResult> {
    return fetchJson<ProbeResult>(`${TRACEBOX_BASE}/runtime/probe/canary-touch`, {
      method: 'POST',
      body: JSON.stringify({}),
    })
  },

  async runUnauthorizedExecProbe(): Promise<ProbeResult> {
    return fetchJson<ProbeResult>(`${TRACEBOX_BASE}/runtime/probe/unauthorized-exec`, {
      method: 'POST',
      body: JSON.stringify({}),
    })
  },

  async getNetwork(params?: {
    search?: string
    anomalies_only?: boolean
  }): Promise<LiveNetworkResponse> {
    const qs = new URLSearchParams()
    if (params?.search) qs.set('search', params.search)
    if (params?.anomalies_only) qs.set('anomalies_only', 'true')
    const suffix = qs.toString() ? `?${qs.toString()}` : ''
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/live/network${suffix}`)

    const analyticsRaw = (raw.analytics ?? {}) as Record<string, unknown>
    return {
      live_endpoints: (Array.isArray(raw.live_endpoints) ? raw.live_endpoints : []).map((e) =>
        normalizeEndpoint(e as Record<string, unknown>),
      ),
      vault_endpoints: (Array.isArray(raw.vault_endpoints) ? raw.vault_endpoints : []).map((e) =>
        normalizeEndpoint(e as Record<string, unknown>),
      ),
      lan_devices: (Array.isArray(raw.lan_devices) ? raw.lan_devices : []).map(
        (d) => d as LanDevice,
      ),
      dns_cache: (Array.isArray(raw.dns_cache) ? raw.dns_cache : []).map((d) =>
        normalizeDnsEntry(d as Record<string, unknown>),
      ),
      listening_ports: (Array.isArray(raw.listening_ports) ? raw.listening_ports : []).map((p) =>
        normalizeListeningPort(p as Record<string, unknown>),
      ),
      analytics: {
        by_country: Array.isArray(analyticsRaw.by_country)
          ? analyticsRaw.by_country.map((b) => {
              const obj = b as Record<string, unknown>
              return { name: asStr(obj.name ?? obj.country, 'Unknown'), count: asNum(obj.count) }
            })
          : [],
        by_provider: Array.isArray(analyticsRaw.by_provider)
          ? analyticsRaw.by_provider.map((b) => {
              const obj = b as Record<string, unknown>
              return { name: asStr(obj.name ?? obj.provider, 'Unknown'), count: asNum(obj.count) }
            })
          : [],
        throughput_history: Array.isArray(analyticsRaw.throughput_history)
          ? (analyticsRaw.throughput_history as LiveNetworkResponse['analytics']['throughput_history'])
          : [],
      },
    }
  },

  async requestFirewallRule(
    ip: string,
    action: 'block' | 'generate_cmd' = 'block',
  ): Promise<FirewallRuleResult> {
    return fetchJson<FirewallRuleResult>(`${TRACEBOX_BASE}/live/network/firewall-rule`, {
      method: 'POST',
      body: JSON.stringify({ ip, action }),
    })
  },

  async getDeception(): Promise<DeceptionStatus> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/live/deception`)
    return {
      watched_dirs: Array.isArray(raw.watched_dirs) ? raw.watched_dirs.map(String) : [],
      canary_files: Array.isArray(raw.canary_files) ? (raw.canary_files as CanaryFile[]) : [],
      trips: Array.isArray(raw.trips) ? (raw.trips as CanaryTrip[]) : [],
    }
  },

  async addWatchDir(path: string): Promise<Record<string, unknown>> {
    return fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/live/deception/watch-dir`, {
      method: 'POST',
      body: JSON.stringify({ path }),
    })
  },

  async getEventLogs(source = 'all', limit = 80): Promise<WindowsEventLog[]> {
    const qs = new URLSearchParams({ source, limit: String(limit) })
    const raw = await fetchJson<unknown>(`${TRACEBOX_BASE}/live/eventlogs?${qs.toString()}`)
    const list = Array.isArray(raw)
      ? raw
      : raw && typeof raw === 'object' && Array.isArray((raw as Record<string, unknown>).events)
        ? ((raw as Record<string, unknown>).events as unknown[])
        : raw && typeof raw === 'object' && Array.isArray((raw as Record<string, unknown>).logs)
          ? ((raw as Record<string, unknown>).logs as unknown[])
          : []
    return list.map((item) => {
      const obj = item as Record<string, unknown>
      return {
        id: asStr(obj.id ?? `${obj.source}_${obj.event_id}_${obj.timestamp}`),
        event_id: asNum(obj.event_id),
        source: asStr(obj.source, 'System'),
        level: asStr(obj.level, 'Information'),
        timestamp: asStr(obj.timestamp ?? obj.ts, ''),
        message: asStr(obj.message, ''),
        risk_score: asNum(obj.risk_score),
        mitre_hint: obj.mitre_hint ? asStr(obj.mitre_hint) : null,
      }
    })
  },

  async getDetections(limit = 80): Promise<LiveDetection[]> {
    const raw = await fetchJson<unknown>(`${TRACEBOX_BASE}/live/detections?limit=${limit}`)
    const list = Array.isArray(raw)
      ? raw
      : raw && typeof raw === 'object' && Array.isArray((raw as Record<string, unknown>).detections)
        ? ((raw as Record<string, unknown>).detections as unknown[])
        : raw && typeof raw === 'object' && Array.isArray((raw as Record<string, unknown>).events)
          ? ((raw as Record<string, unknown>).events as unknown[])
          : []
    return list.map((d) => normalizeDetection(d as Record<string, unknown>))
  },

  async investigateSubject(req: {
    subject_type: SubjectType
    subject_id: string
    context: Record<string, unknown>
  }): Promise<RealDossier> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/live/investigate`, {
      method: 'POST',
      body: JSON.stringify(req),
    })
    const oaicRaw = (raw.oaic_ndb_assessment ?? {}) as Record<string, unknown>
    return {
      mode: asStr(raw.mode, 'deterministic'),
      generated_at: asStr(raw.generated_at, new Date().toISOString()),
      generation_ms: raw.generation_ms != null ? asNum(raw.generation_ms) : undefined,
      subject_type: asStr(raw.subject_type, req.subject_type),
      subject_id: asStr(raw.subject_id, req.subject_id),
      executive_summary: asStr(raw.executive_summary, ''),
      technical_findings: Array.isArray(raw.technical_findings)
        ? raw.technical_findings.map(String)
        : [],
      mitre_attack_mapping: Array.isArray(raw.mitre_attack_mapping)
        ? (raw.mitre_attack_mapping as RealDossier['mitre_attack_mapping'])
        : [],
      oaic_ndb_assessment: {
        likely_notifiable: Boolean(oaicRaw.likely_notifiable),
        risk_level: asStr(oaicRaw.risk_level, 'LOW'),
        rationale: asStr(oaicRaw.rationale, ''),
        statutory_window: oaicRaw.statutory_window
          ? asStr(oaicRaw.statutory_window)
          : undefined,
        recommended_regulators: Array.isArray(oaicRaw.recommended_regulators)
          ? oaicRaw.recommended_regulators.map(String)
          : [],
      },
      recommended_actions: Array.isArray(raw.recommended_actions)
        ? raw.recommended_actions.map(String)
        : [],
      windows_firewall_ps1: asStr(raw.windows_firewall_ps1, ''),
      sysmon_xml_snippet: asStr(raw.sysmon_xml_snippet, ''),
      generated_tetragon_yaml: asStr(raw.generated_tetragon_yaml, ''),
      generated_sigma_yaml: asStr(raw.generated_sigma_yaml, ''),
      enterprise_translation: Array.isArray(raw.enterprise_translation)
        ? (raw.enterprise_translation as RealDossier['enterprise_translation'])
        : [],
    }
  },

  async getPolicies(): Promise<RuntimePolicy[]> {
    const raw = await fetchJson<unknown>(`${TRACEBOX_BASE}/policies`)
    const list = Array.isArray(raw)
      ? raw
      : raw && typeof raw === 'object' && Array.isArray((raw as Record<string, unknown>).policies)
        ? ((raw as Record<string, unknown>).policies as unknown[])
        : []
    return list.map((p) => normalizePolicy(p as Record<string, unknown>))
  },

  async compilePolicy(prompt: string): Promise<PolicyCompileResult> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/policies/compile`, {
      method: 'POST',
      body: JSON.stringify({ prompt }),
    })
    return {
      policy: normalizePolicy((raw.policy ?? raw) as Record<string, unknown>),
      windows_firewall_ps1: asStr(raw.windows_firewall_ps1, ''),
      tetragon_yaml: asStr(raw.tetragon_yaml, ''),
      sigma_yaml: asStr(raw.sigma_yaml, ''),
    }
  },

  async togglePolicy(policyId: string): Promise<RuntimePolicy> {
    const raw = await fetchJson<Record<string, unknown>>(
      `${TRACEBOX_BASE}/policies/${encodeURIComponent(policyId)}/toggle`,
      {
        method: 'POST',
        body: JSON.stringify({}),
      },
    )
    const inner = (raw.policy ?? raw) as Record<string, unknown>
    return normalizePolicy(inner)
  },

  async verifyAuditChain(): Promise<AuditVerifyResult> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/audit/verify`)
    return {
      valid: raw.valid !== false,
      count: asNum(raw.count),
      head_hash: asStr(raw.head_hash, ''),
      checked_at: asStr(raw.checked_at, new Date().toISOString()),
      broken_at_seq: raw.broken_at_seq != null ? asNum(raw.broken_at_seq) : undefined,
      error: raw.error ? asStr(raw.error) : undefined,
    }
  },

  async getAuditEntries(limit = 25): Promise<AuditEntry[]> {
    const raw = await fetchJson<unknown>(`${TRACEBOX_BASE}/audit/entries?limit=${limit}`)
    const list = Array.isArray(raw)
      ? raw
      : raw && typeof raw === 'object' && Array.isArray((raw as Record<string, unknown>).entries)
        ? ((raw as Record<string, unknown>).entries as unknown[])
        : []
    return list as AuditEntry[]
  },

  async getSysmonEvents(eventId: string | number = 'all', limit = 80): Promise<SysmonEventsResponse> {
    const qs = new URLSearchParams({
      event_id: String(eventId || 'all'),
      limit: String(limit),
    })
    const raw = await fetchJson<unknown>(`${TRACEBOX_BASE}/live/sysmon?${qs.toString()}`)
    const obj = raw && typeof raw === 'object' && !Array.isArray(raw)
      ? (raw as Record<string, unknown>)
      : null
    const list = Array.isArray(raw)
      ? raw
      : obj && Array.isArray(obj.events)
        ? (obj.events as unknown[])
        : []
    const events = list.map((item, idx) =>
      normalizeSysmonEvent(item as Record<string, unknown>, idx),
    )
    return {
      active: obj ? Boolean(obj.active) : events.length > 0,
      events,
      count: obj?.count != null ? asNum(obj.count, events.length) : events.length,
    }
  },

  async getSecuritySaclEvents(limit = 60): Promise<SecuritySaclResponse> {
    const qs = new URLSearchParams({ limit: String(limit) })
    const raw = await fetchJson<unknown>(`${TRACEBOX_BASE}/live/security-sacl?${qs.toString()}`)
    const obj = raw && typeof raw === 'object' && !Array.isArray(raw)
      ? (raw as Record<string, unknown>)
      : null
    const list = Array.isArray(raw)
      ? raw
      : obj && Array.isArray(obj.events)
        ? (obj.events as unknown[])
        : []
    const events = list.map((item, idx) =>
      normalizeSecuritySaclEvent(item as Record<string, unknown>, idx),
    )
    return {
      active: obj ? Boolean(obj.active) : events.length > 0,
      events,
      count: obj?.count != null ? asNum(obj.count, events.length) : events.length,
    }
  },

  async getAlertingConfig(): Promise<AlertingConfig> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/live/alerting`)
    return normalizeAlertingConfig(raw)
  },

  async updateAlertingConfig(cfg: AlertingConfigUpdate): Promise<AlertingConfig> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/live/alerting/config`, {
      method: 'POST',
      body: JSON.stringify(cfg),
    })
    return normalizeAlertingConfig(raw)
  },

  async sendTestAlert(): Promise<AlertTestResult> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/live/alerting/test`, {
      method: 'POST',
      body: JSON.stringify({}),
    })
    const ok = raw.ok != null ? Boolean(raw.ok) : raw.sent != null ? Boolean(raw.sent) : raw.status === 'sent' || raw.status === 'ok'
    const rawChan = raw.channel ? asStr(raw.channel) : raw.provider ? asStr(raw.provider) : ''
    return {
      ok,
      sent: raw.sent != null ? Boolean(raw.sent) : ok,
      status: raw.status ? asStr(raw.status) : ok ? 'sent' : 'failed',
      channel: rawChan && rawChan.toLowerCase() !== 'none' ? rawChan : undefined,
      status_code: raw.status_code != null ? asNum(raw.status_code) : undefined,
      message: raw.message ? asStr(raw.message) : undefined,
      error: raw.error ? asStr(raw.error) : null,
      timestamp: raw.timestamp ? asStr(raw.timestamp) : new Date().toISOString(),
    }
  },

  /* ---- tracebox v1.0 Frontier Defense Endpoints ---- */

  async getMemoryOverview(): Promise<MemoryOverview> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/v3/memory/overview`)
    const findingsRaw = Array.isArray(raw.findings) ? raw.findings : []
    return {
      scanned_processes: asNum(raw.scanned_processes, findingsRaw.length),
      findings: findingsRaw.map((f) =>
        normalizeMemoryScanResult((f ?? {}) as Record<string, unknown>),
      ),
      rwx_violations: asNum(raw.rwx_violations),
      reflective_pe_hits: asNum(raw.reflective_pe_hits),
      last_scan_ts: asStr(raw.last_scan_ts, ''),
    }
  },

  async scanProcessMemory(pid: number): Promise<MemoryScanResult> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/v3/memory/scan/${pid}`, {
      method: 'POST',
      body: JSON.stringify({}),
    })
    return normalizeMemoryScanResult(raw)
  },

  async getYaraXStatus(): Promise<YaraXStatus> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/v3/yarax/status`)
    const recentRaw = Array.isArray(raw.recent_matches) ? raw.recent_matches : []
    return {
      engine: asStr(raw.engine, 'yara-x'),
      rules_loaded: asNum(raw.rules_loaded),
      rule_names: Array.isArray(raw.rule_names) ? raw.rule_names.map(String) : [],
      total_scans: asNum(raw.total_scans),
      total_matches: asNum(raw.total_matches),
      recent_matches: recentRaw.map((m) =>
        normalizeYaraXMatch((m ?? {}) as Record<string, unknown>),
      ),
    }
  },

  async runYaraXScan(
    targetType: 'file' | 'pid' | 'directory',
    target: string | number,
  ): Promise<YaraXScanResult> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/v3/yarax/scan`, {
      method: 'POST',
      body: JSON.stringify({ target_type: targetType, target }),
    })
    const matchesRaw = Array.isArray(raw.matches) ? raw.matches : []
    return {
      target: asStr(raw.target, String(target)),
      target_type: raw.target_type ? asStr(raw.target_type) : targetType,
      scanned_files: asNum(raw.scanned_files),
      matches: matchesRaw.map((m) => normalizeYaraXMatch((m ?? {}) as Record<string, unknown>)),
      scan_ms: asNum(raw.scan_ms),
      error: raw.error != null ? asStr(raw.error) : null,
    }
  },

  async getProvenanceGraph(limitChains = 8): Promise<ProvenanceGraphResponse> {
    const raw = await fetchJson<Record<string, unknown>>(
      `${TRACEBOX_BASE}/v3/provenance/graph?limit_chains=${limitChains}`,
    )
    const nodesRaw = Array.isArray(raw.nodes) ? raw.nodes : []
    const edgesRaw = Array.isArray(raw.edges) ? raw.edges : []
    const chainsRaw = Array.isArray(raw.tainted_chains) ? raw.tainted_chains : []
    const statsRaw =
      raw.stats && typeof raw.stats === 'object' ? (raw.stats as Record<string, unknown>) : {}
    const nodes = nodesRaw.map((n, i) =>
      normalizeProvenanceNode((n ?? {}) as Record<string, unknown>, i),
    )
    const edges = edgesRaw.map((e, i) =>
      normalizeProvenanceEdge((e ?? {}) as Record<string, unknown>, i),
    )
    const taintedChains = chainsRaw.map((c, i) =>
      normalizeProvenanceChain((c ?? {}) as Record<string, unknown>, i),
    )
    return {
      nodes,
      edges,
      tainted_chains: taintedChains,
      stats: {
        total_nodes: asNum(statsRaw.total_nodes, nodes.length),
        total_edges: asNum(statsRaw.total_edges, edges.length),
        tainted_nodes: asNum(
          statsRaw.tainted_nodes,
          nodes.filter((n) => n.taints.length > 0).length,
        ),
        multi_hop_chains: asNum(statsRaw.multi_hop_chains, taintedChains.length),
      },
    }
  },

  async getSigmaStatus(): Promise<SigmaStatus> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/v3/sigma/status`)
    const rulesRaw = Array.isArray(raw.rules) ? raw.rules : []
    const hitsRaw = Array.isArray(raw.recent_hits) ? raw.recent_hits : []
    return {
      rules_loaded: asNum(raw.rules_loaded, rulesRaw.length),
      total_evaluations: asNum(raw.total_evaluations),
      total_hits: asNum(raw.total_hits),
      rules: rulesRaw.map((r, i) => normalizeSigmaRule((r ?? {}) as Record<string, unknown>, i)),
      recent_hits: hitsRaw.map((h, i) => normalizeSigmaHit((h ?? {}) as Record<string, unknown>, i)),
    }
  },

  async addSigmaRule(yamlContent: string): Promise<SigmaRuleAddResult> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/v3/sigma/rules`, {
      method: 'POST',
      body: JSON.stringify({ yaml_content: yamlContent }),
    })
    return {
      status: asStr(raw.status, 'added'),
      rule: normalizeSigmaRule((raw.rule ?? raw) as Record<string, unknown>),
    }
  },

  async toggleSigmaRule(ruleId: string): Promise<SigmaRuleSummary> {
    const raw = await fetchJson<Record<string, unknown>>(
      `${TRACEBOX_BASE}/v3/sigma/rules/${encodeURIComponent(ruleId)}/toggle`,
      {
        method: 'POST',
        body: JSON.stringify({}),
      },
    )
    return normalizeSigmaRule((raw.rule ?? raw) as Record<string, unknown>)
  },

  async getPersistence(): Promise<PersistenceResponse> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/v3/persistence`)
    return normalizePersistenceResponse(raw)
  },

  async rescanPersistence(): Promise<PersistenceResponse> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/v3/persistence/scan`, {
      method: 'POST',
      body: JSON.stringify({}),
    })
    return normalizePersistenceResponse(raw)
  },

  async lockPersistenceBaseline(): Promise<PersistenceBaselineResult> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/v3/persistence/baseline`, {
      method: 'POST',
      body: JSON.stringify({}),
    })
    const count =
      raw.locked_entries != null
        ? asNum(raw.locked_entries)
        : raw.entry_count != null
          ? asNum(raw.entry_count)
          : raw.baseline_count != null
            ? asNum(raw.baseline_count)
            : undefined
    return {
      status: asStr(raw.status, 'locked'),
      locked_entries: count,
      baseline_count: count,
      audit_hash: raw.audit_hash
        ? asStr(raw.audit_hash)
        : raw.baseline_sha256
          ? asStr(raw.baseline_sha256)
          : undefined,
      message: raw.message ? asStr(raw.message) : undefined,
    }
  },

  /* ---- tracebox v1.0 Defense Endpoints ---- */

  async getCredentialGuard(): Promise<CredentialVaultStatus> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/v6/credential-guard`)
    return normalizeCredentialVaultStatus(raw)
  },

  async updateCredentialGuard(upd: CredentialVaultConfigUpdate): Promise<CredentialVaultStatus> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/v6/credential-guard/config`, {
      method: 'POST',
      body: JSON.stringify(upd),
    })
    return normalizeCredentialVaultStatus(raw)
  },

  async getAllowlist(): Promise<AllowlistConfig> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/v6/allowlist`)
    return normalizeAllowlistConfig(raw)
  },

  async addAllowlistEntry(req: AllowlistMutationRequest): Promise<AllowlistConfig> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/v6/allowlist/add`, {
      method: 'POST',
      body: JSON.stringify({
        kind: req.kind,
        value: req.value,
        note: req.note ?? '',
      }),
    })
    return normalizeAllowlistConfig(raw)
  },

  async removeAllowlistEntry(req: AllowlistMutationRequest): Promise<AllowlistConfig> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/v6/allowlist/remove`, {
      method: 'POST',
      body: JSON.stringify({
        kind: req.kind,
        value: req.value,
        note: req.note ?? '',
      }),
    })
    return normalizeAllowlistConfig(raw)
  },

  async setToastEnabled(enabled: boolean): Promise<{ toast_enabled: boolean }> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/v6/toast/config`, {
      method: 'POST',
      body: JSON.stringify({ enabled }),
    })
    return {
      toast_enabled: raw.toast_enabled != null ? Boolean(raw.toast_enabled) : enabled,
    }
  },

  async sendTestToast(): Promise<{ ok: boolean; message: string }> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/v6/toast/test`, {
      method: 'POST',
      body: JSON.stringify({}),
    })
    return {
      ok: raw.ok !== false,
      message: asStr(raw.message, raw.ok === false ? 'Toast notification failed' : 'Windows 11 toast dispatched'),
    }
  },

  async getWireDpi(): Promise<WireDpiSnapshot> {
    const raw = await fetchJson<Record<string, unknown>>(`${TRACEBOX_BASE}/v6/wire-dpi`)
    return normalizeWireDpiSnapshot(raw)
  },
}

function normalizeAllowlistEntry(raw: Record<string, unknown>): AllowlistEntry {
  return {
    value: asStr(raw.value),
    note: asStr(raw.note),
    added_at: asStr(raw.added_at),
  }
}

function normalizeAllowlistConfig(raw: Record<string, unknown>): AllowlistConfig {
  const mapList = (val: unknown): AllowlistEntry[] =>
    Array.isArray(val) ? val.map((item) => normalizeAllowlistEntry((item ?? {}) as Record<string, unknown>)) : []
  return {
    domains: mapList(raw.domains),
    processes: mapList(raw.processes),
    signers: mapList(raw.signers),
    ips: mapList(raw.ips),
    toast_enabled: raw.toast_enabled !== false,
    suppressed_count: asNum(raw.suppressed_count),
  }
}

function normalizeVaultTarget(raw: Record<string, unknown>, idx = 0): VaultTarget {
  return {
    id: asStr(raw.id, `vault_${idx}`),
    name: asStr(raw.name, 'Credential Vault'),
    category: asStr(raw.category, 'browser'),
    path: asStr(raw.path),
    exists: Boolean(raw.exists),
    watched: Boolean(raw.watched),
    sacl_armed: Boolean(raw.sacl_armed),
    trusted_owners: Array.isArray(raw.trusted_owners) ? raw.trusted_owners.map(String) : [],
    access_alerts: asNum(raw.access_alerts),
  }
}

function normalizeCredentialVaultAlert(raw: Record<string, unknown>, idx = 0): CredentialVaultAlert {
  return {
    id: asStr(raw.id, `valert_${idx}_${asStr(raw.ts)}`),
    ts: asStr(raw.ts, new Date().toISOString()),
    vault_name: asStr(raw.vault_name, 'Credential Vault'),
    vault_category: asStr(raw.vault_category, 'browser'),
    file_path: asStr(raw.file_path),
    source: asStr(raw.source, 'notify_watcher'),
    pid: raw.pid != null ? asNum(raw.pid) : null,
    process_name: asStr(raw.process_name, 'unknown'),
    signature_status: asStr(raw.signature_status, 'UNKNOWN'),
    auto_suspended: Boolean(raw.auto_suspended),
    action_detail: asStr(raw.action_detail),
    risk_score: asNum(raw.risk_score),
    mitre: asStr(raw.mitre, 'T1555'),
  }
}

function normalizeCredentialVaultStatus(raw: Record<string, unknown>): CredentialVaultStatus {
  const vaultsRaw = Array.isArray(raw.vaults) ? raw.vaults : []
  const alertsRaw = Array.isArray(raw.recent_alerts) ? raw.recent_alerts : []
  const vaults = vaultsRaw.map((v, i) => normalizeVaultTarget((v ?? {}) as Record<string, unknown>, i))
  const recentAlerts = alertsRaw.map((a, i) =>
    normalizeCredentialVaultAlert((a ?? {}) as Record<string, unknown>, i),
  )
  return {
    enabled: raw.enabled !== false,
    auto_suspend_unauthorized: Boolean(raw.auto_suspend_unauthorized),
    discovered_vaults:
      raw.discovered_vaults != null
        ? asNum(raw.discovered_vaults)
        : vaults.filter((v) => v.exists).length,
    watched_vaults:
      raw.watched_vaults != null
        ? asNum(raw.watched_vaults)
        : vaults.filter((v) => v.watched).length,
    sacl_armed_vaults:
      raw.sacl_armed_vaults != null
        ? asNum(raw.sacl_armed_vaults)
        : vaults.filter((v) => v.sacl_armed).length,
    total_alerts: asNum(raw.total_alerts, recentAlerts.length),
    total_auto_suspended: asNum(raw.total_auto_suspended),
    vaults,
    recent_alerts: recentAlerts,
  }
}

function normalizeWireDpiFlow(raw: Record<string, unknown>): WireDpiFlow {
  return {
    protocol: asStr(raw.protocol, 'TCP'),
    remote_ip: asStr(raw.remote_ip),
    remote_port: asNum(raw.remote_port),
    local_port: asNum(raw.local_port),
    direction: asStr(raw.direction, 'OUT'),
    sni: raw.sni ? asStr(raw.sni) : null,
    ja4: raw.ja4 ? asStr(raw.ja4) : null,
    ja4_threat: raw.ja4_threat ? asStr(raw.ja4_threat) : null,
    detail: asStr(raw.detail),
    cleartext_http: Boolean(raw.cleartext_http),
    beacon_score: asNum(raw.beacon_score),
    tx_bytes: asNum(raw.tx_bytes),
    rx_bytes: asNum(raw.rx_bytes),
    packet_count: asNum(raw.packet_count),
    last_seen: asStr(raw.last_seen),
  }
}

function normalizeWireDpiEvent(raw: Record<string, unknown>): WireDpiEvent {
  return {
    ts: asStr(raw.ts, new Date().toISOString()),
    protocol: asStr(raw.protocol, 'TCP'),
    direction: asStr(raw.direction, 'OUT'),
    remote_ip: asStr(raw.remote_ip),
    remote_port: asNum(raw.remote_port),
    bytes: asNum(raw.bytes),
    detail: asStr(raw.detail),
    ja4: raw.ja4 ? asStr(raw.ja4) : null,
    threat_flag: raw.threat_flag ? asStr(raw.threat_flag) : null,
  }
}

function normalizeWireDpiSnapshot(raw: Record<string, unknown>): WireDpiSnapshot {
  const flowsRaw = Array.isArray(raw.flows) ? raw.flows : []
  const eventsRaw = Array.isArray(raw.recent_events) ? raw.recent_events : []
  return {
    capture_mode: asStr(raw.capture_mode, 'SocketFallbackNeedsAdmin'),
    local_ip: asStr(raw.local_ip, ''),
    total_packets: asNum(raw.total_packets),
    tx_bps: asNum(raw.tx_bps),
    rx_bps: asNum(raw.rx_bps),
    tls_sni_count: asNum(raw.tls_sni_count),
    ja4_count: asNum(raw.ja4_count),
    ja4_threat_hits: asNum(raw.ja4_threat_hits),
    wire_dns_count: asNum(raw.wire_dns_count),
    flows: flowsRaw.map((f) => normalizeWireDpiFlow((f ?? {}) as Record<string, unknown>)),
    recent_events: eventsRaw.map((e) => normalizeWireDpiEvent((e ?? {}) as Record<string, unknown>)),
  }
}

function normalizeMemoryRegion(raw: Record<string, unknown>): MemoryRegionFinding {
  const baseRaw = raw.base_address ?? raw.base_addr ?? raw.base ?? raw.address ?? '0x0'
  const baseStr =
    typeof baseRaw === 'number' ? `0x${baseRaw.toString(16).padStart(12, '0')}` : asStr(baseRaw, '0x0')
  const sizeKb =
    raw.size_kb != null
      ? asNum(raw.size_kb)
      : raw.region_size_kb != null
        ? asNum(raw.region_size_kb)
        : raw.size != null
          ? asNum(raw.size) / 1024
          : 0

  return {
    base_address: baseStr,
    size_kb: sizeKb,
    protect: asStr(raw.protect ?? raw.protection ?? raw.protect_str, 'UNKNOWN'),
    mem_type: asStr(raw.mem_type ?? raw.type ?? raw.region_type, 'MEM_PRIVATE'),
    has_pe_header: Boolean(raw.has_pe_header ?? raw.pe_header ?? raw.reflective_pe),
    shellcode_indicator: Boolean(raw.shellcode_indicator),
    reason: raw.reason ? asStr(raw.reason) : undefined,
    snippet_hex: raw.snippet_hex ? asStr(raw.snippet_hex) : undefined,
  }
}

function normalizeMemoryScanResult(raw: Record<string, unknown>): MemoryScanResult {
  const regions = Array.isArray(raw.suspicious_regions)
    ? raw.suspicious_regions.map((r) => normalizeMemoryRegion((r ?? {}) as Record<string, unknown>))
    : []
  return {
    pid: asNum(raw.pid),
    process_name: asStr(raw.process_name ?? raw.name, 'unknown'),
    is_jit_process: Boolean(raw.is_jit_process),
    total_regions: asNum(raw.total_regions),
    unbacked_exec_regions: asNum(raw.unbacked_exec_regions),
    unbacked_rwx_regions: asNum(raw.unbacked_rwx_regions),
    reflective_pe_detected: Boolean(raw.reflective_pe_detected),
    risk_score: asNum(raw.risk_score),
    risk_reasons: Array.isArray(raw.risk_reasons) ? raw.risk_reasons.map(String) : [],
    suspicious_regions: regions,
    scan_ms: asNum(raw.scan_ms),
    error: raw.error != null ? asStr(raw.error) : null,
  }
}

function normalizeYaraXMatch(raw: Record<string, unknown>): YaraXMatch {
  const meta =
    raw.meta && typeof raw.meta === 'object' ? (raw.meta as Record<string, unknown>) : {}
  return {
    rule: asStr(raw.rule ?? raw.rule_name ?? raw.identifier, 'unknown_rule'),
    namespace: asStr(raw.namespace, 'default'),
    meta,
    file_path: asStr(raw.file_path ?? raw.path ?? raw.target, ''),
    severity: asStr(raw.severity ?? meta.severity, 'HIGH').toUpperCase(),
    mitre: asStr(raw.mitre ?? meta.mitre, ''),
    ts: raw.ts ? asStr(raw.ts) : raw.timestamp ? asStr(raw.timestamp) : undefined,
    target: raw.target ? asStr(raw.target) : undefined,
    pid: raw.pid != null ? asNum(raw.pid) : null,
  }
}

function normalizeProvenanceNode(raw: Record<string, unknown>, idx = 0): ProvenanceNode {
  const details: Record<string, unknown> =
    raw.details && typeof raw.details === 'object'
      ? { ...(raw.details as Record<string, unknown>) }
      : {}
  for (const key of [
    'command_line',
    'image',
    'user',
    'path',
    'domain',
    'entropy',
    'read_mbps',
    'external_socket_count',
    'sha256',
    'stage',
  ]) {
    const val = raw[key]
    if (
      val !== undefined &&
      val !== null &&
      val !== '' &&
      !(typeof val === 'number' && val === 0 && (key === 'entropy' || key === 'read_mbps' || key === 'external_socket_count')) &&
      details[key] === undefined
    ) {
      details[key] = val
    }
  }
  const taintsRaw = Array.isArray(raw.taints)
    ? raw.taints
    : Array.isArray(raw.taint_tags)
      ? raw.taint_tags
      : []
  const pidVal = raw.pid ?? details.pid
  const ppidVal = raw.ppid ?? details.ppid
  return {
    id: asStr(raw.id, `pnode_${idx}`),
    type: asStr(raw.type ?? raw.node_type ?? raw.kind, 'process').toLowerCase(),
    label: asStr(raw.label ?? raw.name ?? raw.id, 'node'),
    sublabel: raw.sublabel
      ? asStr(raw.sublabel)
      : raw.exe
        ? asStr(raw.exe)
        : raw.image
          ? asStr(raw.image)
          : details.cmdline
            ? asStr(details.cmdline)
            : undefined,
    pid: pidVal != null && pidVal !== '' ? asNum(pidVal) : null,
    ppid: ppidVal != null && ppidVal !== '' ? asNum(ppidVal) : null,
    taints: taintsRaw.map(String),
    risk_score: asNum(raw.risk_score ?? raw.risk),
    rarity_score: raw.rarity_score != null ? asNum(raw.rarity_score) : raw.rarity != null ? asNum(raw.rarity) : undefined,
    signature_status: raw.signature_status
      ? asStr(raw.signature_status)
      : details.signature_status
        ? asStr(details.signature_status)
        : undefined,
    signer: raw.signer != null ? asStr(raw.signer) : details.signer != null ? asStr(details.signer) : null,
    timestamp: raw.timestamp
      ? asStr(raw.timestamp)
      : raw.last_seen
        ? asStr(raw.last_seen)
        : raw.ts
          ? asStr(raw.ts)
          : undefined,
    details,
  }
}

function normalizeProvenanceEdge(raw: Record<string, unknown>, idx = 0): ProvenanceEdge {
  const source = asStr(raw.source ?? raw.src ?? raw.from)
  const target = asStr(raw.target ?? raw.dst ?? raw.to)
  const relation = asStr(raw.relation ?? raw.label ?? raw.type ?? raw.edge_type, 'SPAWNED').toUpperCase()
  return {
    id: asStr(raw.id, `pedge_${source}_${target}_${relation}_${idx}`),
    source,
    target,
    relation,
    rarity_score: asNum(raw.rarity_score ?? raw.rarity, 0.5),
    taints: Array.isArray(raw.taints) ? raw.taints.map(String) : [],
    timestamp: raw.timestamp ? asStr(raw.timestamp) : raw.ts ? asStr(raw.ts) : undefined,
    severity: raw.severity ? asStr(raw.severity) : undefined,
    details:
      raw.details && typeof raw.details === 'object' ? (raw.details as Record<string, unknown>) : undefined,
  }
}

function normalizeProvenanceChain(raw: Record<string, unknown>, idx = 0): ProvenanceTaintedChain {
  return {
    chain_id: asStr(raw.chain_id ?? raw.id, `chain_${idx + 1}`),
    root_process: asStr(raw.root_process ?? raw.root, 'unknown'),
    taints: Array.isArray(raw.taints) ? raw.taints.map(String) : [],
    hop_count: asNum(raw.hop_count ?? raw.hops, 1),
    rarity_score: asNum(raw.rarity_score ?? raw.rarity),
    risk_score: asNum(raw.risk_score ?? raw.risk),
    summary: asStr(raw.summary, ''),
    mitre_techniques: Array.isArray(raw.mitre_techniques)
      ? raw.mitre_techniques.map(String)
      : Array.isArray(raw.mitre)
        ? raw.mitre.map(String)
        : [],
    node_ids: Array.isArray(raw.node_ids) ? raw.node_ids.map(String) : [],
  }
}

function normalizeSigmaRule(raw: Record<string, unknown>, idx = 0): SigmaRuleSummary {
  const logsource =
    raw.logsource && typeof raw.logsource === 'object'
      ? (raw.logsource as Record<string, unknown>)
      : {}
  const mitre = Array.isArray(raw.mitre)
    ? raw.mitre.map(String)
    : Array.isArray(raw.tags)
      ? raw.tags.map(String)
      : []
  return {
    id: asStr(raw.id ?? raw.rule_id, `sigma_${idx}`),
    title: asStr(raw.title ?? raw.name, 'Untitled Sigma Rule'),
    level: asStr(raw.level ?? raw.severity, 'medium').toUpperCase(),
    logsource,
    mitre,
    hits: asNum(raw.hits ?? raw.hit_count),
    enabled: raw.enabled !== false,
    description: raw.description ? asStr(raw.description) : undefined,
    status: raw.status ? asStr(raw.status) : undefined,
  }
}

function normalizeSigmaHit(raw: Record<string, unknown>, idx = 0): SigmaHit {
  const mitre = Array.isArray(raw.mitre)
    ? raw.mitre.map(String)
    : raw.mitre_hint
      ? [asStr(raw.mitre_hint)]
      : []
  return {
    id: asStr(raw.id ?? raw.hit_id, `shit_${idx}_${asStr(raw.ts ?? raw.timestamp, '')}`),
    rule_id: asStr(raw.rule_id ?? raw.sigma_rule_id, ''),
    rule_title: asStr(raw.rule_title ?? raw.title ?? raw.rule, 'Sigma Rule Hit'),
    level: asStr(raw.level ?? raw.severity, 'HIGH').toUpperCase(),
    mitre,
    ts: asStr(raw.ts ?? raw.timestamp, new Date().toISOString()),
    source_type: raw.source_type ? asStr(raw.source_type) : undefined,
    summary: asStr(raw.summary ?? raw.message ?? raw.description, ''),
    pid: raw.pid != null ? asNum(raw.pid) : null,
    process_name: raw.process_name ? asStr(raw.process_name) : raw.image ? asStr(raw.image) : null,
    event_id: (raw.event_id as string | number | null) ?? null,
    details:
      raw.details && typeof raw.details === 'object'
        ? (raw.details as Record<string, unknown>)
        : raw.event && typeof raw.event === 'object'
          ? (raw.event as Record<string, unknown>)
          : undefined,
  }
}

function normalizePersistenceEntry(raw: Record<string, unknown>, idx = 0): PersistenceEntry {
  return {
    id: asStr(raw.id, `asep_${idx}`),
    category: asStr(raw.category, 'Registry'),
    name: asStr(raw.name, 'Unnamed Entry'),
    command: asStr(raw.command ?? raw.value ?? raw.path, ''),
    location: asStr(raw.location ?? raw.key ?? raw.source, ''),
    signer: asStr(raw.signer ?? raw.publisher, 'Unknown'),
    risk_score: asNum(raw.risk_score),
    risk_reasons: Array.isArray(raw.risk_reasons) ? raw.risk_reasons.map(String) : [],
    is_new_drift: Boolean(raw.is_new_drift ?? raw.drift),
    mitre: asStr(raw.mitre, 'T1547.001'),
  }
}

function normalizeHardeningCheck(raw: Record<string, unknown>, idx = 0): HardeningCheck {
  return {
    id: asStr(raw.id, `chk_${idx}`),
    name: asStr(raw.name ?? raw.title, 'OS Security Control'),
    category: asStr(raw.category, 'Host'),
    passed: Boolean(raw.passed),
    detail: asStr(raw.detail ?? raw.status_detail ?? raw.message, ''),
    remediation: asStr(raw.remediation ?? raw.remediation_cmd, ''),
  }
}

function normalizePersistenceResponse(raw: Record<string, unknown>): PersistenceResponse {
  const entriesRaw = Array.isArray(raw.entries) ? raw.entries : []
  const hardeningRaw =
    raw.hardening && typeof raw.hardening === 'object'
      ? (raw.hardening as Record<string, unknown>)
      : {}
  const checksRaw = Array.isArray(hardeningRaw.checks) ? hardeningRaw.checks : []
  const byCategory: Record<string, number> = {}
  if (raw.by_category && typeof raw.by_category === 'object') {
    for (const [k, v] of Object.entries(raw.by_category as Record<string, unknown>)) {
      byCategory[k] = asNum(v)
    }
  }
  const entries = entriesRaw.map((e, i) =>
    normalizePersistenceEntry((e ?? {}) as Record<string, unknown>, i),
  )
  const checks = checksRaw.map((c, i) =>
    normalizeHardeningCheck((c ?? {}) as Record<string, unknown>, i),
  )
  const passedCount =
    hardeningRaw.passed != null ? asNum(hardeningRaw.passed) : checks.filter((c) => c.passed).length
  const totalCount =
    hardeningRaw.total != null ? asNum(hardeningRaw.total) : checks.length
  const scorePct =
    hardeningRaw.score_pct != null
      ? asNum(hardeningRaw.score_pct)
      : totalCount > 0
        ? Math.round((passedCount / totalCount) * 100)
        : 0

  return {
    scanned_at: asStr(raw.scanned_at, new Date().toISOString()),
    total_entries: raw.total_entries != null ? asNum(raw.total_entries) : entries.length,
    drift_count:
      raw.drift_count != null
        ? asNum(raw.drift_count)
        : entries.filter((e) => e.is_new_drift).length,
    suspicious_count:
      raw.suspicious_count != null
        ? asNum(raw.suspicious_count)
        : entries.filter((e) => e.risk_score >= 40).length,
    by_category: byCategory,
    entries,
    hardening: {
      score_pct: scorePct,
      passed: passedCount,
      total: totalCount,
      checks,
    },
  }
}

export function getWebSocketUrls(): string[] {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
  const host = window.location.host
  const primary = `${proto}//${host}/ws/live`
  const direct = 'ws://127.0.0.1:8787/ws/live'
  return primary === direct ? [primary] : [primary, direct]
}

/* ============================================================================
 * tracebox v1.0 Native Rust Mullvad VPN & Desktop Tray APIs
 * ========================================================================== */

const MULLVAD_BASE = '/api/mullvad'
const DESKTOP_BASE = '/api/desktop'

async function fetchJsonRecord(url: string, init?: RequestInit): Promise<Record<string, unknown>> {
  const res = await fetch(url, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  })
  const text = await res.text()
  let parsed: unknown = null
  try {
    parsed = text ? JSON.parse(text) : null
  } catch {
    parsed = null
  }
  if (!res.ok) {
    const detail =
      parsed && typeof parsed === 'object' && 'detail' in parsed
        ? String((parsed as Record<string, unknown>).detail)
        : parsed && typeof parsed === 'object' && 'error' in parsed
          ? String((parsed as Record<string, unknown>).error)
          : parsed && typeof parsed === 'object' && 'message' in parsed
            ? String((parsed as Record<string, unknown>).message)
            : text.trim().startsWith('<')
              ? `HTTP ${res.status} (endpoint unavailable)`
              : text || `HTTP ${res.status}`
    throw new Error(detail)
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Native Rust API endpoint returned non-JSON response')
  }
  return parsed as Record<string, unknown>
}

function asNullableStr(v: unknown): string | null {
  if (v === null || v === undefined || v === '') return null
  return String(v)
}

function asNullableNum(v: unknown): number | null {
  if (v === null || v === undefined || v === '') return null
  const n = Number(v)
  return Number.isFinite(n) ? n : null
}

function normalizeMullvadDns(raw?: Record<string, unknown> | null): MullvadDnsBlocking {
  const src = raw && typeof raw === 'object' ? raw : {}
  return {
    custom_dns: Boolean(src.custom_dns),
    block_ads: Boolean(src.block_ads),
    block_trackers: Boolean(src.block_trackers),
    block_malware: Boolean(src.block_malware),
    block_adult_content: Boolean(src.block_adult_content),
    block_gambling: Boolean(src.block_gambling),
    block_social_media: Boolean(src.block_social_media),
  }
}

function normalizeMullvadSplitTunnel(raw?: Record<string, unknown> | null): MullvadSplitTunnel {
  const src = raw && typeof raw === 'object' ? raw : {}
  return {
    enabled: Boolean(src.enabled),
    excluded_apps: Array.isArray(src.excluded_apps) ? src.excluded_apps.map(String) : [],
  }
}

function normalizeMullvadThreatDefense(raw?: Record<string, unknown> | null): MullvadThreatDefense {
  const src = raw && typeof raw === 'object' ? raw : {}
  return {
    armed: Boolean(src.armed),
    auto_rotate_on_critical: src.auto_rotate_on_critical !== false,
    auto_lockdown_on_exfil: Boolean(src.auto_lockdown_on_exfil),
    auto_malware_dns_shield: src.auto_malware_dns_shield !== false,
    triggered_count: asNum(src.triggered_count),
    last_trigger_ts: asNullableStr(src.last_trigger_ts),
    last_trigger_reason: asNullableStr(src.last_trigger_reason),
  }
}

function normalizeMullvadActionEntry(raw: Record<string, unknown>): MullvadActionLogEntry {
  return {
    ts: asStr(raw.ts, new Date().toISOString()),
    action: asStr(raw.action, 'status_sync'),
    source: asStr(raw.source, 'ui'),
    ok: raw.ok !== false,
    detail: asStr(raw.detail, ''),
  }
}

export function normalizeMullvadStatus(raw: Record<string, unknown>): MullvadStatus {
  const state = asStr(raw.state, 'disconnected').toLowerCase()
  const connected = raw.connected != null ? Boolean(raw.connected) : state === 'connected'
  const connecting = raw.connecting != null ? Boolean(raw.connecting) : state === 'connecting'
  const blocked = raw.blocked != null ? Boolean(raw.blocked) : state === 'blocked'
  const actionLogRaw = Array.isArray(raw.action_log) ? raw.action_log : []

  return {
    installed: raw.installed !== false,
    service_running: Boolean(raw.service_running),
    cli_version: asNullableStr(raw.cli_version),
    state,
    connected,
    connecting,
    blocked,
    hostname: asNullableStr(raw.hostname),
    country: asNullableStr(raw.country),
    country_code: asNullableStr(raw.country_code),
    city: asNullableStr(raw.city),
    exit_ipv4: asNullableStr(raw.exit_ipv4),
    exit_ipv6: asNullableStr(raw.exit_ipv6),
    endpoint_address: asNullableStr(raw.endpoint_address),
    protocol: asNullableStr(raw.protocol),
    tunnel_interface: asNullableStr(raw.tunnel_interface),
    latitude: asNullableNum(raw.latitude),
    longitude: asNullableNum(raw.longitude),
    entry_hostname: asNullableStr(raw.entry_hostname),
    entry_city: asNullableStr(raw.entry_city),
    entry_country: asNullableStr(raw.entry_country),
    quantum_resistant: Boolean(raw.quantum_resistant),
    daita: Boolean(raw.daita),
    multihop: Boolean(raw.multihop),
    multihop_entry: asNullableStr(raw.multihop_entry),
    lockdown_mode: Boolean(raw.lockdown_mode),
    auto_connect: Boolean(raw.auto_connect),
    lan_sharing: Boolean(raw.lan_sharing),
    ipv6: Boolean(raw.ipv6),
    obfuscation_mode: asStr(raw.obfuscation_mode, 'auto'),
    wg_public_key: asNullableStr(raw.wg_public_key),
    wg_key_created: asNullableStr(raw.wg_key_created),
    location_constraint: asNullableStr(raw.location_constraint),
    dns_blocking: normalizeMullvadDns(raw.dns_blocking as Record<string, unknown> | null),
    split_tunnel: normalizeMullvadSplitTunnel(raw.split_tunnel as Record<string, unknown> | null),
    threat_defense: normalizeMullvadThreatDefense(
      raw.threat_defense as Record<string, unknown> | null,
    ),
    action_log: actionLogRaw.map((entry) =>
      normalizeMullvadActionEntry((entry ?? {}) as Record<string, unknown>),
    ),
    error: asNullableStr(raw.error),
    updated_at: asStr(raw.updated_at, new Date().toISOString()),
  }
}

function normalizeMullvadRelays(raw: Record<string, unknown>): MullvadRelayListResponse {
  const countriesRaw = Array.isArray(raw.countries) ? raw.countries : []
  const countries: MullvadRelayCountry[] = countriesRaw.map((c) => {
    const co = (c ?? {}) as Record<string, unknown>
    const citiesRaw = Array.isArray(co.cities) ? co.cities : []
    const cities: MullvadRelayCity[] = citiesRaw.map((ci) => {
      const cityObj = (ci ?? {}) as Record<string, unknown>
      const relaysRaw = Array.isArray(cityObj.relays) ? cityObj.relays : []
      const relays: MullvadRelayServer[] = relaysRaw.map((r) => {
        const ro = (r ?? {}) as Record<string, unknown>
        return {
          hostname: asStr(ro.hostname),
          ipv4: asStr(ro.ipv4),
          provider: asStr(ro.provider, 'Unknown'),
          ownership: asStr(ro.ownership, 'rented').toLowerCase(),
        }
      })
      return {
        code: asStr(cityObj.code),
        name: asStr(cityObj.name),
        relay_count: asNum(cityObj.relay_count, relays.length),
        relays,
      }
    })
    return {
      code: asStr(co.code),
      name: asStr(co.name),
      cities,
    }
  })

  const computedRelays = countries.reduce(
    (sum, c) => sum + c.cities.reduce((cSum, ci) => cSum + ci.relays.length, 0),
    0,
  )

  return {
    total_countries: asNum(raw.total_countries, countries.length),
    total_relays: asNum(raw.total_relays, computedRelays),
    countries,
  }
}

function normalizeMullvadCommandResponse(raw: Record<string, unknown>): MullvadCommandResponse {
  const statusRaw =
    raw.status && typeof raw.status === 'object' ? (raw.status as Record<string, unknown>) : raw
  return {
    ok: raw.ok !== false,
    message: asStr(raw.message, raw.ok === false ? 'Mullvad command failed' : 'Command completed'),
    status: normalizeMullvadStatus(statusRaw),
  }
}

function normalizeEngineSupervisor(raw?: Record<string, unknown> | null): EngineSupervisorStatus {
  const src = raw && typeof raw === 'object' ? raw : {}
  return {
    status: asStr(src.status, 'unknown'),
    managed_by_rust: Boolean(src.managed_by_rust),
    engine_pid: asNullableNum(src.engine_pid),
    engine_url: asStr(src.engine_url, 'http://127.0.0.1:8787'),
    restarts: asNum(src.restarts),
    last_health_ok: Boolean(src.last_health_ok),
    uptime_secs: asNum(src.uptime_secs),
  }
}

function normalizeDesktopStatus(raw: Record<string, unknown>): DesktopStatus {
  return {
    runtime: asStr(raw.runtime, 'rust-native'),
    app_version: asStr(raw.app_version, '4.0.0'),
    pid: asNullableNum(raw.pid),
    tray_active: Boolean(raw.tray_active),
    window_visible: raw.window_visible !== false,
    autostart_enabled: Boolean(raw.autostart_enabled),
    autostart_command: asNullableStr(raw.autostart_command),
    engine_supervisor: normalizeEngineSupervisor(
      raw.engine_supervisor as Record<string, unknown> | null,
    ),
    embedded_ui: Boolean(raw.embedded_ui),
    rust_uptime_secs: asNum(raw.rust_uptime_secs),
  }
}

const DEV_FALLBACK_DESKTOP_STATUS: DesktopStatus = {
  runtime: 'web-dev',
  app_version: '4.0.0',
  pid: null,
  tray_active: false,
  window_visible: true,
  autostart_enabled: false,
  autostart_command: null,
  engine_supervisor: {
    status: 'external',
    managed_by_rust: false,
    engine_pid: null,
    engine_url: 'http://127.0.0.1:8787',
    restarts: 0,
    last_health_ok: true,
    uptime_secs: 0,
  },
  embedded_ui: false,
  rust_uptime_secs: 0,
}

export const mullvadApi = {
  async getStatus(): Promise<MullvadStatus> {
    const raw = await fetchJsonRecord(`${MULLVAD_BASE}/status`)
    return normalizeMullvadStatus(raw)
  },

  async getRelays(refresh = false): Promise<MullvadRelayListResponse> {
    const suffix = refresh ? '?refresh=true' : ''
    const raw = await fetchJsonRecord(`${MULLVAD_BASE}/relays${suffix}`)
    return normalizeMullvadRelays(raw)
  },

  async connect(): Promise<MullvadCommandResponse> {
    const raw = await fetchJsonRecord(`${MULLVAD_BASE}/connect`, {
      method: 'POST',
      body: JSON.stringify({}),
    })
    return normalizeMullvadCommandResponse(raw)
  },

  async disconnect(): Promise<MullvadCommandResponse> {
    const raw = await fetchJsonRecord(`${MULLVAD_BASE}/disconnect`, {
      method: 'POST',
      body: JSON.stringify({}),
    })
    return normalizeMullvadCommandResponse(raw)
  },

  async reconnect(): Promise<MullvadCommandResponse> {
    const raw = await fetchJsonRecord(`${MULLVAD_BASE}/reconnect`, {
      method: 'POST',
      body: JSON.stringify({}),
    })
    return normalizeMullvadCommandResponse(raw)
  },

  async rotateKey(): Promise<MullvadCommandResponse> {
    const raw = await fetchJsonRecord(`${MULLVAD_BASE}/rotate-key`, {
      method: 'POST',
      body: JSON.stringify({}),
    })
    return normalizeMullvadCommandResponse(raw)
  },

  async setLocation(req: MullvadLocationRequest): Promise<MullvadCommandResponse> {
    const raw = await fetchJsonRecord(`${MULLVAD_BASE}/location`, {
      method: 'POST',
      body: JSON.stringify({
        country: req.country,
        city: req.city ?? null,
        hostname: req.hostname ?? null,
      }),
    })
    return normalizeMullvadCommandResponse(raw)
  },

  async updateSettings(req: MullvadSettingsUpdate): Promise<MullvadCommandResponse> {
    const raw = await fetchJsonRecord(`${MULLVAD_BASE}/settings`, {
      method: 'POST',
      body: JSON.stringify(req),
    })
    return normalizeMullvadCommandResponse(raw)
  },

  async updateDns(req: MullvadDnsUpdate): Promise<MullvadCommandResponse> {
    const raw = await fetchJsonRecord(`${MULLVAD_BASE}/dns`, {
      method: 'POST',
      body: JSON.stringify(req),
    })
    return normalizeMullvadCommandResponse(raw)
  },

  async splitTunnel(req: MullvadSplitTunnelRequest): Promise<MullvadCommandResponse> {
    const raw = await fetchJsonRecord(`${MULLVAD_BASE}/split-tunnel`, {
      method: 'POST',
      body: JSON.stringify(req),
    })
    return normalizeMullvadCommandResponse(raw)
  },

  async updateThreatDefense(req: MullvadThreatDefenseUpdate): Promise<MullvadCommandResponse> {
    const raw = await fetchJsonRecord(`${MULLVAD_BASE}/threat-defense`, {
      method: 'POST',
      body: JSON.stringify(req),
    })
    return normalizeMullvadCommandResponse(raw)
  },
}

export const desktopApi = {
  async getStatus(): Promise<DesktopStatus> {
    try {
      const raw = await fetchJsonRecord(`${DESKTOP_BASE}/status`)
      return normalizeDesktopStatus(raw)
    } catch {
      return DEV_FALLBACK_DESKTOP_STATUS
    }
  },

  async setAutostart(enabled: boolean): Promise<DesktopStatus> {
    const raw = await fetchJsonRecord(`${DESKTOP_BASE}/autostart`, {
      method: 'POST',
      body: JSON.stringify({ enabled }),
    })
    return normalizeDesktopStatus(raw)
  },

  async showWindow(): Promise<{ ok: boolean }> {
    const raw = await fetchJsonRecord(`${DESKTOP_BASE}/show`, {
      method: 'POST',
      body: JSON.stringify({}),
    })
    return { ok: raw.ok !== false }
  },

  async hideToTray(): Promise<{ ok: boolean }> {
    const raw = await fetchJsonRecord(`${DESKTOP_BASE}/hide`, {
      method: 'POST',
      body: JSON.stringify({}),
    })
    return { ok: raw.ok !== false }
  },

  async restartEngine(): Promise<DesktopStatus> {
    const raw = await fetchJsonRecord(`${DESKTOP_BASE}/restart-engine`, {
      method: 'POST',
      body: JSON.stringify({}),
    })
    return normalizeDesktopStatus(raw)
  },
}
