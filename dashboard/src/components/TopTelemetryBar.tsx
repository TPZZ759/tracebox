import { useState } from 'react'
import {
  Activity,
  Check,
  Copy,
  Cpu,
  FileWarning,
  GitBranch,
  Lock,
  Network,
  Shield,
  ShieldCheck,
  Sparkles,
} from 'lucide-react'
import type {
  ActiveTab,
  AuditEntry,
  AuditVerifyResult,
  ByovdStatusResponse,
  CredentialVaultStatus,
  DesktopStatus,
  EtwSpineStatus,
  FrontierStatus,
  GpuComputeStatus,
  HostInfo,
  KernelPosture,
  LiveMetrics,
  MullvadStatus,
  SensorStatusSnapshot,
  SurveillanceStatus,
  ThreatHuntSubView,
  WfpStatusSnapshot,
  WireDpiSnapshot,
} from '../types'
import {
  copyText,
  formatRateKBps,
  formatRateMBps,
  formatTimeShort,
  truncateHash,
} from '../utils'

interface TopTelemetryBarProps {
  activeTab: ActiveTab
  onTabChange: (tab: ActiveTab) => void
  onOpenThreatHunt: (subView: ThreatHuntSubView) => void
  onOpenWireDpi?: () => void
  host: HostInfo
  metrics: LiveMetrics
  kernelPosture: KernelPosture
  frontierStatus: FrontierStatus
  mullvadStatus?: MullvadStatus | null
  desktopStatus?: DesktopStatus | null
  credentialGuard?: CredentialVaultStatus | null
  wireDpi?: WireDpiSnapshot | null
  wfpStatus?: WfpStatusSnapshot | null
  etwStatus?: EtwSpineStatus | null
  sensorStatus?: SensorStatusSnapshot | null
  byovdStatus?: ByovdStatusResponse | null
  surveillanceStatus?: SurveillanceStatus | null
  gpuStatus?: GpuComputeStatus | null
  wsStatus: 'connected' | 'connecting' | 'disconnected'
  armedPolicyCount: number
  auditResult: AuditVerifyResult | null
  auditEntries: AuditEntry[]
  verifyingAudit: boolean
  onVerifyAudit: () => Promise<void>
}

function deriveMullvadTabBadge(status?: MullvadStatus | null): {
  text?: string
  tone: 'nominal' | 'warn' | 'critical' | 'neutral'
} {
  if (!status) return { text: undefined, tone: 'neutral' }
  if (!status.installed) return { text: 'N/A', tone: 'neutral' }
  if (status.connecting) return { text: 'CONN…', tone: 'warn' }
  if (status.blocked) {
    return { text: status.lockdown_mode ? 'LOCKDOWN' : 'BLOCKED', tone: 'critical' }
  }
  if (status.connected) {
    if (status.hostname) {
      const parts = status.hostname.split('-')
      if (parts.length >= 2) {
        return { text: `${parts[0]}-${parts[1]}`.toUpperCase(), tone: 'nominal' }
      }
      return { text: status.hostname.slice(0, 8).toUpperCase(), tone: 'nominal' }
    }
    if (status.country_code) {
      return { text: status.country_code.toUpperCase(), tone: 'nominal' }
    }
    return { text: 'ON', tone: 'nominal' }
  }
  return { text: status.lockdown_mode ? 'LOCKDOWN' : 'OFF', tone: 'critical' }
}

function deriveMullvadPosture(status?: MullvadStatus | null): {
  text: string
  active: boolean
  alert: boolean
  title: string
} {
  if (!status) {
    return {
      text: 'SYNCING',
      active: false,
      alert: false,
      title: 'Waiting for Mullvad VPN status — open Mullvad VPN workspace',
    }
  }
  if (!status.installed) {
    return {
      text: 'NOT INSTALLED',
      active: false,
      alert: false,
      title: 'Mullvad VPN CLI not detected on host — open Mullvad VPN workspace',
    }
  }
  const tags: string[] = []
  if (status.quantum_resistant) tags.push('PQ')
  if (status.daita) tags.push('DAITA')
  if (status.lockdown_mode) tags.push('LOCKDOWN')
  const tagSuffix = tags.length > 0 ? ` · ${tags.join(' · ')}` : ''

  if (status.connecting) {
    return {
      text: `CONNECTING…${tagSuffix}`,
      active: false,
      alert: false,
      title: 'Mullvad WireGuard tunnel negotiating handshake — open Mullvad VPN workspace',
    }
  }
  if (status.blocked) {
    return {
      text: `BLOCKED${tagSuffix}`,
      active: false,
      alert: true,
      title: 'Mullvad tunnel blocked (non-VPN traffic dropped) — open Mullvad VPN workspace',
    }
  }
  if (status.connected) {
    const relay = (status.hostname || status.country_code || 'CONNECTED').toUpperCase()
    const loc = [status.city, status.country].filter(Boolean).join(', ')
    const ipStr = status.exit_ipv4 ? ` (${status.exit_ipv4})` : ''
    return {
      text: `${relay}${tagSuffix}`,
      active: true,
      alert: false,
      title: `Mullvad VPN Connected: ${relay}${loc ? ` · ${loc}` : ''}${ipStr}${tagSuffix} — open Mullvad VPN workspace`,
    }
  }
  return {
    text: `DISCONNECTED${tagSuffix}`,
    active: false,
    alert: true,
    title: 'Mullvad VPN Disconnected — click to open Mullvad VPN workspace',
  }
}

export function TopTelemetryBar({
  activeTab,
  onTabChange,
  onOpenThreatHunt,
  onOpenWireDpi,
  host,
  metrics,
  kernelPosture,
  frontierStatus,
  mullvadStatus,
  desktopStatus,
  credentialGuard,
  wireDpi,
  wfpStatus,
  etwStatus,
  sensorStatus,
  byovdStatus,
  surveillanceStatus,
  gpuStatus,
  wsStatus,
  armedPolicyCount,
  auditResult,
  auditEntries,
  verifyingAudit,
  onVerifyAudit,
}: TopTelemetryBarProps) {
  const [showAuditModal, setShowAuditModal] = useState(false)
  const [copiedHash, setCopiedHash] = useState(false)

  const handleAuditClick = async () => {
    setShowAuditModal((prev) => !prev)
    await onVerifyAudit()
  }

  const handleCopyHash = async (hash: string) => {
    await copyText(hash)
    setCopiedHash(true)
    setTimeout(() => setCopiedHash(false), 1600)
  }

  const auditValid = auditResult ? auditResult.valid : metrics.audit_chain_valid
  const auditCount = auditResult ? auditResult.count : metrics.audit_chain_length
  const netTxKbps = formatRateKBps(metrics.net_tx_bps)
  const netRxKbps = formatRateKBps(metrics.net_rx_bps)
  const diskReadMbps = formatRateMBps(metrics.disk_read_bps)
  const diskWriteMbps = formatRateMBps(metrics.disk_write_bps)
  const diskReadNumeric = metrics.disk_read_bps / (1024 * 1024)

  const frontierSignalCount =
    frontierStatus.provenance_tainted_chains +
    frontierStatus.sigma_hits +
    frontierStatus.yarax_matches +
    frontierStatus.memory_rwx_alerts
  const frontierCritical =
    frontierStatus.yarax_matches > 0 ||
    frontierStatus.memory_rwx_alerts > 0 ||
    frontierStatus.provenance_tainted_chains > 0
  const frontierBadge =
    frontierStatus.yarax_matches > 0
      ? `${frontierStatus.yarax_matches} YARA`
      : frontierStatus.provenance_tainted_chains > 0
        ? `${frontierStatus.provenance_tainted_chains} CHAIN`
        : frontierStatus.sigma_hits > 0
          ? `${frontierStatus.sigma_hits} SIGMA`
          : frontierStatus.memory_rwx_alerts > 0
            ? `${frontierStatus.memory_rwx_alerts} RWX`
            : frontierStatus.sigma_rules + frontierStatus.yarax_rules > 0
              ? `${frontierStatus.sigma_rules + frontierStatus.yarax_rules}R`
              : undefined
  const frontierBadgeTone: 'nominal' | 'warn' | 'critical' | 'neutral' = frontierCritical
    ? 'critical'
    : frontierSignalCount > 0 || frontierStatus.persistence_drift > 0
      ? 'warn'
      : frontierStatus.sigma_rules > 0 || frontierStatus.yarax_rules > 0
        ? 'nominal'
        : 'neutral'

  const isPureRust = desktopStatus?.runtime === 'pure-rust' || desktopStatus?.runtime === 'rust-native'
  const brandBadgeText = isPureRust
    ? `v${desktopStatus?.app_version || '2.0.0'} · RUST`
    : 'v2.0 LIVE'
  const mullvadTabBadge = deriveMullvadTabBadge(mullvadStatus)
  const mullvadPosture = deriveMullvadPosture(mullvadStatus)

  const vaultAlertCount = credentialGuard?.total_alerts ?? 0
  const vaultArmedCount = credentialGuard
    ? credentialGuard.watched_vaults || credentialGuard.discovered_vaults
    : 0
  const vaultGuardStatus = !credentialGuard
    ? 'SYNCING'
    : vaultAlertCount > 0
      ? `${vaultAlertCount} ALERT${vaultAlertCount > 1 ? 'S' : ''}`
      : !credentialGuard.enabled
        ? 'PAUSED'
        : `${vaultArmedCount} ARMED`

  const wireRawActive = wireDpi?.capture_mode === 'RawPacketActive'
  const wireJa4Threats = wireDpi?.ja4_threat_hits ?? 0

  return (
    <header className="sticky top-0 z-40 border-b border-[#22262E] bg-[#0D0F13]">
      {/* Row 1: Brand · 7 Institutional Workspaces · SHA-256 Audit & Live WS */}
      <div className="mx-auto flex max-w-[1780px] flex-wrap items-center justify-between gap-2.5 px-4 py-2.5 lg:px-6">
        {/* Brand Lockup */}
        <div className="flex items-center gap-3">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded border border-[#2C313B] bg-[#14171D]">
            <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" aria-hidden="true">
              <path
                d="M12 2L20 5.4V11.6C20 16.8 16.5 20.8 12 22.4C7.5 20.8 4 16.8 4 11.6V5.4L12 2Z"
                stroke="#E4E7EC"
                strokeWidth="1.5"
              />
              <path d="M12 7V15M8.5 11.5L12 15L15.5 11.5" stroke="#8C94A3" strokeWidth="1.4" />
            </svg>
          </div>

          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <h1 className="text-[13px] font-semibold tracking-[0.14em] text-zinc-100 uppercase">
                tracebox
              </h1>
              <span className="rounded border border-[#24382E] bg-[#141A17] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[#6FB38E]">
                {brandBadgeText}
              </span>
            </div>
            <p className="truncate font-mono text-[10px] tracking-[0.05em] text-zinc-500">
              {host.hostname} · {host.local_ip}
              {host.tailscale_ip ? ` · TS ${host.tailscale_ip}` : ''}
              {host.asn ? ` · ${host.asn}` : ''}
            </p>
          </div>
        </div>

        {/* Center 7-Workspace Navigation */}
        <nav
          aria-label="Command Center Workspaces"
          className="flex flex-wrap items-center gap-0.5 rounded-md border border-[#22262E] bg-[#0A0B0D] p-0.5"
        >
          <NavTabButton
            active={activeTab === 'command'}
            onClick={() => onTabChange('command')}
            icon={<Activity className="h-3.5 w-3.5" />}
            label="Live Command"
            badge={metrics.active_detections > 0 ? String(metrics.active_detections) : undefined}
            badgeTone={metrics.canary_trips > 0 ? 'critical' : metrics.active_detections > 0 ? 'warn' : 'neutral'}
          />
          <NavTabButton
            active={activeTab === 'edr'}
            onClick={() => onTabChange('edr')}
            icon={<Cpu className="h-3.5 w-3.5" />}
            label="Runtime EDR"
            badge={metrics.total_processes > 0 ? String(metrics.total_processes) : undefined}
            badgeTone="neutral"
          />
          <NavTabButton
            active={activeTab === 'network'}
            onClick={() => onTabChange('network')}
            icon={<Network className="h-3.5 w-3.5" />}
            label="Network & LAN"
            badge={metrics.lan_devices > 0 ? `${metrics.lan_devices} LAN` : undefined}
            badgeTone={host.netpulse_connected ? 'nominal' : 'neutral'}
          />
          <NavTabButton
            active={activeTab === 'deception'}
            onClick={() => onTabChange('deception')}
            icon={<FileWarning className="h-3.5 w-3.5" />}
            label="Canary Vault & Logs"
            badge={
              metrics.canary_trips > 0
                ? `${metrics.canary_trips} TRIP`
                : vaultAlertCount > 0
                  ? `${vaultAlertCount} VAULT`
                  : `${metrics.canary_files_armed} ARMED`
            }
            badgeTone={metrics.canary_trips > 0 || vaultAlertCount > 0 ? 'critical' : 'nominal'}
          />
          <NavTabButton
            active={activeTab === 'hunt'}
            onClick={() => onTabChange('hunt')}
            icon={<GitBranch className="h-3.5 w-3.5" />}
            label="Threat Hunt & Graph"
            badge={frontierBadge}
            badgeTone={frontierBadgeTone}
          />
          <NavTabButton
            active={activeTab === 'mullvad'}
            onClick={() => onTabChange('mullvad')}
            icon={<Shield className="h-3.5 w-3.5" />}
            label="Mullvad VPN"
            badge={mullvadTabBadge.text}
            badgeTone={mullvadTabBadge.tone}
          />
          <NavTabButton
            active={activeTab === 'aisoc'}
            onClick={() => onTabChange('aisoc')}
            icon={<Sparkles className="h-3.5 w-3.5" />}
            label="AI SOC & Enterprise"
            badge={armedPolicyCount > 0 ? `${armedPolicyCount} POL` : undefined}
            badgeTone="neutral"
          />
        </nav>

        {/* Right: SHA-256 Audit Verified Popover & Live WS Dot */}
        <div className="relative flex items-center gap-2">
          <button
            type="button"
            onClick={handleAuditClick}
            title="Cryptographically verify SHA-256 hash-chained enforcement ledger"
            className="flex items-center gap-2 rounded border border-[#272C35] bg-[#14171D] px-2.5 py-1.5 font-mono text-[11px] text-zinc-200 transition-colors hover:border-[#3A404D] hover:bg-[#191D24] cursor-pointer"
          >
            <Lock className={`h-3 w-3 text-zinc-400 ${verifyingAudit ? 'animate-spin' : ''}`} />
            <span className="hidden text-zinc-400 sm:inline">SHA-256 AUDIT</span>
            <span className="flex items-center gap-1.5 font-semibold">
              <span
                className={`h-1.5 w-1.5 rounded-full ${auditValid ? 'bg-[#4A9670]' : 'bg-[#D95353]'}`}
              />
              <span className={auditValid ? 'text-zinc-200' : 'text-[#E06464]'}>
                {verifyingAudit ? 'VERIFYING' : auditValid ? 'VERIFIED' : 'ALERT'}
              </span>
            </span>
            <span className="hidden text-[10px] text-zinc-500 tabular-nums md:inline">
              #{auditCount}
            </span>
          </button>

          {/* SHA-256 Audit Ledger Popover */}
          {showAuditModal && (
            <div className="obsidian-panel-elevated absolute right-0 top-11 z-50 w-[410px] max-w-[92vw] rounded-md p-4">
              <div className="flex items-center justify-between border-b border-[#22262E] pb-2.5">
                <div className="flex items-center gap-2">
                  <ShieldCheck
                    className={`h-4 w-4 ${auditValid ? 'text-[#6FB38E]' : 'text-[#E06464]'}`}
                  />
                  <span className="font-mono text-[11px] font-semibold tracking-wider text-zinc-100">
                    SHA-256 IMMUTABLE AUDIT LEDGER
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => setShowAuditModal(false)}
                  className="rounded px-1.5 py-0.5 text-xs text-zinc-400 hover:bg-[#22262E] hover:text-zinc-200 cursor-pointer"
                >
                  ✕
                </button>
              </div>

              <div className="mt-3 space-y-2.5 font-mono text-[11px]">
                <div className="flex items-center justify-between">
                  <span className="text-zinc-500">CHAIN INTEGRITY</span>
                  <span className={`font-semibold ${auditValid ? 'text-[#6FB38E]' : 'text-[#E06464]'}`}>
                    {auditValid ? 'CRYPTOGRAPHICALLY VALID' : 'HASH MISMATCH'}
                  </span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-zinc-500">LINKED ENTRIES</span>
                  <span className="text-zinc-200 tabular-nums">{auditCount}</span>
                </div>
                <div className="flex items-center justify-between">
                  <span className="text-zinc-500">LAST VERIFIED</span>
                  <span className="text-zinc-300 tabular-nums">
                    {formatTimeShort(auditResult?.checked_at ?? new Date().toISOString())}
                  </span>
                </div>

                <div className="rounded border border-[#22262E] bg-[#0A0B0D] p-2.5">
                  <div className="mb-1 flex items-center justify-between text-[10px] text-zinc-500">
                    <span>HEAD SHA-256 DIGEST</span>
                    {auditResult?.head_hash && (
                      <button
                        type="button"
                        onClick={() => handleCopyHash(auditResult.head_hash)}
                        className="flex items-center gap-1 text-zinc-300 hover:text-white cursor-pointer"
                      >
                        {copiedHash ? <Check className="h-3 w-3 text-[#6FB38E]" /> : <Copy className="h-3 w-3" />}
                        <span>{copiedHash ? 'COPIED' : 'COPY'}</span>
                      </button>
                    )}
                  </div>
                  <div className="break-all text-[10px] leading-relaxed text-zinc-300">
                    {auditResult?.head_hash || 'GENESIS (0000000000000000)'}
                  </div>
                </div>

                {/* Recent Chained Entries */}
                {auditEntries.length > 0 && (
                  <div className="space-y-1">
                    <div className="text-[9.5px] tracking-wider text-zinc-500 uppercase">
                      RECENT CHAINED ACTIONS
                    </div>
                    <div className="max-h-36 space-y-1 overflow-y-auto rounded border border-[#1E222A] bg-[#090A0C] p-2">
                      {auditEntries.slice(0, 6).map((entry) => (
                        <div
                          key={entry.entry_id}
                          className="border-b border-[#1A1E26] pb-1 last:border-b-0 last:pb-0"
                        >
                          <div className="flex items-center justify-between gap-2 text-[10px]">
                            <span className="truncate font-semibold text-zinc-200">
                              #{entry.seq} {entry.event_type}
                            </span>
                            <span className="shrink-0 text-zinc-500 tabular-nums">
                              {formatTimeShort(entry.ts)}
                            </span>
                          </div>
                          <div className="truncate text-[9.5px] text-zinc-400">{entry.summary}</div>
                          <div className="text-[9px] text-zinc-600">
                            hash: {truncateHash(entry.entry_hash, 18)}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <button
                  type="button"
                  onClick={onVerifyAudit}
                  disabled={verifyingAudit}
                  className="w-full rounded border border-[#323741] bg-[#1C2028] py-1.5 text-[11px] font-semibold text-zinc-100 hover:bg-[#242934] disabled:opacity-50 cursor-pointer"
                >
                  {verifyingAudit ? 'Re-computing SHA-256 Chain…' : 'Re-Verify Chain'}
                </button>
              </div>
            </div>
          )}

          {/* Live WebSocket Indicator */}
          <div
            className="flex items-center gap-1.5 rounded border border-[#22262E] bg-[#111317] px-2.5 py-1.5 font-mono text-[10px] font-medium tracking-wider text-zinc-300"
            title={`Live WebSocket (/ws/live): ${wsStatus}`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                wsStatus === 'connected'
                  ? 'bg-[#4A9670]'
                  : wsStatus === 'connecting'
                    ? 'bg-[#C9963A]'
                    : 'bg-[#D95353]'
              }`}
            />
            <span>
              {wsStatus === 'connected' ? 'LIVE' : wsStatus === 'connecting' ? 'SYNC' : 'POLL'}
            </span>
          </div>
        </div>
      </div>

      {/* Row 2: Unified Real-Time Host & Network Telemetry Bar */}
      <div className="border-t border-[#1D2027] bg-[#0B0C0F]">
        <div className="mx-auto grid max-w-[1780px] grid-cols-2 divide-y divide-[#1D2027] sm:grid-cols-4 lg:grid-cols-7 lg:divide-x lg:divide-y-0">
          <KpiCell
            label="HOST · LOCAL IP"
            value={host.hostname || 'LOCAL-HOST'}
            subtext={`${host.local_ip} · ${host.is_admin ? 'ELEVATED' : 'STANDARD'}`}
            dot={host.netpulse_connected ? 'nominal' : 'warn'}
            compactValue
          />
          <KpiCell
            label="NET TX / RX"
            value={`${netTxKbps} / ${netRxKbps}`}
            unit="KB/s"
            subtext={`${metrics.external_endpoints_live} LIVE EXT · ${metrics.dns_cache_count} DNS`}
            dot={metrics.dns_high_entropy_count > 0 ? 'warn' : 'nominal'}
          />
          <KpiCell
            label="DISK READ / WRITE"
            value={`${diskReadMbps} / ${diskWriteMbps}`}
            unit="MB/s"
            subtext={diskReadNumeric >= 15 ? 'STAGING SPIKE RADAR' : 'EXFIL STAGING RADAR'}
            dot={diskReadNumeric >= 25 ? 'critical' : diskReadNumeric >= 10 ? 'warn' : 'nominal'}
          />
          <KpiCell
            label="PROCS / SOCKETS"
            value={`${metrics.total_processes} / ${metrics.active_sockets}`}
            subtext={`${metrics.networked_processes} NETWORKED · ${metrics.exposed_ports_count} EXPOSED`}
            dot={metrics.exposed_ports_count > 0 ? 'warn' : 'neutral'}
          />
          <KpiCell
            label="REAL LAN ASSETS"
            value={String(metrics.lan_devices)}
            subtext={`${metrics.external_endpoints_vault} VAULT ENDPOINTS`}
            dot={host.netpulse_connected ? 'nominal' : 'neutral'}
          />
          <KpiCell
            label="CANARY VAULT"
            value={
              metrics.canary_trips > 0
                ? `${metrics.canary_trips} TRIPPED`
                : `${metrics.canary_files_armed} ARMED`
            }
            subtext={
              metrics.canary_trips > 0
                ? 'READDIRECTORYCHANGESW'
                : 'WATCHDOG KERNEL ACTIVE'
            }
            dot={metrics.canary_trips > 0 ? 'critical' : 'nominal'}
          />
          <KpiCell
            label="DETECTIONS"
            value={String(metrics.active_detections)}
            subtext={`${metrics.enforced_actions} ENFORCED · ${metrics.avg_enforcer_ms.toFixed(1)}ms`}
            dot={
              metrics.canary_trips > 0 || metrics.enforced_actions > 0
                ? 'critical'
                : metrics.active_detections > 0
                  ? 'warn'
                  : 'nominal'
            }
          />
        </div>
      </div>

      {/* Row 3: Compact 1-Line Kernel Defense Posture Strip */}
      <div className="border-t border-[#1A1E25] bg-[#090A0C]">
        <div className="mx-auto flex max-w-[1780px] flex-wrap items-center justify-between gap-2 px-4 py-1.5 lg:px-6">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 font-mono text-[9.5px] font-semibold tracking-[0.12em] text-zinc-500 uppercase">
              KERNEL POSTURE
            </span>
            <PosturePill
              label="SYSMON KERNEL"
              status={
                kernelPosture.sysmon_active
                  ? kernelPosture.sysmon_events_count > 0
                    ? `ACTIVE · ${kernelPosture.sysmon_events_count}`
                    : 'ACTIVE'
                  : 'STANDBY'
              }
              active={kernelPosture.sysmon_active}
              title={
                kernelPosture.sysmon_active
                  ? `Sysmon64 kernel driver active (${kernelPosture.sysmon_events_count} buffered events) — open Sysmon Kernel logs`
                  : 'Sysmon64 service in standby / not yet installed'
              }
              onClick={() => onTabChange('deception')}
            />
            <PosturePill
              label="SACL 4663"
              status={kernelPosture.sacl_4663_active ? 'ARMED' : 'PENDING'}
              active={kernelPosture.sacl_4663_active}
              title={
                kernelPosture.sacl_4663_active
                  ? `NTFS SACL 4663 Canary read-audit armed (SecTail ${kernelPosture.sec_tail_active ? 'live' : 'idle'}) — open Security SACL view`
                  : 'Windows Security SACL 4663 object-access audit pending elevation setup'
              }
              onClick={() => onTabChange('deception')}
            />
            <PosturePill
              label="VAULT GUARD"
              status={vaultGuardStatus}
              active={Boolean(credentialGuard?.enabled && vaultAlertCount === 0)}
              alert={vaultAlertCount > 0}
              title={
                credentialGuard
                  ? `Infostealer Credential-Vault Guard (${credentialGuard.discovered_vaults} discovered · ${credentialGuard.watched_vaults} watched · ${credentialGuard.sacl_armed_vaults} SACL 4663 · ${vaultAlertCount} alerts) — open Canary & Vaults`
                  : 'Syncing Infostealer Credential-Vault Guard status — open Canary & Vaults'
              }
              onClick={() => onTabChange('deception')}
            />
            <PosturePill
              label={wireRawActive ? 'WIRE JA4' : 'WIRE DPI'}
              status={
                wireRawActive
                  ? wireJa4Threats > 0
                    ? `RAW · ${wireJa4Threats} HIT`
                    : wireDpi && wireDpi.ja4_count > 0
                      ? `RAW · ${wireDpi.ja4_count}`
                      : 'RAW'
                  : 'FALLBACK'
              }
              active={wireRawActive && wireJa4Threats === 0}
              alert={wireJa4Threats > 0}
              title={
                wireRawActive
                  ? `Native Rust Winsock2 SIO_RCVALL Wire DPI active (${wireDpi?.total_packets ?? 0} pkts · ${wireDpi?.tls_sni_count ?? 0} SNI · ${wireDpi?.ja4_count ?? 0} JA4 · ${wireJa4Threats} threat hits) — open Native Wire DPI & JA4`
                  : 'Native Wire DPI running in socket fallback (run setup-hardening.cmd for raw SIO_RCVALL JA4 capture) — open Network & LAN'
              }
              onClick={() => (onOpenWireDpi ? onOpenWireDpi() : onTabChange('network'))}
            />
            <PosturePill
              label="NETPULSE RAW"
              status={kernelPosture.netpulse_raw_packet ? 'JA4 + WIRE' : 'SOCKET MODE'}
              active={kernelPosture.netpulse_raw_packet}
              title={
                kernelPosture.netpulse_raw_packet
                  ? 'NetPulse RawPacketActive wire capture + JA4 TLS fingerprinting active'
                  : 'NetPulse running in user-space socket mode (Npcap raw capture inactive)'
              }
              onClick={() => onTabChange('network')}
            />
            <PosturePill
              label="CROWDSEC IPS"
              status={kernelPosture.crowdsec_active ? 'ACTIVE' : 'OFF'}
              active={kernelPosture.crowdsec_active}
              title={
                kernelPosture.crowdsec_active
                  ? `CrowdSec IPS active · Windows Firewall Bouncer: ${kernelPosture.crowdsec_bouncer_active ? 'ACTIVE' : 'OFF'}`
                  : 'CrowdSec IPS service not running'
              }
              onClick={() => onTabChange('network')}
            />
            <PosturePill
              label="RDP 3389"
              status={kernelPosture.rdp_hardened ? 'TAILSCALE+LAN' : 'EXPOSED'}
              active={kernelPosture.rdp_hardened}
              title={
                kernelPosture.rdp_hardened
                  ? 'Tracebox-Allow-RDP-Trusted firewall rule enforces Tailscale + LAN-only RDP 3389'
                  : 'RDP 3389 hardening rule not detected — inspect exposed ports'
              }
              onClick={() => onTabChange('network')}
            />
            <span className="mx-0.5 hidden h-3.5 w-px bg-[#22262E] sm:inline-block" />
            <PosturePill
              label="YARA-X"
              status={
                frontierStatus.yarax_matches > 0
                  ? `${frontierStatus.yarax_rules} RULES · ${frontierStatus.yarax_matches} HIT`
                  : `${frontierStatus.yarax_rules} RULES`
              }
              active={frontierStatus.yarax_rules > 0 && frontierStatus.yarax_matches === 0}
              alert={frontierStatus.yarax_matches > 0}
              title={`Rust YARA-X engine (${frontierStatus.yarax_rules} rules loaded, ${frontierStatus.yarax_matches} matches) — open Memory & YARA-X Scanner`}
              onClick={() => onOpenThreatHunt('memory')}
            />
            <PosturePill
              label="SIGMA"
              status={
                frontierStatus.sigma_hits > 0
                  ? `${frontierStatus.sigma_rules} RULES · ${frontierStatus.sigma_hits} HITS`
                  : `${frontierStatus.sigma_rules} RULES`
              }
              active={frontierStatus.sigma_rules > 0}
              alert={frontierStatus.sigma_hits > 0}
              title={`Live Community Sigma YAML engine (${frontierStatus.sigma_rules} rules armed, ${frontierStatus.sigma_hits} live hits) — open Community Sigma Engine`}
              onClick={() => onOpenThreatHunt('sigma')}
            />
            <PosturePill
              label="HARDENING"
              status={`${frontierStatus.hardening_score_pct}%`}
              active={frontierStatus.hardening_score_pct >= 70}
              title={`Real Windows Host Hardening Posture (${frontierStatus.hardening_score_pct}% · ${frontierStatus.persistence_entries} ASEPs · ${frontierStatus.persistence_drift} drift) — open Persistence & Hardening`}
              onClick={() => onOpenThreatHunt('persistence')}
            />
            <span className="mx-0.5 hidden h-3.5 w-px bg-[#22262E] sm:inline-block" />
            <PosturePill
              label="MULLVAD"
              status={mullvadPosture.text}
              active={mullvadPosture.active}
              alert={mullvadPosture.alert}
              title={mullvadPosture.title}
              onClick={() => onTabChange('mullvad')}
            />
            <PosturePill
              label="WFP"
              status={wfpStatus?.session_active ? 'NATIVE' : 'FALLBACK'}
              active={Boolean(wfpStatus?.session_active)}
              title={`Windows Filtering Platform backend: ${wfpStatus?.backend || 'netsh_fallback'} (${wfpStatus?.active_filter_count ?? 0} filters)`}
              onClick={() => onTabChange('network')}
            />
            <PosturePill
              label="ETW SPINE"
              status={etwStatus?.active ? `${etwStatus.providers_active.length} PROV` : 'POLL'}
              active={Boolean(etwStatus?.active)}
              title={`Unified ETW Spine: ${etwStatus?.events_total ?? 0} events · mode ${etwStatus?.fallback_mode || 'polling'}`}
              onClick={() => onTabChange('deception')}
            />
            <PosturePill
              label="SENSOR"
              status={sensorStatus ? `${sensorStatus.drop_rate_pct.toFixed(0)}% DROP` : 'READY'}
              active={Boolean(sensorStatus?.safety_invariants_locked)}
              title={`Sensor backend: ${sensorStatus?.active_backend || 'FallbackPollingBackend'} · WESP: ${sensorStatus?.wesp_status || 'ready_not_installed'}`}
              onClick={() => onOpenThreatHunt('sigma')}
            />
            {byovdStatus && (
              <PosturePill
                label="BYOVD/WDAC"
                status={
                  byovdStatus.suspicious_drivers_count > 0
                    ? `${byovdStatus.suspicious_drivers_count} HIT`
                    : byovdStatus.hvci_enabled
                      ? 'HVCI ON'
                      : 'AUDIT'
                }
                active={byovdStatus.suspicious_drivers_count === 0 && byovdStatus.hvci_enabled}
                alert={byovdStatus.suspicious_drivers_count > 0}
                title={`BYOVD LOLDrivers (${byovdStatus.loldrivers_index_count} sigs) · WDAC: ${byovdStatus.wdac_posture_status}`}
                onClick={() => onOpenThreatHunt('persistence')}
              />
            )}
            {surveillanceStatus && (
              <PosturePill
                label="GUARD"
                status={
                  surveillanceStatus.clipper_rollbacks + surveillanceStatus.clickfix_detections > 0
                    ? `${surveillanceStatus.clipper_rollbacks + surveillanceStatus.clickfix_detections} BLOCKED`
                    : 'ARMED'
                }
                active={surveillanceStatus.active}
                alert={surveillanceStatus.keylogger_alerts > 0}
                title={`Anti-Surveillance Guard: ${surveillanceStatus.clipper_rollbacks} clipper rollbacks · ${surveillanceStatus.clickfix_detections} ClickFix blocks`}
                onClick={() => onTabChange('deception')}
              />
            )}
            {gpuStatus && (
              <PosturePill
                label="GPU COMPUTE"
                status={
                  gpuStatus.available && gpuStatus.enabled
                    ? `${gpuStatus.vendor.toUpperCase()} D3D11`
                    : gpuStatus.available
                      ? 'PAUSED'
                      : 'CPU FALLBACK'
                }
                active={gpuStatus.available && gpuStatus.enabled}
                title={`GPU Offload: ${gpuStatus.adapter_name} (${gpuStatus.dedicated_vram_mb} MiB VRAM · ${gpuStatus.shader_model}) · Offloaded ${gpuStatus.total_mb_gpu_scanned.toFixed(1)} MiB · EcoQoS E-Core: ${gpuStatus.cpu_efficiency.eco_qos_applied ? 'ON' : 'PENDING'}`}
                onClick={() => onTabChange('edr')}
              />
            )}
            {desktopStatus?.tray_active && (
              <PosturePill
                label="RUST TRAY"
                status={desktopStatus.autostart_enabled ? 'AUTOSTART' : 'ACTIVE'}
                active
                title={`Native Rust Desktop Host (PID ${desktopStatus.pid ?? '—'}) · Hidden Icons tray active · Windows Login Autostart: ${desktopStatus.autostart_enabled ? 'ON' : 'OFF'}`}
                onClick={() => onTabChange('mullvad')}
              />
            )}
          </div>

          <div className="hidden items-center gap-2 font-mono text-[9.5px] text-zinc-500 xl:flex">
            <button
              type="button"
              onClick={() => onTabChange('edr')}
              className="flex items-center gap-1.5 rounded border border-[#1E222A] bg-[#111317] px-2 py-0.5 text-zinc-400 transition-colors hover:border-[#2F3540] hover:text-zinc-200 cursor-pointer"
              title="View unsigned running binaries in Runtime EDR"
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  kernelPosture.unsigned_process_count > 0 ? 'bg-[#C9963A]' : 'bg-[#4A9670]'
                }`}
              />
              <span>UNSIGNED PROCS</span>
              <span className="font-semibold text-zinc-200 tabular-nums">
                {kernelPosture.unsigned_process_count}
              </span>
            </button>
            <button
              type="button"
              onClick={() => onTabChange('aisoc')}
              className="flex items-center gap-1.5 rounded border border-[#1E222A] bg-[#111317] px-2 py-0.5 text-zinc-400 transition-colors hover:border-[#2F3540] hover:text-zinc-200 cursor-pointer"
              title="Configure Off-Host Alerting & Dead-Man's Switch"
            >
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  kernelPosture.alerting_configured ? 'bg-[#4A9670]' : 'bg-[#C9963A]'
                }`}
              />
              <span>OFF-HOST ALERT</span>
              <span
                className={`font-semibold ${
                  kernelPosture.alerting_configured ? 'text-[#6FB38E]' : 'text-[#D4A24C]'
                }`}
              >
                {kernelPosture.alerting_configured ? 'ARMED' : 'UNSET'}
              </span>
            </button>
          </div>
        </div>
      </div>
    </header>
  )
}

function NavTabButton({
  active,
  onClick,
  icon,
  label,
  badge,
  badgeTone,
}: {
  active: boolean
  onClick: () => void
  icon: React.ReactNode
  label: string
  badge?: string
  badgeTone: 'nominal' | 'warn' | 'critical' | 'neutral'
}) {
  const badgeCls =
    badgeTone === 'critical'
      ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
      : badgeTone === 'warn'
        ? 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
        : badgeTone === 'nominal'
          ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
          : 'border-[#22262E] bg-[#111317] text-zinc-400'

  return (
    <button
      type="button"
      onClick={onClick}
      className={`flex items-center gap-1.5 rounded px-2 py-1.5 text-[11px] font-medium transition-colors cursor-pointer ${
        active
          ? 'bg-[#1C2028] text-zinc-100'
          : 'text-zinc-400 hover:bg-[#14171D] hover:text-zinc-200'
      }`}
    >
      <span className={active ? 'text-zinc-100' : 'text-zinc-500'}>{icon}</span>
      <span>{label}</span>
      {badge && (
        <span
          className={`rounded border px-1.5 py-0.2 font-mono text-[9.5px] font-semibold tabular-nums ${badgeCls}`}
        >
          {badge}
        </span>
      )}
    </button>
  )
}

function KpiCell({
  label,
  value,
  unit,
  subtext,
  dot,
  compactValue,
}: {
  label: string
  value: string
  unit?: string
  subtext: string
  dot: 'nominal' | 'warn' | 'critical' | 'neutral'
  compactValue?: boolean
}) {
  const dotCls =
    dot === 'critical'
      ? 'bg-[#D95353]'
      : dot === 'warn'
        ? 'bg-[#C9963A]'
        : dot === 'nominal'
          ? 'bg-[#4A9670]'
          : 'bg-zinc-600'

  return (
    <div className="flex flex-col justify-between px-3.5 py-2.5">
      <div className="flex items-center justify-between gap-2">
        <span className="truncate font-mono text-[9.5px] font-medium tracking-[0.08em] text-zinc-500">
          {label}
        </span>
        <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${dotCls}`} />
      </div>
      <div className="mt-1 flex items-baseline gap-1.5 overflow-hidden">
        <span
          className={`truncate font-mono font-semibold tracking-tight text-zinc-100 tabular-nums ${
            compactValue ? 'text-[14px]' : 'text-[16px]'
          }`}
        >
          {value}
        </span>
        {unit && <span className="shrink-0 font-mono text-[10px] text-zinc-500">{unit}</span>}
      </div>
      <div className="mt-0.5 truncate font-mono text-[9.5px] tracking-wider text-zinc-500">
        {subtext}
      </div>
    </div>
  )
}

function PosturePill({
  label,
  status,
  active,
  alert,
  title,
  onClick,
}: {
  label: string
  status: string
  active: boolean
  alert?: boolean
  title: string
  onClick?: () => void
}) {
  const dotCls = alert ? 'bg-[#D95353]' : active ? 'bg-[#4A9670]' : 'bg-[#C9963A]'
  const txtCls = alert ? 'text-[#E06464]' : active ? 'text-[#6FB38E]' : 'text-[#D4A24C]'
  return (
    <button
      type="button"
      onClick={onClick}
      title={title}
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[9.5px] transition-colors cursor-pointer ${
        alert
          ? 'border-[#442328] bg-[#1B1214] hover:border-[#5C2B32]'
          : 'border-[#22262E] bg-[#111317] hover:border-[#323741] hover:bg-[#15181F]'
      }`}
    >
      <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${dotCls}`} />
      <span className="text-zinc-500">{label}</span>
      <span className={`font-semibold tabular-nums ${txtCls}`}>{status}</span>
    </button>
  )
}
