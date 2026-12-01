import { useEffect, useMemo, useState } from 'react'
import {
  Activity,
  Check,
  Copy,
  Database,
  Globe,
  Laptop,
  Network,
  Radio,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  Sparkles,
  Waypoints,
  X,
} from 'lucide-react'
import type {
  AnalyticsBucket,
  FirewallRuleResult,
  LiveNetworkResponse,
  SubjectType,
  WfpStatusSnapshot,
  WireDpiSnapshot,
  WireStatusV2,
} from '../types'
import {
  copyText,
  exposureBadgeClass,
  formatBytes,
  formatDateTime,
  formatRateKBps,
  formatTimeShort,
  riskBarClass,
  truncateText,
} from '../utils'

interface NetworkLanTabProps {
  data: LiveNetworkResponse | null
  loading: boolean
  wireDpi: WireDpiSnapshot | null
  loadingWireDpi?: boolean
  focusWireDpiTick?: number
  firewallResult: FirewallRuleResult | null
  wfpStatus?: WfpStatusSnapshot | null
  wireStatusV2?: WireStatusV2 | null
  onClearFirewallResult: () => void
  onRefresh: () => Promise<void>
  onRefreshWireDpi?: () => Promise<void>
  onRefreshWfp?: () => Promise<void>
  onRefreshWireV2?: () => Promise<void>
  onFirewallBlockIp: (ip: string) => Promise<void>
  onInvestigate: (
    subjectType: SubjectType,
    subjectId: string,
    context: Record<string, unknown>,
  ) => void
}

type NetworkSubTab = 'live' | 'vault' | 'dns' | 'lan' | 'wiredpi'

export function NetworkLanTab({
  data,
  loading,
  wireDpi,
  loadingWireDpi = false,
  focusWireDpiTick = 0,
  firewallResult,
  wfpStatus,
  wireStatusV2,
  onClearFirewallResult,
  onRefresh,
  onRefreshWireDpi,
  onRefreshWfp,
  onRefreshWireV2,
  onFirewallBlockIp,
  onInvestigate,
}: NetworkLanTabProps) {
  const [subTab, setSubTab] = useState<NetworkSubTab>('live')
  const [showWfpPanel, setShowWfpPanel] = useState(false)
  const [search, setSearch] = useState('')
  const [anomaliesOnly, setAnomaliesOnly] = useState(false)
  const [copiedFw, setCopiedFw] = useState(false)
  const [copiedJa4, setCopiedJa4] = useState<string | null>(null)

  useEffect(() => {
    if (focusWireDpiTick > 0) {
      setSubTab('wiredpi')
    }
  }, [focusWireDpiTick])

  const handleCopyFw = async (cmd: string) => {
    await copyText(cmd)
    setCopiedFw(true)
    setTimeout(() => setCopiedFw(false), 1600)
  }

  const handleCopyJa4 = async (ja4: string) => {
    await copyText(ja4)
    setCopiedJa4(ja4)
    setTimeout(() => setCopiedJa4(null), 1500)
  }

  const liveEndpoints = useMemo(() => {
    const list = data?.live_endpoints ?? []
    const q = search.trim().toLowerCase()
    return list.filter((ep) => {
      const score = ep.score ?? ep.max_score ?? 0
      if (anomaliesOnly && ep.severity !== 'anomaly' && score <= 0 && (ep.beacon_score ?? 0) < 0.4) {
        return false
      }
      if (!q) return true
      const hay = `${ep.ip} ${ep.domain ?? ''} ${ep.cloud_provider ?? ''} ${ep.org ?? ''} ${ep.country ?? ''} ${(ep.processes ?? []).join(' ')}`.toLowerCase()
      return hay.includes(q)
    })
  }, [data, search, anomaliesOnly])

  const vaultEndpoints = useMemo(() => {
    const list = data?.vault_endpoints ?? []
    const q = search.trim().toLowerCase()
    return list.filter((ep) => {
      const score = ep.max_score ?? ep.score ?? 0
      if (anomaliesOnly && ep.severity !== 'anomaly' && score <= 0 && (ep.beacon_score ?? 0) < 0.4) {
        return false
      }
      if (!q) return true
      const hay = `${ep.ip} ${ep.domain ?? ''} ${ep.cloud_provider ?? ''} ${ep.org ?? ''} ${ep.country ?? ''}`.toLowerCase()
      return hay.includes(q)
    })
  }, [data, search, anomaliesOnly])

  const dnsEntries = useMemo(() => {
    const list = data?.dns_cache ?? []
    const q = search.trim().toLowerCase()
    return list
      .filter((d) => {
        if (anomaliesOnly && !d.is_high_entropy && d.risk_score <= 0) return false
        if (!q) return true
        return `${d.entry} ${d.data ?? ''} ${d.reason ?? ''}`.toLowerCase().includes(q)
      })
      .sort((a, b) => b.entropy - a.entropy)
  }, [data, search, anomaliesOnly])

  const lanDevices = useMemo(() => {
    const list = data?.lan_devices ?? []
    const q = search.trim().toLowerCase()
    return list.filter((d) => {
      if (anomaliesOnly && d.severity !== 'anomaly') return false
      if (!q) return true
      return `${d.ip} ${d.mac ?? ''} ${d.vendor ?? ''} ${d.hostname ?? ''}`.toLowerCase().includes(q)
    })
  }, [data, search, anomaliesOnly])

  const wireDpiFlows = useMemo(() => {
    const list = wireDpi?.flows ?? []
    const q = search.trim().toLowerCase()
    return list.filter((f) => {
      if (
        anomaliesOnly &&
        !f.ja4_threat &&
        !f.cleartext_http &&
        f.beacon_score < 0.5
      ) {
        return false
      }
      if (!q) return true
      const hay = `${f.protocol} ${f.remote_ip} ${f.remote_port} ${f.sni ?? ''} ${f.ja4 ?? ''} ${f.ja4_threat ?? ''} ${f.detail}`.toLowerCase()
      return hay.includes(q)
    })
  }, [wireDpi, search, anomaliesOnly])

  const wireDpiEvents = useMemo(() => {
    const list = wireDpi?.recent_events ?? []
    const q = search.trim().toLowerCase()
    return list.filter((ev) => {
      if (anomaliesOnly && !ev.threat_flag) return false
      if (!q) return true
      const hay = `${ev.protocol} ${ev.direction} ${ev.remote_ip} ${ev.remote_port} ${ev.detail} ${ev.ja4 ?? ''} ${ev.threat_flag ?? ''}`.toLowerCase()
      return hay.includes(q)
    })
  }, [wireDpi, search, anomaliesOnly])

  const exposedPorts = useMemo(() => {
    const list = data?.listening_ports ?? []
    return [...list].sort((a, b) => {
      const aAll = a.exposure === 'ALL_INTERFACES' ? 1 : 0
      const bAll = b.exposure === 'ALL_INTERFACES' ? 1 : 0
      if (aAll !== bAll) return bAll - aAll
      return (b.risk_score ?? 0) - (a.risk_score ?? 0) || a.port - b.port
    })
  }, [data])

  const exposedCount = exposedPorts.filter((p) => p.exposure === 'ALL_INTERFACES').length

  return (
    <div className="space-y-4">
      {/* Firewall Rule Generation / Applied Feedback Banner */}
      {firewallResult && (
        <section className="obsidian-panel-elevated rounded-md border-l-2 border-l-[#C9963A] p-3.5 font-mono text-[11px]">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Shield className="h-4 w-4 text-[#D4A24C]" />
              <span className="font-semibold text-zinc-100">
                WINDOWS DEFENDER FIREWALL RULE · {firewallResult.ip}
              </span>
              <span
                className={`rounded border px-1.5 py-0.5 text-[9.5px] font-semibold uppercase ${
                  firewallResult.applied || firewallResult.status === 'applied'
                    ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                    : 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                }`}
              >
                {firewallResult.status.replace(/_/g, ' ')}
              </span>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => handleCopyFw(firewallResult.powershell_cmd)}
                className="flex items-center gap-1 rounded border border-[#2F3540] bg-[#181C23] px-2.5 py-1 text-[10px] text-zinc-200 hover:text-white cursor-pointer"
              >
                {copiedFw ? <Check className="h-3 w-3 text-[#6FB38E]" /> : <Copy className="h-3 w-3" />}
                <span>{copiedFw ? 'COPIED PS1' : 'COPY POWERSHELL'}</span>
              </button>
              <button
                type="button"
                onClick={onClearFirewallResult}
                className="rounded p-1 text-zinc-500 hover:text-zinc-200 cursor-pointer"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
          {firewallResult.message && (
            <div className="mt-1.5 text-[10.5px] text-zinc-400">{firewallResult.message}</div>
          )}
          {(firewallResult.backend || firewallResult.wfp_filter_id != null || firewallResult.latency_ms != null) && (
            <div className="mt-1.5 flex flex-wrap items-center gap-2 text-[9.5px] text-zinc-400">
              {firewallResult.backend && (
                <span className="rounded border border-[#24382E] bg-[#141A17] px-1.5 py-0.5 text-[#6FB38E]">
                  BACKEND: {firewallResult.backend.toUpperCase()}
                </span>
              )}
              {firewallResult.wfp_filter_id != null && (
                <span className="rounded border border-[#272C35] bg-[#111317] px-1.5 py-0.5 text-zinc-300 tabular-nums">
                  WFP FILTER ID: #{firewallResult.wfp_filter_id}
                </span>
              )}
              {firewallResult.latency_ms != null && (
                <span className="rounded border border-[#272C35] bg-[#111317] px-1.5 py-0.5 text-zinc-400 tabular-nums">
                  ENFORCED IN {firewallResult.latency_ms.toFixed(2)} ms
                </span>
              )}
            </div>
          )}
          <pre className="mt-2 overflow-x-auto rounded border border-[#22262E] bg-[#090A0C] px-3 py-2 text-[10.5px] text-zinc-200">
            {firewallResult.powershell_cmd}
          </pre>
        </section>
      )}

      {/* v2.0 Wave 1: Native WFP Kernel Filtering & Live Drop Feed */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2">
          <div className="flex flex-wrap items-center gap-2">
            <ShieldAlert className="h-3.5 w-3.5 text-[#6FB38E]" />
            <span className="text-[10.5px] font-semibold tracking-[0.11em] text-zinc-200 uppercase">
              Native WFP Firewall &amp; Drop Stream
            </span>
            <span
              className={`rounded border px-1.5 py-0.2 font-mono text-[9px] font-semibold uppercase ${
                wfpStatus?.session_active
                  ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                  : 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
              }`}
            >
              {wfpStatus?.backend || 'netsh_fallback'} ·{' '}
              {wfpStatus?.session_active ? 'WFP SESSION ACTIVE' : 'ADMIN ELEVATION FOR NATIVE WFP'}
            </span>
            <span className="rounded border border-[#272C35] bg-[#0B0D10] px-1.5 py-0.2 font-mono text-[9px] text-zinc-400 tabular-nums">
              {wfpStatus?.active_filter_count ?? 0} FILTERS · {wfpStatus?.tracebox_drops_observed ?? 0} DROPS ·{' '}
              {(wfpStatus?.avg_enforcement_ms ?? 0).toFixed(1)}ms AVG
            </span>
          </div>
          <div className="flex items-center gap-2">
            {onRefreshWfp && (
              <button
                type="button"
                onClick={() => void onRefreshWfp()}
                className="flex items-center gap-1 rounded border border-[#2B303A] bg-[#181C23] px-2 py-0.5 font-mono text-[9.5px] text-zinc-300 hover:bg-[#222731] cursor-pointer"
              >
                <RefreshCw className="h-2.5 w-2.5" />
                <span>SYNC WFP</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => setShowWfpPanel((v) => !v)}
              className="rounded border border-[#2B303A] bg-[#181C23] px-2 py-0.5 font-mono text-[9.5px] text-zinc-300 hover:bg-[#222731] cursor-pointer"
            >
              {showWfpPanel ? 'HIDE DETAILS' : 'INSPECT FILTERS & DROPS'}
            </button>
          </div>
        </div>
        {showWfpPanel && (
          <div className="grid grid-cols-1 gap-3 bg-[#0B0D10] p-3 font-mono text-[10px] lg:grid-cols-2">
            <div className="rounded border border-[#1E222A] bg-[#111317] p-2.5">
              <div className="mb-1.5 text-[9.5px] font-semibold text-zinc-400 uppercase">
                Active WFP Filters ({wfpStatus?.active_filters.length ?? 0})
              </div>
              {!wfpStatus || wfpStatus.active_filters.length === 0 ? (
                <div className="text-zinc-500">No active tracebox WFP filters enforced in current session.</div>
              ) : (
                <div className="max-h-40 space-y-1 overflow-auto">
                  {wfpStatus.active_filters.slice(0, 12).map((flt) => (
                    <div
                      key={flt.filter_id}
                      className="flex items-center justify-between gap-2 rounded border border-[#1D2129] bg-[#0B0C0F] px-2 py-1"
                    >
                      <span className="truncate text-zinc-200">
                        #{flt.filter_id} · {flt.rule_name} ({flt.ip || flt.app_path || flt.layer})
                      </span>
                      <span className="text-zinc-500 tabular-nums">{flt.latency_ms.toFixed(1)}ms</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
            <div className="rounded border border-[#1E222A] bg-[#111317] p-2.5">
              <div className="mb-1.5 text-[9.5px] font-semibold text-zinc-400 uppercase">
                Recent Kernel Drop Events ({wfpStatus?.recent_drops.length ?? 0})
              </div>
              {!wfpStatus || wfpStatus.recent_drops.length === 0 ? (
                <div className="text-zinc-500">No WFP drop events observed yet (FWPM_NET_EVENT_TYPE_CLASSIFY_DROP).</div>
              ) : (
                <div className="max-h-40 space-y-1 overflow-auto">
                  {wfpStatus.recent_drops.slice(0, 12).map((d, idx) => (
                    <div
                      key={`${d.filter_id}_${idx}`}
                      className="flex items-center justify-between gap-2 rounded border border-[#442328] bg-[#181214] px-2 py-1 text-zinc-300"
                    >
                      <span className="truncate">
                        {d.direction} {d.remote_ip || '0.0.0.0'}:{d.remote_port} ({d.tracebox_rule_name || `F#${d.filter_id}`})
                      </span>
                      <span className="text-zinc-500">{formatTimeShort(d.ts)}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </section>

      {/* Top Row: Pure SVG Geo/Provider Bar Charts + Real Listening Port Exposure Audit */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="xl:col-span-3">
          <HorizontalBarChartCard
            title="Top Countries · Geo Egress"
            subtitle="NETPULSE VAULT DISTRIBUTION"
            buckets={data?.analytics.by_country ?? []}
            accent="#8C94A3"
          />
        </div>
        <div className="xl:col-span-4">
          <HorizontalBarChartCard
            title="Top Cloud Providers / ASNs"
            subtitle="REAL ENDPOINT ATTRIBUTION"
            buckets={data?.analytics.by_provider ?? []}
            accent="#C9963A"
          />
        </div>

        {/* Listening Port Exposure Audit Table */}
        <section className="obsidian-panel rounded-md overflow-hidden xl:col-span-5 flex flex-col">
          <div className="flex items-center justify-between border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
            <div className="flex items-center gap-2">
              <Waypoints className="h-3.5 w-3.5 text-zinc-400" />
              <div>
                <h2 className="text-[11px] font-semibold tracking-[0.11em] text-zinc-200 uppercase">
                  Listening Port Exposure Audit
                </h2>
                <p className="font-mono text-[9.5px] text-zinc-500">
                  REAL WINDOWS TCP LISTENERS · 0.0.0.0 SURFACE CHECK
                </p>
              </div>
            </div>
            <span
              className={`rounded border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold tabular-nums ${
                exposedCount > 0
                  ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                  : 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
              }`}
            >
              {exposedCount} ALL-IFACE / {exposedPorts.length} TOTAL
            </span>
          </div>

          <div className="max-h-[214px] flex-1 overflow-auto bg-[#0B0D10]">
            <table className="w-full text-left font-mono text-[10.5px]">
              <thead className="sticky top-0 border-b border-[#1E222A] bg-[#0D0F13] text-[9px] text-zinc-500 uppercase">
                <tr>
                  <th className="px-3 py-1.5">PORT</th>
                  <th className="px-2.5 py-1.5">BIND</th>
                  <th className="px-2.5 py-1.5">PROCESS</th>
                  <th className="px-2.5 py-1.5">EXPOSURE</th>
                  <th className="px-3 py-1.5">AUDIT NOTE</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1B1F27]">
                {exposedPorts.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-3 py-8 text-center text-zinc-500">
                      Loading real listening sockets…
                    </td>
                  </tr>
                ) : (
                  exposedPorts.map((lp, idx) => (
                    <tr
                      key={`${lp.port}_${lp.address}_${idx}`}
                      className={
                        lp.exposure === 'ALL_INTERFACES' &&
                        [3389, 445, 135, 5985, 139].includes(lp.port)
                          ? 'bg-[#191315]'
                          : 'hover:bg-[#15181F]'
                      }
                    >
                      <td className="whitespace-nowrap px-3 py-1.5 font-semibold text-zinc-100 tabular-nums">
                        {lp.protocol || 'TCP'} {lp.port}
                      </td>
                      <td className="whitespace-nowrap px-2.5 py-1.5 text-zinc-400 tabular-nums">
                        {lp.address}
                      </td>
                      <td className="max-w-[110px] truncate px-2.5 py-1.5 text-zinc-300">
                        {lp.process_name}
                        {lp.pid ? ` (${lp.pid})` : ''}
                      </td>
                      <td className="whitespace-nowrap px-2.5 py-1.5">
                        <span
                          className={`rounded border px-1.5 py-0.2 text-[8.5px] font-semibold ${exposureBadgeClass(
                            lp.exposure,
                          )}`}
                        >
                          {lp.exposure}
                        </span>
                      </td>
                      <td className="max-w-[180px] truncate px-3 py-1.5 text-[9.5px] text-zinc-400" title={lp.risk_note}>
                        {lp.risk_note || 'Nominal listener'}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      {/* Main 5-Sub-View Network, LAN & Native Wire DPI Explorer */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
          <div className="flex flex-wrap items-center gap-1 rounded border border-[#22262E] bg-[#0A0B0D] p-0.5">
            <SubTabBtn
              active={subTab === 'live'}
              onClick={() => setSubTab('live')}
              icon={<Radio className="h-3 w-3" />}
              label={`LIVE ENDPOINTS (${data?.live_endpoints.length ?? 0})`}
            />
            <SubTabBtn
              active={subTab === 'vault'}
              onClick={() => setSubTab('vault')}
              icon={<Database className="h-3 w-3" />}
              label={`HISTORICAL VAULT (${data?.vault_endpoints.length ?? 0})`}
            />
            <SubTabBtn
              active={subTab === 'dns'}
              onClick={() => setSubTab('dns')}
              icon={<Globe className="h-3 w-3" />}
              label={`DNS CACHE ENTROPY (${data?.dns_cache.length ?? 0})`}
            />
            <SubTabBtn
              active={subTab === 'lan'}
              onClick={() => setSubTab('lan')}
              icon={<Network className="h-3 w-3" />}
              label={`LAN ASSETS (${data?.lan_devices.length ?? 0})`}
            />
            <SubTabBtn
              active={subTab === 'wiredpi'}
              onClick={() => setSubTab('wiredpi')}
              icon={<Activity className="h-3 w-3" />}
              label={`NATIVE WIRE DPI & JA4 (${wireDpi?.flows.length ?? 0})`}
              dot={
                (wireDpi?.ja4_threat_hits ?? 0) > 0
                  ? 'critical'
                  : wireDpi?.capture_mode === 'RawPacketActive'
                    ? 'nominal'
                    : 'warn'
              }
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setAnomaliesOnly((v) => !v)}
              className={`flex items-center gap-1.5 rounded border px-2.5 py-1 font-mono text-[10px] font-medium cursor-pointer ${
                anomaliesOnly
                  ? 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                  : 'border-[#272C35] bg-[#14171D] text-zinc-400 hover:text-zinc-200'
              }`}
            >
              <ShieldAlert className="h-3 w-3" />
              <span>ANOMALIES / HIGH ENTROPY</span>
            </button>

            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1.5 h-3.5 w-3.5 text-zinc-500" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={
                  subTab === 'wiredpi'
                    ? 'Filter IP, SNI, JA4, protocol…'
                    : 'Filter IP, ASN, domain, MAC…'
                }
                className="w-48 rounded border border-[#272C35] bg-[#0A0B0D] py-1 pl-8 pr-3 font-mono text-[10.5px] text-zinc-200 placeholder:text-zinc-600 focus:border-zinc-500 focus:outline-none sm:w-56"
              />
            </div>

            <button
              type="button"
              disabled={loading || loadingWireDpi}
              onClick={() => {
                void onRefresh()
                if (onRefreshWireDpi) void onRefreshWireDpi()
              }}
              className="flex items-center gap-1 rounded border border-[#2F3540] bg-[#181C23] px-2.5 py-1 font-mono text-[10px] text-zinc-300 hover:text-white disabled:opacity-50 cursor-pointer"
            >
              <RefreshCw
                className={`h-3 w-3 ${loading || loadingWireDpi ? 'animate-spin' : ''}`}
              />
              <span>SYNC</span>
            </button>
          </div>
        </div>

        {subTab !== 'wiredpi' && (
          <div className="max-h-[500px] overflow-auto">
          {(subTab === 'live' || subTab === 'vault') && (
            <table className="w-full text-left font-mono text-[11px]">
              <thead className="sticky top-0 z-10 border-b border-[#1E222A] bg-[#0D0F13] text-[9.5px] text-zinc-500 uppercase">
                <tr>
                  <th className="px-4 py-2">REMOTE IP / DOMAIN</th>
                  <th className="px-3 py-2">ORG / CLOUD / GEO</th>
                  <th className="px-3 py-2">
                    {subTab === 'live' ? 'PROCESSES & PORTS' : 'HITS & LAST SEEN'}
                  </th>
                  <th className="px-3 py-2">RITA BEACON</th>
                  <th className="px-3 py-2">SCORE</th>
                  <th className="px-4 py-2 text-right">ACTIONS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1B1F27]">
                {(subTab === 'live' ? liveEndpoints : vaultEndpoints).length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-10 text-center text-zinc-500">
                      No matching endpoints in {subTab === 'live' ? 'live connections' : 'NetPulse historical vault'}.
                    </td>
                  </tr>
                ) : (
                  (subTab === 'live' ? liveEndpoints : vaultEndpoints).map((ep, idx) => {
                    const score = ep.score ?? ep.max_score ?? 0
                    const isAnom = ep.severity === 'anomaly' || score >= 40 || (ep.beacon_score ?? 0) >= 0.5
                    const countryDisplay = [
                      ep.city || ep.geo?.city,
                      ep.country_code || ep.geo?.countryCode || ep.country || ep.geo?.country,
                    ]
                      .filter(Boolean)
                      .join(', ')

                    return (
                      <tr
                        key={`${ep.ip}_${idx}`}
                        className={isAnom ? 'bg-[#171410] hover:bg-[#1D1913]' : 'hover:bg-[#15181F]'}
                      >
                        <td className="px-4 py-2.5 align-top">
                          <div className="font-semibold text-zinc-100 tabular-nums">{ep.ip}</div>
                          {ep.domain && (
                            <div className="max-w-xs truncate text-[10px] text-zinc-400">
                              {ep.domain}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-2.5 align-top">
                          <div className="text-zinc-300">
                            {ep.org || ep.geo?.org || ep.cloud_provider || '—'}
                          </div>
                          <div className="mt-0.5 flex flex-wrap items-center gap-1.5 text-[9.5px] text-zinc-500">
                            {countryDisplay && <span>{countryDisplay}</span>}
                            {ep.cloud_provider && (
                              <span className="rounded border border-[#272C35] bg-[#15181E] px-1 text-[9px] text-zinc-400">
                                {ep.cloud_provider}
                              </span>
                            )}
                            {ep.geo?.proxy && (
                              <span className="rounded border border-[#3D311E] bg-[#1C1812] px-1 text-[9px] text-[#D4A24C]">
                                PROXY/VPN
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="px-3 py-2.5 align-top">
                          {subTab === 'live' ? (
                            <>
                              <div className="text-zinc-200">
                                {(ep.processes ?? []).join(', ') || '—'}
                              </div>
                              <div className="text-[9.5px] text-zinc-500 tabular-nums">
                                ports: {(ep.ports ?? []).join(', ') || '—'} · hits: {ep.hit_count ?? 0}
                              </div>
                            </>
                          ) : (
                            <>
                              <div className="text-zinc-200 tabular-nums">
                                {ep.hit_count ?? ep.connection_count ?? 0} hits
                              </div>
                              <div className="text-[9.5px] text-zinc-500 tabular-nums">
                                {ep.last_seen ? formatDateTime(ep.last_seen) : 'Historical vault'}
                              </div>
                            </>
                          )}
                        </td>
                        <td className="px-3 py-2.5 align-top tabular-nums">
                          <span
                            className={
                              (ep.beacon_score ?? 0) >= 0.5
                                ? 'font-semibold text-[#D4A24C]'
                                : 'text-zinc-500'
                            }
                          >
                            {(ep.beacon_score ?? 0).toFixed(2)}
                          </span>
                        </td>
                        <td className="px-3 py-2.5 align-top tabular-nums">
                          <span
                            className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${
                              score >= 70
                                ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                                : isAnom
                                  ? 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                                  : 'border-[#272C35] bg-[#15181E] text-zinc-400'
                            }`}
                          >
                            {Math.round(score)}
                          </span>
                        </td>
                        <td className="whitespace-nowrap px-4 py-2.5 align-top text-right">
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              onClick={() => void onFirewallBlockIp(ep.ip)}
                              className="inline-flex items-center gap-1 rounded border border-[#442328] bg-[#1E1416] px-2 py-1 text-[9.5px] font-semibold text-[#E06464] hover:bg-[#29191C] cursor-pointer"
                            >
                              <Shield className="h-3 w-3" />
                              <span>FW BLOCK</span>
                            </button>
                            <button
                              type="button"
                              onClick={() =>
                                onInvestigate('ip', ep.ip, {
                                  ...ep,
                                  source_view: subTab,
                                })
                              }
                              className="inline-flex items-center gap-1 rounded border border-[#2F3540] bg-[#181C23] px-2 py-1 text-[9.5px] font-semibold text-zinc-200 hover:border-zinc-400 hover:text-white cursor-pointer"
                            >
                              <Sparkles className="h-3 w-3" />
                              <span>INVESTIGATE</span>
                            </button>
                          </div>
                        </td>
                      </tr>
                    )
                  })
                )}
              </tbody>
            </table>
          )}

          {subTab === 'dns' && (
            <table className="w-full text-left font-mono text-[11px]">
              <thead className="sticky top-0 z-10 border-b border-[#1E222A] bg-[#0D0F13] text-[9.5px] text-zinc-500 uppercase">
                <tr>
                  <th className="px-4 py-2">CACHED WINDOWS DOMAIN</th>
                  <th className="px-3 py-2">RESOLVED RECORD</th>
                  <th className="px-3 py-2">SHANNON ENTROPY</th>
                  <th className="px-3 py-2">LABEL LEN</th>
                  <th className="px-3 py-2">DGA / TUNNELING RISK</th>
                  <th className="px-4 py-2 text-right">AI SOC</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1B1F27]">
                {dnsEntries.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-10 text-center text-zinc-500">
                      No matching Windows DNS client cache entries.
                    </td>
                  </tr>
                ) : (
                  dnsEntries.map((d, idx) => (
                    <tr
                      key={`${d.entry}_${idx}`}
                      className={d.is_high_entropy ? 'bg-[#171410] hover:bg-[#1E1A14]' : 'hover:bg-[#15181F]'}
                    >
                      <td className="max-w-md truncate px-4 py-2 font-semibold text-zinc-100" title={d.entry}>
                        {d.entry}
                      </td>
                      <td className="max-w-xs truncate px-3 py-2 text-zinc-400 tabular-nums">
                        {d.data || (d.resolved_ips ?? []).join(', ') || '—'}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 tabular-nums">
                        <div className="flex items-center gap-2">
                          <span
                            className={`w-9 font-semibold ${
                              d.entropy >= 3.8
                                ? 'text-[#E06464]'
                                : d.entropy >= 3.4
                                  ? 'text-[#D4A24C]'
                                  : 'text-zinc-300'
                            }`}
                          >
                            {d.entropy.toFixed(2)}
                          </span>
                          <div className="h-1.5 w-16 overflow-hidden rounded-full bg-[#1C2028]">
                            <div
                              className={`h-full ${riskBarClass(Math.min(100, (d.entropy / 5) * 100))}`}
                              style={{ width: `${Math.min(100, (d.entropy / 5) * 100)}%` }}
                            />
                          </div>
                        </div>
                      </td>
                      <td className="px-3 py-2 text-zinc-400 tabular-nums">{d.label_length}</td>
                      <td className="px-3 py-2">
                        {d.is_high_entropy ? (
                          <span className="rounded border border-[#3D311E] bg-[#1C1812] px-1.5 py-0.5 text-[9.5px] font-semibold text-[#D4A24C]">
                            HIGH ENTROPY ({Math.round(d.risk_score)})
                          </span>
                        ) : (
                          <span className="text-[10px] text-zinc-500">Nominal ({Math.round(d.risk_score)})</span>
                        )}
                      </td>
                      <td className="px-4 py-2 text-right">
                        <button
                          type="button"
                          onClick={() =>
                            onInvestigate('ip', d.entry, {
                              domain: d.entry,
                              ip: d.data,
                              shannon_entropy: d.entropy,
                              label_length: d.label_length,
                              risk_score: d.risk_score,
                              reason: d.reason,
                            })
                          }
                          className="inline-flex items-center gap-1 rounded border border-[#2F3540] bg-[#181C23] px-2 py-1 text-[9.5px] font-semibold text-zinc-200 hover:border-zinc-400 hover:text-white cursor-pointer"
                        >
                          <Sparkles className="h-3 w-3" />
                          <span>INVESTIGATE</span>
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          )}

          {subTab === 'lan' && (
            <table className="w-full text-left font-mono text-[11px]">
              <thead className="sticky top-0 z-10 border-b border-[#1E222A] bg-[#0D0F13] text-[9.5px] text-zinc-500 uppercase">
                <tr>
                  <th className="px-4 py-2">LAN IP</th>
                  <th className="px-3 py-2">MAC ADDRESS</th>
                  <th className="px-3 py-2">VENDOR / OUI</th>
                  <th className="px-3 py-2">HOSTNAME / mDNS</th>
                  <th className="px-3 py-2">ROLE / STATUS</th>
                  <th className="px-4 py-2 text-right">AI SOC</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1B1F27]">
                {lanDevices.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-10 text-center text-zinc-500">
                      No matching local LAN assets discovered.
                    </td>
                  </tr>
                ) : (
                  lanDevices.map((dev, idx) => {
                    const isSelf = Boolean(dev.isSelf || dev.is_self)
                    const isGw = Boolean(dev.isGateway || dev.is_gateway)
                    return (
                      <tr
                        key={`${dev.ip}_${dev.mac ?? idx}`}
                        className={isSelf ? 'bg-[#171B22]' : 'hover:bg-[#15181F]'}
                      >
                        <td className="px-4 py-2 font-semibold text-zinc-100 tabular-nums">
                          <span className="inline-flex items-center gap-1.5">
                            {isSelf && <Laptop className="h-3 w-3 text-[#6FB38E]" />}
                            {dev.ip}
                          </span>
                        </td>
                        <td className="px-3 py-2 text-zinc-500 tabular-nums">{dev.mac || '—'}</td>
                        <td className="px-3 py-2 text-zinc-300">{dev.vendor || 'Unknown'}</td>
                        <td className="px-3 py-2 text-zinc-300">{dev.hostname || '—'}</td>
                        <td className="px-3 py-2">
                          {isSelf ? (
                            <span className="rounded border border-[#24382E] bg-[#141A17] px-1.5 py-0.5 text-[9.5px] font-semibold text-[#6FB38E]">
                              THIS HOST
                            </span>
                          ) : isGw ? (
                            <span className="rounded border border-[#323741] bg-[#181B21] px-1.5 py-0.5 text-[9.5px] font-semibold text-zinc-200">
                              GATEWAY
                            </span>
                          ) : (
                            <span className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.5 text-[9.5px] text-zinc-400 uppercase">
                              {dev.severity || dev.status || 'observed'}
                            </span>
                          )}
                        </td>
                        <td className="px-4 py-2 text-right">
                          <button
                            type="button"
                            onClick={() =>
                              onInvestigate('lan_device', dev.ip, { ...dev })
                            }
                            className="inline-flex items-center gap-1 rounded border border-[#2F3540] bg-[#181C23] px-2 py-1 text-[9.5px] font-semibold text-zinc-200 hover:border-zinc-400 hover:text-white cursor-pointer"
                          >
                            <Sparkles className="h-3 w-3" />
                            <span>INVESTIGATE</span>
                          </button>
                        </td>
                      </tr>
                    )
                  })
                )}
              </tbody>
            </table>
          )}
          </div>
        )}

        {/* Sub-Tab 5: Native In-Process Rust Wire DPI & FoxIO JA4 */}
        {subTab === 'wiredpi' && (
          <div className="bg-[#0B0D10]">
            {/* Capture Mode Banner & Telemetry Strip */}
            <div className="border-b border-[#1E222A] bg-[#0B0C0F]">
              <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2.5 font-mono text-[10.5px]">
                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[9.5px] font-semibold uppercase ${
                      wireDpi?.capture_mode === 'RawPacketActive'
                        ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                        : 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                    }`}
                  >
                    <span
                      className={`h-1.5 w-1.5 rounded-full ${
                        wireDpi?.capture_mode === 'RawPacketActive'
                          ? 'bg-[#4A9670]'
                          : 'bg-[#C9963A]'
                      }`}
                    />
                    <span>
                      {wireDpi?.capture_mode === 'RawPacketActive'
                        ? 'RAW PACKET ACTIVE · WINSOCK2 SIO_RCVALL'
                        : wireDpi?.capture_mode || 'SOCKET FALLBACK (NEEDS ADMIN)'}
                    </span>
                  </span>
                  {wireDpi?.local_ip && (
                    <span className="rounded border border-[#22262E] bg-[#111317] px-2 py-0.5 text-[9.5px] text-zinc-300 tabular-nums">
                      NIC {wireDpi.local_ip}
                    </span>
                  )}
                </div>

                {wireDpi?.capture_mode !== 'RawPacketActive' && (
                  <span className="text-[10px] text-zinc-400">
                    Run{' '}
                    <code className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.5 text-[#D4A24C]">
                      setup-hardening.cmd
                    </code>{' '}
                    to activate native Winsock2 <code className="text-zinc-200">SIO_RCVALL</code> raw capture with zero external daemon.
                  </span>
                )}
              </div>

              <div className="grid grid-cols-2 divide-y divide-[#1D2027] border-t border-[#1E222A] sm:grid-cols-3 lg:grid-cols-6 lg:divide-x lg:divide-y-0">
                <div className="px-4 py-2">
                  <div className="font-mono text-[9px] tracking-wider text-zinc-500 uppercase">
                    Live Packets
                  </div>
                  <div className="mt-0.5 font-mono text-[15px] font-semibold text-zinc-100 tabular-nums">
                    {(wireDpi?.total_packets ?? 0).toLocaleString()}
                  </div>
                </div>
                <div className="px-4 py-2">
                  <div className="font-mono text-[9px] tracking-wider text-zinc-500 uppercase">
                    Wire TX / RX
                  </div>
                  <div className="mt-0.5 font-mono text-[15px] font-semibold text-zinc-100 tabular-nums">
                    {formatRateKBps(wireDpi?.tx_bps)} / {formatRateKBps(wireDpi?.rx_bps)}{' '}
                    <span className="text-[10px] font-normal text-zinc-500">KB/s</span>
                  </div>
                </div>
                <div className="px-4 py-2">
                  <div className="font-mono text-[9px] tracking-wider text-zinc-500 uppercase">
                    TLS SNI Parsed
                  </div>
                  <div className="mt-0.5 font-mono text-[15px] font-semibold text-zinc-100 tabular-nums">
                    {wireDpi?.tls_sni_count ?? 0}
                  </div>
                </div>
                <div className="px-4 py-2">
                  <div className="font-mono text-[9px] tracking-wider text-zinc-500 uppercase">
                    FoxIO JA4 Count
                  </div>
                  <div className="mt-0.5 font-mono text-[15px] font-semibold text-[#6FB38E] tabular-nums">
                    {wireDpi?.ja4_count ?? 0}
                  </div>
                </div>
                <div className="px-4 py-2">
                  <div className="font-mono text-[9px] tracking-wider text-zinc-500 uppercase">
                    JA4 Threat Hits
                  </div>
                  <div
                    className={`mt-0.5 font-mono text-[15px] font-semibold tabular-nums ${
                      (wireDpi?.ja4_threat_hits ?? 0) > 0 ? 'text-[#E06464]' : 'text-[#6FB38E]'
                    }`}
                  >
                    {wireDpi?.ja4_threat_hits ?? 0}
                  </div>
                </div>
                <div className="px-4 py-2">
                  <div className="font-mono text-[9px] tracking-wider text-zinc-500 uppercase">
                    Wire DNS Queries
                  </div>
                  <div className="mt-0.5 font-mono text-[15px] font-semibold text-zinc-100 tabular-nums">
                    {wireDpi?.wire_dns_count ?? 0}
                  </div>
                </div>
              </div>

              {/* v2.0 Wave 2 Wire DPI v2 Telemetry Strip */}
              {wireStatusV2 && (
                <div className="border-t border-[#1E222A] bg-[#0B0D10] px-4 py-2.5 font-mono text-[10px] space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.5 text-zinc-200">
                        BACKEND: {wireStatusV2.backend}
                      </span>
                      <span
                        className={`rounded border px-1.5 py-0.5 ${
                          wireStatusV2.pktmon_active || wireStatusV2.sio_rcvall_active
                            ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                            : 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                        }`}
                      >
                        PKTMON: {wireStatusV2.pktmon_active ? 'ON' : 'OFF'} · SIO_RCVALL:{' '}
                        {wireStatusV2.sio_rcvall_active ? 'ON' : 'OFF'}
                      </span>
                      <span className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.5 text-zinc-300 tabular-nums">
                        QUIC v1/v2: {wireStatusV2.quic_v1_count}/{wireStatusV2.quic_v2_count} (DEC{' '}
                        {wireStatusV2.quic_initial_decrypted})
                      </span>
                      <span className="rounded border border-[#24382E] bg-[#141A17] px-1.5 py-0.5 text-[#6FB38E] tabular-nums">
                        PQC MLKEM768: {wireStatusV2.pqc_x25519mlkem768_count}/{wireStatusV2.pqc_client_hellos}
                      </span>
                      <span className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.5 text-zinc-300 tabular-nums">
                        JA4-PROC MISMATCH: {wireStatusV2.ja4_mismatch_alerts} · LOTS:{' '}
                        {wireStatusV2.lots_exfiltration_alerts} · SHADOW-DOH:{' '}
                        {wireStatusV2.shadow_doh_alerts} · RTT PROXY:{' '}
                        {wireStatusV2.rtt_proxy_anomalies} (MAX {wireStatusV2.max_rtt_ratio.toFixed(1)}x)
                      </span>
                    </div>
                    {onRefreshWireV2 && (
                      <button
                        type="button"
                        onClick={() => void onRefreshWireV2()}
                        className="rounded border border-[#2B303A] bg-[#181C23] px-2 py-0.5 text-[9.5px] text-zinc-300 hover:bg-[#222731] cursor-pointer"
                      >
                        SYNC WIRE v2
                      </button>
                    )}
                  </div>
                  {wireStatusV2.alerts.length > 0 && (
                    <div className="space-y-1">
                      {wireStatusV2.alerts.slice(0, 5).map((al) => (
                        <div
                          key={al.id}
                          className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#442328] bg-[#181214] px-2.5 py-1 text-[10px]"
                        >
                          <span className="font-semibold text-[#E06464]">
                            [{al.category.toUpperCase()}] {al.title}
                          </span>
                          <span className="text-zinc-400">
                            {al.process_name || 'unknown'} → {al.remote_ip}:{al.remote_port} ({al.mitre})
                          </span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>

            {/* Captured Wire DPI Flows Table */}
            <div className="max-h-[360px] overflow-auto">
              <table className="w-full text-left font-mono text-[11px]">
                <thead className="sticky top-0 z-10 border-b border-[#1E222A] bg-[#0D0F13] text-[9.5px] text-zinc-500 uppercase">
                  <tr>
                    <th className="px-4 py-2">PROTOCOL</th>
                    <th className="px-3 py-2">REMOTE IP:PORT</th>
                    <th className="px-3 py-2">TLS SNI</th>
                    <th className="px-3 py-2">FOXIO JA4 FINGERPRINT</th>
                    <th className="px-3 py-2">BEACON</th>
                    <th className="px-3 py-2">BYTES (TX / RX)</th>
                    <th className="px-3 py-2">DETAIL / THREAT</th>
                    <th className="px-4 py-2 text-right">ACTIONS</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1B1F27]">
                  {wireDpiFlows.length === 0 ? (
                    <tr>
                      <td colSpan={8} className="px-4 py-10 text-center text-zinc-500">
                        {wireDpi?.capture_mode === 'RawPacketActive'
                          ? 'Native Winsock2 SIO_RCVALL active — waiting for matching TCP/UDP/TLS/DNS wire flows…'
                          : 'No raw wire DPI flows captured yet. Launch with setup-hardening.cmd to stream native TLS SNI & FoxIO JA4 flows directly in Rust.'}
                      </td>
                    </tr>
                  ) : (
                    wireDpiFlows.map((f, idx) => {
                      const hasThreat = Boolean(f.ja4_threat)
                      const isWarn = f.cleartext_http || f.beacon_score >= 0.5
                      return (
                        <tr
                          key={`${f.protocol}_${f.remote_ip}_${f.remote_port}_${f.local_port}_${idx}`}
                          className={
                            hasThreat
                              ? 'bg-[#191315] hover:bg-[#20171A]'
                              : isWarn
                                ? 'bg-[#171410] hover:bg-[#1D1913]'
                                : 'hover:bg-[#15181F]'
                          }
                        >
                          <td className="whitespace-nowrap px-4 py-2 align-top">
                            <div className="flex items-center gap-1.5">
                              <span
                                className={`rounded border px-1.5 py-0.2 text-[9px] font-semibold uppercase ${
                                  f.protocol.toUpperCase() === 'TLS'
                                    ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                                    : f.cleartext_http
                                      ? 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                                      : 'border-[#272C35] bg-[#14171D] text-zinc-300'
                                }`}
                              >
                                {f.protocol}
                              </span>
                              <span className="text-[9px] text-zinc-500 uppercase">
                                {f.direction}
                              </span>
                            </div>
                            {f.cleartext_http && (
                              <div className="mt-1">
                                <span className="rounded border border-[#3D311E] bg-[#1C1812] px-1 py-0.2 text-[8.5px] font-semibold text-[#D4A24C]">
                                  CLEARTEXT HTTP
                                </span>
                              </div>
                            )}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2 align-top tabular-nums">
                            <div className="font-semibold text-zinc-100">
                              {f.remote_ip}:{f.remote_port}
                            </div>
                            <div className="text-[9.5px] text-zinc-500">
                              local :{f.local_port} · {f.packet_count} pkts
                            </div>
                          </td>
                          <td className="max-w-[200px] truncate px-3 py-2 align-top text-zinc-200" title={f.sni ?? ''}>
                            {f.sni || <span className="text-zinc-600">—</span>}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2 align-top">
                            {f.ja4 ? (
                              <button
                                type="button"
                                onClick={() => void handleCopyJa4(f.ja4!)}
                                title={`Copy FoxIO JA4 fingerprint: ${f.ja4}`}
                                className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[9.5px] font-medium cursor-pointer ${
                                  hasThreat
                                    ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                                    : 'border-[#272C35] bg-[#14171D] text-zinc-200 hover:border-zinc-500'
                                }`}
                              >
                                <span>{f.ja4}</span>
                                {copiedJa4 === f.ja4 ? (
                                  <Check className="h-2.5 w-2.5 text-[#6FB38E]" />
                                ) : (
                                  <Copy className="h-2.5 w-2.5 text-zinc-500" />
                                )}
                              </button>
                            ) : (
                              <span className="text-zinc-600">—</span>
                            )}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2 align-top tabular-nums">
                            <span
                              className={
                                f.beacon_score >= 0.5
                                  ? 'font-semibold text-[#D4A24C]'
                                  : 'text-zinc-500'
                              }
                            >
                              {f.beacon_score.toFixed(2)}
                            </span>
                          </td>
                          <td className="whitespace-nowrap px-3 py-2 align-top tabular-nums">
                            <div className="text-zinc-200">
                              {formatBytes(f.tx_bytes)} / {formatBytes(f.rx_bytes)}
                            </div>
                            <div className="text-[9.5px] text-zinc-500">
                              {f.last_seen ? formatTimeShort(f.last_seen) : '—'}
                            </div>
                          </td>
                          <td className="max-w-xs px-3 py-2 align-top">
                            {f.ja4_threat && (
                              <div className="mb-1">
                                <span className="rounded border border-[#442328] bg-[#1E1416] px-1.5 py-0.2 text-[9px] font-semibold text-[#E06464] uppercase">
                                  JA4 THREAT: {f.ja4_threat}
                                </span>
                              </div>
                            )}
                            <div className="truncate text-[10px] text-zinc-400" title={f.detail}>
                              {f.detail || '—'}
                            </div>
                          </td>
                          <td className="whitespace-nowrap px-4 py-2 align-top text-right">
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() => void onFirewallBlockIp(f.remote_ip)}
                                className="inline-flex items-center gap-1 rounded border border-[#442328] bg-[#1E1416] px-2 py-1 text-[9.5px] font-semibold text-[#E06464] hover:bg-[#29191C] cursor-pointer"
                              >
                                <Shield className="h-3 w-3" />
                                <span>FW BLOCK</span>
                              </button>
                              <button
                                type="button"
                                onClick={() =>
                                  onInvestigate('ip', f.remote_ip, {
                                    ...f,
                                    ip: f.remote_ip,
                                    domain: f.sni,
                                    source_view: 'wire_dpi',
                                  })
                                }
                                className="inline-flex items-center gap-1 rounded border border-[#2F3540] bg-[#181C23] px-2 py-1 text-[9.5px] font-semibold text-zinc-200 hover:border-zinc-400 hover:text-white cursor-pointer"
                              >
                                <Sparkles className="h-3 w-3" />
                                <span>INVESTIGATE</span>
                              </button>
                            </div>
                          </td>
                        </tr>
                      )
                    })
                  )}
                </tbody>
              </table>
            </div>

            {/* Recent Wire Packet Events Feed */}
            <div className="border-t border-[#1E222A] bg-[#090A0C]">
              <div className="flex items-center justify-between border-b border-[#1E222A] bg-[#0D0F13] px-4 py-2">
                <span className="font-mono text-[9.5px] font-semibold tracking-wider text-zinc-400 uppercase">
                  Recent Wire Packet Events Feed (TLS ClientHello · JA4 · Wire DNS · Cleartext HTTP)
                </span>
                <span className="rounded border border-[#22262E] bg-[#111317] px-1.5 py-0.2 font-mono text-[9px] text-zinc-400 tabular-nums">
                  {wireDpiEvents.length} EVENTS
                </span>
              </div>
              <div className="max-h-[210px] overflow-auto">
                {wireDpiEvents.length === 0 ? (
                  <div className="px-4 py-6 text-center font-mono text-[10.5px] text-zinc-500">
                    No recent raw wire packet events in buffer.
                  </div>
                ) : (
                  <table className="w-full text-left font-mono text-[10.5px]">
                    <tbody className="divide-y divide-[#181B22]">
                      {wireDpiEvents.slice(0, 60).map((ev, idx) => (
                        <tr
                          key={`${ev.ts}_${ev.remote_ip}_${ev.remote_port}_${idx}`}
                          className={
                            ev.threat_flag
                              ? 'bg-[#191315] hover:bg-[#20171A]'
                              : 'hover:bg-[#14171D]'
                          }
                        >
                          <td className="whitespace-nowrap px-4 py-1.5 text-[10px] text-zinc-500 tabular-nums">
                            {formatTimeShort(ev.ts)}
                          </td>
                          <td className="whitespace-nowrap px-2.5 py-1.5">
                            <span className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.2 text-[9px] font-semibold text-zinc-300 uppercase">
                              {ev.protocol} · {ev.direction}
                            </span>
                          </td>
                          <td className="whitespace-nowrap px-2.5 py-1.5 text-zinc-200 tabular-nums">
                            {ev.remote_ip}:{ev.remote_port}
                          </td>
                          <td className="whitespace-nowrap px-2.5 py-1.5 text-zinc-500 tabular-nums">
                            {formatBytes(ev.bytes)}
                          </td>
                          <td className="max-w-md truncate px-2.5 py-1.5 text-zinc-300" title={ev.detail}>
                            {ev.detail || '—'}
                          </td>
                          <td className="whitespace-nowrap px-2.5 py-1.5 text-[9.5px] text-zinc-400">
                            {ev.ja4 || ''}
                          </td>
                          <td className="whitespace-nowrap px-4 py-1.5 text-right">
                            {ev.threat_flag && (
                              <span className="rounded border border-[#442328] bg-[#1E1416] px-1.5 py-0.2 text-[9px] font-semibold text-[#E06464] uppercase">
                                {ev.threat_flag}
                              </span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </div>
          </div>
        )}
      </section>
    </div>
  )
}

function HorizontalBarChartCard({
  title,
  subtitle,
  buckets,
  accent,
}: {
  title: string
  subtitle: string
  buckets: AnalyticsBucket[]
  accent: string
}) {
  const top = buckets.slice(0, 7)
  const maxVal = Math.max(1, ...top.map((b) => b.count))
  const total = top.reduce((s, b) => s + b.count, 0) || 1
  const svgH = Math.max(150, top.length * 26 + 10)

  return (
    <section className="obsidian-panel rounded-md overflow-hidden h-full flex flex-col">
      <div className="border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
        <h2 className="text-[11px] font-semibold tracking-[0.11em] text-zinc-200 uppercase">
          {title}
        </h2>
        <p className="font-mono text-[9.5px] text-zinc-500">{subtitle}</p>
      </div>

      <div className="flex-1 bg-[#0B0D10] px-3.5 py-3">
        {top.length === 0 ? (
          <div className="flex h-[170px] items-center justify-center font-mono text-[10.5px] text-zinc-500">
            No vault distribution records yet.
          </div>
        ) : (
          <svg viewBox={`0 0 340 ${svgH}`} className="block w-full h-auto select-none">
            {top.map((b, idx) => {
              const y = 8 + idx * 26
              const barW = Math.max(4, (b.count / maxVal) * 165)
              const pct = Math.round((b.count / total) * 100)
              return (
                <g key={`${b.name}_${idx}`} transform={`translate(0, ${y})`}>
                  <text
                    x={0}
                    y={12}
                    fill="#C6CCD6"
                    fontSize="9.5"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {truncateText(b.name, 16)}
                  </text>
                  <rect x={118} y={4} width={165} height={10} rx={2} fill="#161920" />
                  <rect x={118} y={4} width={barW} height={10} rx={2} fill={accent} fillOpacity="0.82" />
                  <text
                    x={338}
                    y={12}
                    textAnchor="end"
                    fill="#8C94A3"
                    fontSize="9"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {b.count} ({pct}%)
                  </text>
                </g>
              )
            })}
          </svg>
        )}
      </div>
    </section>
  )
}

function SubTabBtn({
  active,
  onClick,
  icon,
  label,
  dot,
}: {
  active: boolean
  onClick: () => void
  icon: React.ReactNode
  label: string
  dot?: 'nominal' | 'warn' | 'critical'
}) {
  const dotCls =
    dot === 'critical'
      ? 'bg-[#D95353]'
      : dot === 'nominal'
        ? 'bg-[#4A9670]'
        : dot === 'warn'
          ? 'bg-[#C9963A]'
          : ''

  return (
    <button
      type="button"
      onClick={onClick}
      className={`flex items-center gap-1.5 rounded px-2.5 py-1 font-mono text-[10px] font-medium cursor-pointer ${
        active ? 'bg-[#1F242D] text-zinc-100' : 'text-zinc-500 hover:text-zinc-300'
      }`}
    >
      {dot && <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${dotCls}`} />}
      {icon}
      <span>{label}</span>
    </button>
  )
}
