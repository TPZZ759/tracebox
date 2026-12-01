import { useMemo, useState } from 'react'
import {
  Activity,
  AlertTriangle,
  AppWindow,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Cpu,
  EyeOff,
  FolderPlus,
  Globe,
  KeyRound,
  Layers,
  Loader2,
  Lock,
  Power,
  Radio,
  RefreshCw,
  RotateCcw,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Sliders,
  Terminal,
  Trash2,
  X,
  Zap,
} from 'lucide-react'
import type {
  DesktopStatus,
  MullvadDnsUpdate,
  MullvadLocationRequest,
  MullvadObfuscationMode,
  MullvadRelayCountry,
  MullvadRelayListResponse,
  MullvadSettingsUpdate,
  MullvadSplitTunnelRequest,
  MullvadStatus,
  MullvadThreatDefenseUpdate,
  SplitProxyStatus,
  SplitProxyUpdateRequest,
} from '../types'
import { copyText, formatDateTime, formatTimeShort } from '../utils'

interface MullvadVpnTabProps {
  status: MullvadStatus | null
  loadingStatus: boolean
  statusError: string | null
  busyAction: string | null
  relays: MullvadRelayListResponse | null
  loadingRelays: boolean
  desktopStatus: DesktopStatus | null
  desktopBusyAction: string | null
  splitProxy?: SplitProxyStatus | null
  updatingSplitProxy?: boolean
  splitProxyPac?: string | null
  onRefreshSplitProxy?: () => Promise<void>
  onUpdateSplitProxy?: (req: SplitProxyUpdateRequest) => Promise<void>
  onLoadSplitProxyPac?: () => Promise<void>
  onRefreshStatus: () => Promise<void>
  onRefreshRelays: (forceRefresh?: boolean) => Promise<void>
  onConnect: () => Promise<void>
  onDisconnect: () => Promise<void>
  onReconnect: () => Promise<void>
  onRotateKey: () => Promise<void>
  onSetLocation: (req: MullvadLocationRequest) => Promise<void>
  onUpdateSettings: (req: MullvadSettingsUpdate) => Promise<void>
  onUpdateDns: (req: MullvadDnsUpdate) => Promise<void>
  onSplitTunnel: (req: MullvadSplitTunnelRequest) => Promise<void>
  onUpdateThreatDefense: (req: MullvadThreatDefenseUpdate) => Promise<void>
  onToggleAutostart: (enabled: boolean) => Promise<void>
  onHideToTray: () => Promise<void>
  onRestartEngine: () => Promise<void>
}

interface QuickLocationChip {
  id: string
  label: string
  country: string
  city: string | null
}

const QUICK_LOCATIONS: QuickLocationChip[] = [
  { id: 'au-syd', label: 'Australia (Sydney)', country: 'au', city: 'syd' },
  { id: 'au-mel', label: 'Australia (Melbourne)', country: 'au', city: 'mel' },
  { id: 'sg', label: 'Singapore', country: 'sg', city: null },
  { id: 'ch', label: 'Switzerland', country: 'ch', city: null },
  { id: 'se', label: 'Sweden', country: 'se', city: null },
  { id: 'jp', label: 'Japan', country: 'jp', city: null },
  { id: 'any', label: 'Any', country: 'any', city: null },
]

const OBFUSCATION_MODES: Array<{ id: MullvadObfuscationMode; label: string; hint: string }> = [
  { id: 'auto', label: 'auto', hint: 'Automatic transport selection' },
  { id: 'off', label: 'off', hint: 'Direct WireGuard UDP' },
  { id: 'wireguard-port', label: 'wireguard-port', hint: 'Alternate UDP port' },
  { id: 'udp2tcp', label: 'udp2tcp', hint: 'TCP encapsulation' },
  { id: 'shadowsocks', label: 'shadowsocks', hint: 'Shadowsocks wrapper' },
  { id: 'quic', label: 'quic', hint: 'QUIC/HTTP3 disguise' },
  { id: 'lwo', label: 'lwo', hint: 'Lightweight obfuscation' },
]

const FALLBACK_ENTRY_COUNTRIES: Array<{ code: string; name: string }> = [
  { code: 'se', name: 'Sweden (se)' },
  { code: 'ch', name: 'Switzerland (ch)' },
  { code: 'au', name: 'Australia (au)' },
  { code: 'sg', name: 'Singapore (sg)' },
  { code: 'jp', name: 'Japan (jp)' },
  { code: 'no', name: 'Norway (no)' },
  { code: 'nl', name: 'Netherlands (nl)' },
  { code: 'de', name: 'Germany (de)' },
  { code: 'gb', name: 'United Kingdom (gb)' },
  { code: 'us', name: 'United States (us)' },
  { code: 'any', name: 'Any Country (any)' },
]

function formatUptime(secs?: number | null): string {
  if (!secs || secs <= 0) return '—'
  const total = Math.floor(secs)
  const d = Math.floor(total / 86400)
  const h = Math.floor((total % 86400) / 3600)
  const m = Math.floor((total % 3600) / 60)
  const s = total % 60
  if (d > 0) return `${d}d ${h}h ${m}m`
  if (h > 0) return `${h}h ${m}m ${s}s`
  if (m > 0) return `${m}m ${s}s`
  return `${s}s`
}

function parseEntryCountryCode(multihopEntry?: string | null): string {
  if (!multihopEntry) return 'se'
  const cleaned = multihopEntry.trim().toLowerCase()
  const parts = cleaned.split(/\s+/)
  if (parts.length >= 2 && parts[0] === 'country') {
    return parts[1]
  }
  if (/^[a-z]{2,3}$/.test(cleaned)) return cleaned
  return 'se'
}

function basenameWin(pathStr: string): string {
  const parts = pathStr.split(/[\\/]/)
  return parts[parts.length - 1] || pathStr
}

export function MullvadVpnTab({
  status,
  loadingStatus,
  statusError,
  busyAction,
  relays,
  loadingRelays,
  desktopStatus,
  desktopBusyAction,
  splitProxy,
  updatingSplitProxy = false,
  splitProxyPac,
  onRefreshSplitProxy,
  onUpdateSplitProxy,
  onLoadSplitProxyPac,
  onRefreshStatus,
  onRefreshRelays,
  onConnect,
  onDisconnect,
  onReconnect,
  onRotateKey,
  onSetLocation,
  onUpdateSettings,
  onUpdateDns,
  onSplitTunnel,
  onUpdateThreatDefense,
  onToggleAutostart,
  onHideToTray,
  onRestartEngine,
}: MullvadVpnTabProps) {
  const [copiedKey, setCopiedKey] = useState(false)
  const [copiedIp, setCopiedIp] = useState(false)
  const [copiedPac, setCopiedPac] = useState(false)
  const [splitDomainInput, setSplitDomainInput] = useState('')
  const [relaySearch, setRelaySearch] = useState('')
  const [ownedOnly, setOwnedOnly] = useState(false)
  const [expandedCountries, setExpandedCountries] = useState<Record<string, boolean>>({})
  const [expandedCities, setExpandedCities] = useState<Record<string, boolean>>({})
  const [newAppPath, setNewAppPath] = useState('')

  const controlsDisabled = !status || !status.installed || busyAction !== null
  const isRustNative =
    desktopStatus?.runtime === 'pure-rust' || desktopStatus?.runtime === 'rust-native'
  const isPureRustV5 = desktopStatus?.runtime === 'pure-rust'

  const handleCopyKey = async () => {
    if (!status?.wg_public_key) return
    await copyText(status.wg_public_key)
    setCopiedKey(true)
    setTimeout(() => setCopiedKey(false), 1600)
  }

  const handleCopyExitIp = async () => {
    if (!status?.exit_ipv4) return
    await copyText(status.exit_ipv4)
    setCopiedIp(true)
    setTimeout(() => setCopiedIp(false), 1600)
  }

  const currentEntryCode = parseEntryCountryCode(status?.multihop_entry)

  const entryCountryOptions = useMemo(() => {
    if (relays && relays.countries.length > 0) {
      const list = relays.countries.map((c) => ({
        code: c.code.toLowerCase(),
        name: `${c.name} (${c.code.toLowerCase()})`,
      }))
      return [{ code: 'any', name: 'Any Country (any)' }, ...list]
    }
    return FALLBACK_ENTRY_COUNTRIES
  }, [relays])

  const filteredCountries = useMemo((): MullvadRelayCountry[] => {
    if (!relays?.countries) return []
    const q = relaySearch.trim().toLowerCase()
    const result: MullvadRelayCountry[] = []

    for (const country of relays.countries) {
      const countryMatch =
        q.length > 0 &&
        (country.name.toLowerCase().includes(q) || country.code.toLowerCase().includes(q))

      const matchingCities = []
      for (const city of country.cities) {
        const cityMatch =
          q.length > 0 &&
          (city.name.toLowerCase().includes(q) || city.code.toLowerCase().includes(q))

        const matchingRelays = city.relays.filter((r) => {
          if (ownedOnly && r.ownership.toLowerCase() !== 'owned') return false
          if (!q || countryMatch || cityMatch) return true
          return (
            r.hostname.toLowerCase().includes(q) ||
            r.ipv4.toLowerCase().includes(q) ||
            r.provider.toLowerCase().includes(q) ||
            r.ownership.toLowerCase().includes(q)
          )
        })

        if (matchingRelays.length > 0 || (!ownedOnly && (countryMatch || cityMatch) && city.relays.length === 0)) {
          matchingCities.push({
            ...city,
            relay_count: matchingRelays.length,
            relays: matchingRelays,
          })
        }
      }

      if (matchingCities.length > 0) {
        result.push({
          ...country,
          cities: matchingCities,
        })
      }
    }

    return result
  }, [relays, relaySearch, ownedOnly])

  const toggleCountryExpand = (code: string) => {
    setExpandedCountries((prev) => ({ ...prev, [code]: !prev[code] }))
  }

  const toggleCityExpand = (cityKey: string) => {
    setExpandedCities((prev) => ({ ...prev, [cityKey]: !prev[cityKey] }))
  }

  const dns = status?.dns_blocking ?? {
    custom_dns: false,
    block_ads: false,
    block_trackers: false,
    block_malware: false,
    block_adult_content: false,
    block_gambling: false,
    block_social_media: false,
  }

  const activeDnsCount = [
    dns.block_malware,
    dns.block_trackers,
    dns.block_ads,
    dns.block_adult_content,
    dns.block_gambling,
    dns.block_social_media,
  ].filter(Boolean).length

  const handleToggleDnsKey = async (key: keyof MullvadDnsUpdate) => {
    const next: MullvadDnsUpdate = {
      block_ads: dns.block_ads,
      block_trackers: dns.block_trackers,
      block_malware: dns.block_malware,
      block_adult_content: dns.block_adult_content,
      block_gambling: dns.block_gambling,
      block_social_media: dns.block_social_media,
      [key]: !dns[key],
    }
    await onUpdateDns(next)
  }

  const handleApplyCoreDnsPreset = async () => {
    await onUpdateDns({
      block_malware: true,
      block_trackers: true,
      block_ads: true,
      block_adult_content: dns.block_adult_content,
      block_gambling: dns.block_gambling,
      block_social_media: dns.block_social_media,
    })
  }

  const td = status?.threat_defense ?? {
    armed: false,
    auto_rotate_on_critical: true,
    auto_lockdown_on_exfil: false,
    auto_malware_dns_shield: true,
    triggered_count: 0,
    last_trigger_ts: null,
    last_trigger_reason: null,
  }

  const handleToggleThreatDefense = async (patch: Partial<MullvadThreatDefenseUpdate>) => {
    await onUpdateThreatDefense({
      armed: patch.armed ?? td.armed,
      auto_rotate_on_critical: patch.auto_rotate_on_critical ?? td.auto_rotate_on_critical,
      auto_lockdown_on_exfil: patch.auto_lockdown_on_exfil ?? td.auto_lockdown_on_exfil,
      auto_malware_dns_shield: patch.auto_malware_dns_shield ?? td.auto_malware_dns_shield,
    })
  }

  const splitTunnel = status?.split_tunnel ?? { enabled: false, excluded_apps: [] }

  const handleAddSplitApp = async (e: React.FormEvent) => {
    e.preventDefault()
    const trimmed = newAppPath.trim().replace(/^"(.*)"$/, '$1')
    if (!trimmed) return
    await onSplitTunnel({ action: 'add', app_path: trimmed })
    setNewAppPath('')
  }

  const actionLog = useMemo(() => {
    const raw = status?.action_log ?? []
    return [...raw].sort((a, b) => (b.ts || '').localeCompare(a.ts || ''))
  }, [status?.action_log])

  // Visual state classification
  const stateLabel = !status
    ? 'SYNCING'
    : !status.installed
      ? 'UNINSTALLED'
      : status.connecting
        ? 'CONNECTING'
        : status.blocked
          ? 'BLOCKED'
          : status.connected
            ? 'CONNECTED'
            : 'DISCONNECTED'

  const stateTone: 'nominal' | 'warn' | 'critical' | 'neutral' = !status
    ? 'neutral'
    : status.connected
      ? 'nominal'
      : status.connecting
        ? 'warn'
        : 'critical'

  const stateBadgeCls =
    stateTone === 'nominal'
      ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
      : stateTone === 'warn'
        ? 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
        : stateTone === 'critical'
          ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
          : 'border-[#272C35] bg-[#181B20] text-[#9EA6B3]'

  const stateDotCls =
    stateTone === 'nominal'
      ? 'bg-[#4A9670]'
      : stateTone === 'warn'
        ? 'bg-[#C9963A]'
        : stateTone === 'critical'
          ? 'bg-[#D95353]'
          : 'bg-zinc-500'

  const isQuickChipActive = (chip: QuickLocationChip): boolean => {
    if (!status) return false
    const constraint = (status.location_constraint || '').toLowerCase()
    if (chip.country === 'any') {
      return constraint === 'any' || constraint === 'any location'
    }
    if (chip.city) {
      if (status.hostname && status.hostname.toLowerCase().startsWith(`${chip.country}-${chip.city}-`)) {
        return true
      }
      return constraint.includes(chip.country) && constraint.includes(chip.city)
    }
    return (
      status.country_code?.toLowerCase() === chip.country ||
      constraint === `country ${chip.country}`
    )
  }

  return (
    <div className="space-y-4">
      {/* ====================================================================
       * ROW 1: LIVE TUNNEL COMMAND CARD
       * ==================================================================== */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1E222A] bg-[#13161B] px-4 py-3">
          <div className="flex flex-wrap items-center gap-2.5">
            <div
              className={`flex h-8 w-8 shrink-0 items-center justify-center rounded border ${
                stateTone === 'nominal'
                  ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                  : stateTone === 'warn'
                    ? 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                    : 'border-[#442328] bg-[#1E1416] text-[#E06464]'
              }`}
            >
              {status?.connected ? (
                <ShieldCheck className="h-4 w-4" />
              ) : status?.blocked ? (
                <ShieldAlert className="h-4 w-4" />
              ) : (
                <ShieldOff className="h-4 w-4" />
              )}
            </div>

            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-[11.5px] font-semibold tracking-[0.12em] text-zinc-100 uppercase">
                  Mullvad VPN · WireGuard Tunnel Command
                </h2>
                <span
                  className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wider ${stateBadgeCls}`}
                >
                  <span className={`h-1.5 w-1.5 rounded-full ${stateDotCls}`} />
                  {stateLabel}
                </span>
                {status?.lockdown_mode && (
                  <span className="rounded border border-[#442328] bg-[#1E1416] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[#E06464]">
                    LOCKDOWN KILL-SWITCH
                  </span>
                )}
                {status?.quantum_resistant && (
                  <span className="rounded border border-[#24382E] bg-[#141A17] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[#6FB38E]">
                    PQ ML-KEM
                  </span>
                )}
                {status?.daita && (
                  <span className="rounded border border-[#24382E] bg-[#141A17] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[#6FB38E]">
                    DAITA
                  </span>
                )}
                {status?.multihop && (
                  <span className="rounded border border-[#3D311E] bg-[#1C1812] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[#D4A24C]">
                    MULTIHOP
                  </span>
                )}
              </div>
              <p className="mt-0.5 font-mono text-[10px] text-zinc-500">
                HOST DAEMON:{' '}
                <span className={status?.service_running ? 'text-[#6FB38E]' : 'text-[#D4A24C]'}>
                  {status?.service_running ? 'MullvadVPN SERVICE ONLINE' : 'SERVICE STANDBY'}
                </span>
                {' · '}CLI {status?.cli_version ?? '—'}
                {status?.updated_at ? ` · SYNCED ${formatTimeShort(status.updated_at)}` : ''}
              </p>
            </div>
          </div>

          {/* Primary Tunnel Action Buttons */}
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void onConnect()}
              disabled={controlsDisabled || Boolean(status?.connected && !status?.connecting)}
              className="inline-flex items-center gap-1.5 rounded border border-[#24382E] bg-[#141A17] px-3 py-1.5 font-mono text-[10.5px] font-semibold tracking-wider text-[#6FB38E] transition-colors hover:border-[#345444] hover:bg-[#19231E] disabled:opacity-45 disabled:cursor-not-allowed cursor-pointer"
            >
              {busyAction === 'connect' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Power className="h-3.5 w-3.5" />
              )}
              <span>CONNECT</span>
            </button>

            <button
              type="button"
              onClick={() => void onDisconnect()}
              disabled={controlsDisabled || Boolean(!status?.connected && !status?.connecting)}
              className="inline-flex items-center gap-1.5 rounded border border-[#442328] bg-[#1E1416] px-3 py-1.5 font-mono text-[10.5px] font-semibold tracking-wider text-[#E06464] transition-colors hover:border-[#5D2E35] hover:bg-[#26181B] disabled:opacity-45 disabled:cursor-not-allowed cursor-pointer"
            >
              {busyAction === 'disconnect' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <ShieldOff className="h-3.5 w-3.5" />
              )}
              <span>DISCONNECT</span>
            </button>

            <button
              type="button"
              onClick={() => void onReconnect()}
              disabled={controlsDisabled}
              className="inline-flex items-center gap-1.5 rounded border border-[#3D311E] bg-[#1C1812] px-3 py-1.5 font-mono text-[10.5px] font-semibold tracking-wider text-[#D4A24C] transition-colors hover:border-[#594629] hover:bg-[#241E15] disabled:opacity-45 disabled:cursor-not-allowed cursor-pointer"
              title="Reconnect tunnel and rotate to a fresh WireGuard relay session"
            >
              {busyAction === 'reconnect' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <RotateCcw className="h-3.5 w-3.5" />
              )}
              <span>RECONNECT &amp; ROTATE</span>
            </button>

            <button
              type="button"
              onClick={() => void onRefreshStatus()}
              disabled={loadingStatus}
              title="Refresh live Mullvad daemon status"
              className="inline-flex items-center gap-1 rounded border border-[#272C35] bg-[#15181F] px-2.5 py-1.5 font-mono text-[10.5px] text-zinc-300 transition-colors hover:border-[#3A404D] hover:text-zinc-100 disabled:opacity-50 cursor-pointer"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loadingStatus ? 'animate-spin' : ''}`} />
              <span className="hidden sm:inline">SYNC</span>
            </button>
          </div>
        </div>

        {/* Error / Unreachable Daemon Notice */}
        {(statusError || status?.error || (status && !status.installed)) && (
          <div className="flex items-center gap-2 border-b border-[#3D311E] bg-[#19150F] px-4 py-2 font-mono text-[10.5px] text-[#D4A24C]">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
            <span className="truncate">
              {status && !status.installed
                ? 'Mullvad CLI (mullvad.exe) not found on this host — install Mullvad VPN to enable native WireGuard controls.'
                : status?.error || statusError}
            </span>
          </div>
        )}

        {/* Live Telemetry Grid */}
        <div className="grid grid-cols-1 divide-y divide-[#1E222A] md:grid-cols-2 lg:grid-cols-4 lg:divide-x lg:divide-y-0">
          {/* Active Relay & Location */}
          <div className="p-4">
            <div className="flex items-center justify-between font-mono text-[9.5px] tracking-[0.1em] text-zinc-500 uppercase">
              <span>ACTIVE RELAY · LOCATION</span>
              {status?.country_code && (
                <span className="rounded border border-[#272C35] bg-[#161920] px-1.5 py-0.2 text-[9px] font-semibold text-zinc-300 uppercase">
                  {status.country_code}
                </span>
              )}
            </div>
            <div className="mt-1.5 font-mono text-[15px] font-semibold text-zinc-100">
              {status?.hostname || (status?.connected ? 'Connected' : 'Tunnel Offline')}
            </div>
            <div className="mt-0.5 text-[11.5px] text-zinc-400">
              {[status?.city, status?.country].filter(Boolean).join(', ') || 'No active relay'}
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-1.5 font-mono text-[9.5px] text-zinc-500">
              <span>CONSTRAINT:</span>
              <span className="text-zinc-300">{status?.location_constraint || 'any'}</span>
            </div>
            {status?.entry_hostname && (
              <div className="mt-1 font-mono text-[9.5px] text-[#D4A24C]">
                ENTRY HOP: {status.entry_hostname}
                {status.entry_city ? ` (${status.entry_city})` : ''}
              </div>
            )}
          </div>

          {/* Exit IPv4 / IPv6 & Geo */}
          <div className="p-4">
            <div className="flex items-center justify-between font-mono text-[9.5px] tracking-[0.1em] text-zinc-500 uppercase">
              <span>EXIT IP ADDRESS</span>
              {status?.exit_ipv4 && (
                <button
                  type="button"
                  onClick={() => void handleCopyExitIp()}
                  className="inline-flex items-center gap-1 text-[9.5px] text-zinc-400 hover:text-zinc-100 cursor-pointer"
                >
                  {copiedIp ? <Check className="h-3 w-3 text-[#6FB38E]" /> : <Copy className="h-3 w-3" />}
                  <span>{copiedIp ? 'COPIED' : 'COPY'}</span>
                </button>
              )}
            </div>
            <div className="mt-1.5 font-mono text-[15px] font-semibold text-zinc-100 tabular-nums">
              {status?.exit_ipv4 || '—'}
            </div>
            <div className="mt-0.5 truncate font-mono text-[10.5px] text-zinc-400 tabular-nums">
              {status?.exit_ipv6 ? `IPv6: ${status.exit_ipv6}` : 'IPv6 exit: disabled / unassigned'}
            </div>
            <div className="mt-2 font-mono text-[9.5px] text-zinc-500 tabular-nums">
              GEO:{' '}
              <span className="text-zinc-300">
                {status?.latitude != null && status?.longitude != null
                  ? `${status.latitude.toFixed(4)}, ${status.longitude.toFixed(4)}`
                  : '—'}
              </span>
            </div>
          </div>

          {/* Endpoint Protocol & Interface */}
          <div className="p-4">
            <div className="flex items-center justify-between font-mono text-[9.5px] tracking-[0.1em] text-zinc-500 uppercase">
              <span>TUNNEL ENDPOINT · PROTO</span>
              <span className="rounded border border-[#272C35] bg-[#161920] px-1.5 py-0.2 text-[9px] font-semibold text-zinc-300 uppercase">
                {status?.protocol || 'WG'}
              </span>
            </div>
            <div className="mt-1.5 font-mono text-[14px] font-semibold text-zinc-100 tabular-nums">
              {status?.endpoint_address || '—'}
            </div>
            <div className="mt-0.5 font-mono text-[10.5px] text-zinc-400">
              INTERFACE: <span className="text-zinc-200">{status?.tunnel_interface || 'Mullvad'}</span>
            </div>
            <div className="mt-2 font-mono text-[9.5px] text-zinc-500">
              OBFUSCATION:{' '}
              <span className="font-semibold text-zinc-300 uppercase">
                {status?.obfuscation_mode || 'auto'}
              </span>
            </div>
          </div>

          {/* Active Cryptographic Posture */}
          <div className="p-4">
            <div className="font-mono text-[9.5px] tracking-[0.1em] text-zinc-500 uppercase">
              DEFENSE POSTURE SUMMARY
            </div>
            <div className="mt-2 flex flex-wrap gap-1.5 font-mono text-[9.5px]">
              <StatusChip label="PQ ML-KEM" active={Boolean(status?.quantum_resistant)} />
              <StatusChip label="DAITA" active={Boolean(status?.daita)} />
              <StatusChip
                label="LOCKDOWN"
                active={Boolean(status?.lockdown_mode)}
                tone={status?.lockdown_mode ? 'warn' : 'neutral'}
              />
              <StatusChip label="MULTIHOP" active={Boolean(status?.multihop)} />
              <StatusChip
                label={`DNS ${activeDnsCount}/6`}
                active={activeDnsCount > 0 && !dns.custom_dns}
              />
              <StatusChip
                label={td.armed ? 'GUARD ARMED' : 'GUARD IDLE'}
                active={td.armed}
              />
            </div>
            <div className="mt-2 font-mono text-[9.5px] text-zinc-500">
              LAN SHARING:{' '}
              <span className="text-zinc-300">{status?.lan_sharing ? 'ALLOWED' : 'BLOCKED'}</span>
              {' · '}AUTO-CONNECT:{' '}
              <span className="text-zinc-300">{status?.auto_connect ? 'ON' : 'OFF'}</span>
            </div>
          </div>
        </div>

        {/* WireGuard Public Key Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#1E222A] bg-[#0D0F13] px-4 py-2.5">
          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2.5">
            <span className="inline-flex items-center gap-1.5 font-mono text-[10px] font-semibold tracking-wider text-zinc-400 uppercase">
              <KeyRound className="h-3.5 w-3.5 text-zinc-400" />
              WIREGUARD PUBLIC KEY
            </span>
            <code className="max-w-full truncate rounded border border-[#22262E] bg-[#090A0C] px-2.5 py-1 font-mono text-[11px] text-zinc-200 select-all">
              {status?.wg_public_key || 'Unavailable'}
            </code>
            {status?.wg_key_created && (
              <span className="font-mono text-[10px] text-zinc-500">
                CREATED: <span className="text-zinc-400">{status.wg_key_created}</span>
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void handleCopyKey()}
              disabled={!status?.wg_public_key}
              className="inline-flex items-center gap-1.5 rounded border border-[#272C35] bg-[#14171D] px-2.5 py-1 font-mono text-[10px] font-medium text-zinc-300 transition-colors hover:border-[#3A404D] hover:text-zinc-100 disabled:opacity-40 cursor-pointer"
            >
              {copiedKey ? <Check className="h-3 w-3 text-[#6FB38E]" /> : <Copy className="h-3 w-3" />}
              <span>{copiedKey ? 'COPIED KEY' : 'COPY KEY'}</span>
            </button>

            <button
              type="button"
              onClick={() => void onRotateKey()}
              disabled={controlsDisabled}
              className="inline-flex items-center gap-1.5 rounded border border-[#323741] bg-[#191D24] px-2.5 py-1 font-mono text-[10px] font-semibold tracking-wider text-zinc-100 transition-colors hover:border-[#495160] hover:bg-[#212630] disabled:opacity-45 disabled:cursor-not-allowed cursor-pointer"
              title="Generate fresh WireGuard Curve25519 keypair via Mullvad API and reconnect"
            >
              {busyAction === 'rotate-key' ? (
                <Loader2 className="h-3 w-3 animate-spin" />
              ) : (
                <KeyRound className="h-3 w-3 text-[#D4A24C]" />
              )}
              <span>ROTATE WG KEY</span>
            </button>
          </div>
        </div>
      </section>

      {/* ====================================================================
       * ROW 2: CRYPTOGRAPHIC SHIELDS (LEFT) + GLOBAL RELAY SELECTOR (RIGHT)
       * ==================================================================== */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* ROW 2 LEFT: Cryptographic & Privacy Shield Controls */}
        <section className="obsidian-panel rounded-md overflow-hidden xl:col-span-6 flex flex-col">
          <div className="flex items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-3">
            <div className="flex items-center gap-2">
              <Sliders className="h-4 w-4 text-zinc-300" />
              <div>
                <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                  Cryptographic &amp; Privacy Shield Controls
                </h3>
                <p className="font-mono text-[9.5px] text-zinc-500">
                  LIVE MULLVAD DAEMON SETTINGS · POST-QUANTUM · DAITA · OBFUSCATION · DNS FILTER
                </p>
              </div>
            </div>
            {busyAction?.startsWith('settings') || busyAction === 'dns' ? (
              <span className="inline-flex items-center gap-1 rounded border border-[#3D311E] bg-[#1C1812] px-2 py-0.5 font-mono text-[9.5px] text-[#D4A24C]">
                <Loader2 className="h-3 w-3 animate-spin" />
                APPLYING
              </span>
            ) : null}
          </div>

          <div className="divide-y divide-[#1D2027] p-4 space-y-4">
            {/* Core WireGuard & Host Toggles */}
            <div className="space-y-2 pb-1">
              <ShieldToggleRow
                label="Lockdown Kill-Switch"
                description="Block all non-VPN internet traffic when disconnected (strict fail-closed firewall)"
                checked={Boolean(status?.lockdown_mode)}
                disabled={controlsDisabled}
                busy={busyAction === 'settings:lockdown_mode'}
                tone="critical"
                badge={status?.lockdown_mode ? 'LOCKED' : 'OFF'}
                onToggle={() =>
                  void onUpdateSettings({ lockdown_mode: !Boolean(status?.lockdown_mode) })
                }
              />

              <ShieldToggleRow
                label="Post-Quantum Resistance (ML-KEM)"
                description="Hybrid quantum-resistant WireGuard key exchange protecting against harvest-now decrypt-later"
                checked={Boolean(status?.quantum_resistant)}
                disabled={controlsDisabled}
                busy={busyAction === 'settings:quantum_resistant'}
                tone="nominal"
                badge={status?.quantum_resistant ? 'ML-KEM ON' : 'OFF'}
                onToggle={() =>
                  void onUpdateSettings({ quantum_resistant: !Boolean(status?.quantum_resistant) })
                }
              />

              <ShieldToggleRow
                label="DAITA (Anti-AI Traffic Analysis)"
                description="Defense Against AI-guided Traffic Analysis via constant-size packet padding and decoy bursts"
                checked={Boolean(status?.daita)}
                disabled={controlsDisabled}
                busy={busyAction === 'settings:daita'}
                tone="nominal"
                badge={status?.daita ? 'ACTIVE' : 'OFF'}
                onToggle={() => void onUpdateSettings({ daita: !Boolean(status?.daita) })}
              />

              {/* Multihop + Entry Country Selector */}
              <div className="rounded border border-[#1E222A] bg-[#0D0F13] p-2.5">
                <div className="flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-[12px] font-medium text-zinc-200">
                        Multihop Double-Tunnel
                      </span>
                      <span
                        className={`rounded border px-1.5 py-0.2 font-mono text-[9px] font-semibold ${
                          status?.multihop
                            ? 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                            : 'border-[#272C35] bg-[#161920] text-zinc-500'
                        }`}
                      >
                        {status?.multihop ? '2-HOP ACTIVE' : 'OFF'}
                      </span>
                    </div>
                    <p className="mt-0.5 text-[10.5px] text-zinc-500">
                      Route traffic through an entry WireGuard server before exiting at your selected location
                    </p>
                  </div>
                  <ToggleSwitch
                    checked={Boolean(status?.multihop)}
                    disabled={controlsDisabled}
                    busy={busyAction === 'settings:multihop'}
                    onChange={() =>
                      void onUpdateSettings({
                        multihop: !Boolean(status?.multihop),
                        multihop_entry_country: currentEntryCode,
                      })
                    }
                    ariaLabel="Toggle Multihop"
                  />
                </div>

                <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border-t border-[#1A1E25] pt-2">
                  <span className="font-mono text-[10px] text-zinc-400">
                    ENTRY RELAY COUNTRY:{' '}
                    <span className="text-zinc-200">{status?.multihop_entry || 'country se'}</span>
                  </span>
                  <select
                    value={currentEntryCode}
                    disabled={controlsDisabled}
                    onChange={(e) =>
                      void onUpdateSettings({
                        multihop: status?.multihop ?? true,
                        multihop_entry_country: e.target.value,
                      })
                    }
                    aria-label="Multihop Entry Country"
                    className="rounded border border-[#2A2F3A] bg-[#111317] px-2 py-1 font-mono text-[10.5px] text-zinc-200 outline-none focus:border-[#4A9670] disabled:opacity-50"
                  >
                    {entryCountryOptions.map((opt) => (
                      <option key={opt.code} value={opt.code} className="bg-[#111317] text-zinc-100">
                        {opt.name}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                <CompactToggleTile
                  label="Auto-Connect"
                  sublabel="Start at boot"
                  checked={Boolean(status?.auto_connect)}
                  disabled={controlsDisabled}
                  busy={busyAction === 'settings:auto_connect'}
                  onToggle={() =>
                    void onUpdateSettings({ auto_connect: !Boolean(status?.auto_connect) })
                  }
                />
                <CompactToggleTile
                  label="LAN Sharing"
                  sublabel="Local subnet access"
                  checked={Boolean(status?.lan_sharing)}
                  disabled={controlsDisabled}
                  busy={busyAction === 'settings:lan_sharing'}
                  onToggle={() =>
                    void onUpdateSettings({ lan_sharing: !Boolean(status?.lan_sharing) })
                  }
                />
                <CompactToggleTile
                  label="IPv6 Tunnel"
                  sublabel="Dual-stack routing"
                  checked={Boolean(status?.ipv6)}
                  disabled={controlsDisabled}
                  busy={busyAction === 'settings:ipv6'}
                  onToggle={() => void onUpdateSettings({ ipv6: !Boolean(status?.ipv6) })}
                />
              </div>
            </div>

            {/* Anti-Censorship Obfuscation Mode Selector */}
            <div className="pt-3">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[10px] font-semibold tracking-[0.1em] text-zinc-300 uppercase">
                  Anti-Censorship Obfuscation Mode
                </span>
                <span className="font-mono text-[10px] text-zinc-500">
                  ACTIVE:{' '}
                  <span className="font-semibold text-zinc-200 uppercase">
                    {status?.obfuscation_mode || 'auto'}
                  </span>
                </span>
              </div>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {OBFUSCATION_MODES.map((mode) => {
                  const isActive =
                    (status?.obfuscation_mode || 'auto').toLowerCase() === mode.id.toLowerCase()
                  return (
                    <button
                      key={mode.id}
                      type="button"
                      disabled={controlsDisabled}
                      title={mode.hint}
                      onClick={() => void onUpdateSettings({ obfuscation_mode: mode.id })}
                      className={`rounded border px-2.5 py-1 font-mono text-[10.5px] font-medium transition-colors disabled:opacity-45 cursor-pointer ${
                        isActive
                          ? mode.id === 'off'
                            ? 'border-[#3A404D] bg-[#1C2028] text-zinc-100'
                            : 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                          : 'border-[#22262E] bg-[#0D0F13] text-zinc-400 hover:border-[#323741] hover:text-zinc-200'
                      }`}
                    >
                      {mode.label}
                    </button>
                  )
                })}
              </div>
            </div>

            {/* 6 Mullvad DNS Content Blockers */}
            <div className="pt-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className="font-mono text-[10px] font-semibold tracking-[0.1em] text-zinc-300 uppercase">
                    Mullvad DNS Content Blockers
                  </span>
                  <span className="rounded border border-[#22262E] bg-[#0D0F13] px-1.5 py-0.2 font-mono text-[9.5px] text-zinc-400 tabular-nums">
                    {activeDnsCount}/6 ARMED
                  </span>
                </div>
                <button
                  type="button"
                  disabled={controlsDisabled}
                  onClick={() => void handleApplyCoreDnsPreset()}
                  className="rounded border border-[#24382E] bg-[#141A17] px-2 py-0.5 font-mono text-[9.5px] font-semibold text-[#6FB38E] transition-colors hover:border-[#345444] disabled:opacity-45 cursor-pointer"
                  title="Enable Malware + Trackers + Ads DNS blocking in one command"
                >
                  ARM CORE SHIELD (MALWARE+TRACKERS+ADS)
                </button>
              </div>

              {dns.custom_dns && (
                <div className="mt-2 rounded border border-[#3D311E] bg-[#1A1610] px-2.5 py-1.5 font-mono text-[10px] text-[#D4A24C]">
                  Custom DNS is enabled in Mullvad — toggling any blocker below switches back to Mullvad DNS filtering.
                </div>
              )}

              <div className="mt-2.5 grid grid-cols-2 gap-2 sm:grid-cols-3">
                <DnsBlockerTile
                  label="Malware"
                  active={dns.block_malware}
                  disabled={controlsDisabled}
                  onClick={() => void handleToggleDnsKey('block_malware')}
                />
                <DnsBlockerTile
                  label="Trackers"
                  active={dns.block_trackers}
                  disabled={controlsDisabled}
                  onClick={() => void handleToggleDnsKey('block_trackers')}
                />
                <DnsBlockerTile
                  label="Ads"
                  active={dns.block_ads}
                  disabled={controlsDisabled}
                  onClick={() => void handleToggleDnsKey('block_ads')}
                />
                <DnsBlockerTile
                  label="Adult"
                  active={dns.block_adult_content}
                  disabled={controlsDisabled}
                  onClick={() => void handleToggleDnsKey('block_adult_content')}
                />
                <DnsBlockerTile
                  label="Gambling"
                  active={dns.block_gambling}
                  disabled={controlsDisabled}
                  onClick={() => void handleToggleDnsKey('block_gambling')}
                />
                <DnsBlockerTile
                  label="Social"
                  active={dns.block_social_media}
                  disabled={controlsDisabled}
                  onClick={() => void handleToggleDnsKey('block_social_media')}
                />
              </div>
            </div>
          </div>
        </section>

        {/* ROW 2 RIGHT: Global Relay Location Selector */}
        <section className="obsidian-panel rounded-md overflow-hidden xl:col-span-6 flex flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-3">
            <div className="flex items-center gap-2">
              <Globe className="h-4 w-4 text-zinc-300" />
              <div>
                <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                  Global Relay Location Selector
                </h3>
                <p className="font-mono text-[9.5px] text-zinc-500 tabular-nums">
                  {relays
                    ? `${relays.total_countries} COUNTRIES · ${relays.total_relays} LIVE WIREGUARD RELAYS`
                    : 'LIVE MULLVAD RELAY DIRECTORY (/api/mullvad/relays)'}
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={() => void onRefreshRelays(true)}
              disabled={loadingRelays}
              className="inline-flex items-center gap-1.5 rounded border border-[#272C35] bg-[#14171D] px-2.5 py-1 font-mono text-[10px] text-zinc-300 hover:border-[#3A404D] hover:text-zinc-100 disabled:opacity-50 cursor-pointer"
            >
              <RefreshCw className={`h-3 w-3 ${loadingRelays ? 'animate-spin' : ''}`} />
              <span>REFRESH RELAYS</span>
            </button>
          </div>

          <div className="flex flex-1 flex-col gap-3 p-4">
            {/* Quick-Pick Location Chips */}
            <div>
              <div className="mb-1.5 font-mono text-[9.5px] tracking-[0.1em] text-zinc-500 uppercase">
                INSTANT 1-CLICK EXIT PRESETS
              </div>
              <div className="flex flex-wrap gap-1.5">
                {QUICK_LOCATIONS.map((chip) => {
                  const active = isQuickChipActive(chip)
                  return (
                    <button
                      key={chip.id}
                      type="button"
                      disabled={controlsDisabled}
                      onClick={() =>
                        void onSetLocation({
                          country: chip.country,
                          city: chip.city,
                          hostname: null,
                        })
                      }
                      className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 font-mono text-[10.5px] transition-colors disabled:opacity-45 cursor-pointer ${
                        active
                          ? 'border-[#24382E] bg-[#141A17] font-semibold text-[#6FB38E]'
                          : 'border-[#22262E] bg-[#0D0F13] text-zinc-300 hover:border-[#353C49] hover:bg-[#15181F] hover:text-zinc-100'
                      }`}
                    >
                      <span
                        className={`h-1.5 w-1.5 rounded-full ${
                          active ? 'bg-[#4A9670]' : 'bg-zinc-600'
                        }`}
                      />
                      <span>{chip.label}</span>
                    </button>
                  )
                })}
              </div>
            </div>

            {/* Search & Ownership Filter */}
            <div className="flex flex-wrap items-center gap-2">
              <div className="relative flex-1 min-w-[200px]">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
                <input
                  type="text"
                  value={relaySearch}
                  onChange={(e) => setRelaySearch(e.target.value)}
                  placeholder="Search country, city, relay hostname, IP, or provider…"
                  className="w-full rounded border border-[#252A34] bg-[#090A0C] py-1.5 pl-8 pr-7 font-mono text-[11px] text-zinc-100 placeholder:text-zinc-600 outline-none focus:border-[#4A9670]"
                />
                {relaySearch && (
                  <button
                    type="button"
                    onClick={() => setRelaySearch('')}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-zinc-500 hover:text-zinc-200 cursor-pointer"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>

              <div className="flex items-center rounded border border-[#22262E] bg-[#0A0B0D] p-0.5 font-mono text-[10px]">
                <button
                  type="button"
                  onClick={() => setOwnedOnly(false)}
                  className={`rounded px-2 py-1 cursor-pointer ${
                    !ownedOnly ? 'bg-[#1C2028] text-zinc-100' : 'text-zinc-500 hover:text-zinc-300'
                  }`}
                >
                  ALL
                </button>
                <button
                  type="button"
                  onClick={() => setOwnedOnly(true)}
                  className={`rounded px-2 py-1 cursor-pointer ${
                    ownedOnly ? 'bg-[#141A17] text-[#6FB38E]' : 'text-zinc-500 hover:text-zinc-300'
                  }`}
                >
                  OWNED ONLY
                </button>
              </div>
            </div>

            {/* Expandable Country -> City -> Server List */}
            <div className="flex-1 overflow-y-auto rounded border border-[#1E222A] bg-[#0A0B0D] max-h-[455px]">
              {loadingRelays && !relays ? (
                <div className="flex items-center justify-center gap-2 py-12 font-mono text-[11px] text-zinc-500">
                  <Loader2 className="h-4 w-4 animate-spin" />
                  <span>Loading live Mullvad WireGuard relays…</span>
                </div>
              ) : filteredCountries.length === 0 ? (
                <div className="py-12 text-center font-mono text-[11px] text-zinc-500">
                  {relays
                    ? 'No relays match the current filter.'
                    : 'Relay directory unavailable — ensure tracebox Rust host is running on 127.0.0.1:5178.'}
                </div>
              ) : (
                <div className="divide-y divide-[#181B22]">
                  {filteredCountries.map((country) => {
                    const autoExpand = relaySearch.trim().length > 0
                    const isCountryOpen = autoExpand || Boolean(expandedCountries[country.code])
                    const countryRelayTotal = country.cities.reduce(
                      (acc, ci) => acc + ci.relays.length,
                      0,
                    )
                    const isCurrentCountry =
                      status?.country_code?.toLowerCase() === country.code.toLowerCase()

                    return (
                      <div key={country.code}>
                        <div
                          className={`flex items-center justify-between gap-2 px-3 py-2 transition-colors hover:bg-[#13161C] ${
                            isCurrentCountry ? 'bg-[#111714]' : ''
                          }`}
                        >
                          <button
                            type="button"
                            onClick={() => toggleCountryExpand(country.code)}
                            className="flex min-w-0 flex-1 items-center gap-2 text-left cursor-pointer"
                          >
                            {isCountryOpen ? (
                              <ChevronDown className="h-3.5 w-3.5 shrink-0 text-zinc-400" />
                            ) : (
                              <ChevronRight className="h-3.5 w-3.5 shrink-0 text-zinc-500" />
                            )}
                            <span className="w-7 shrink-0 rounded border border-[#272C35] bg-[#15181F] py-0.5 text-center font-mono text-[9.5px] font-semibold text-zinc-300 uppercase">
                              {country.code}
                            </span>
                            <span className="truncate text-[12px] font-medium text-zinc-100">
                              {country.name}
                            </span>
                            <span className="shrink-0 font-mono text-[10px] text-zinc-500 tabular-nums">
                              {country.cities.length} {country.cities.length === 1 ? 'city' : 'cities'} ·{' '}
                              {countryRelayTotal} WG
                            </span>
                          </button>

                          <button
                            type="button"
                            disabled={controlsDisabled}
                            onClick={() =>
                              void onSetLocation({
                                country: country.code,
                                city: null,
                                hostname: null,
                              })
                            }
                            className="shrink-0 rounded border border-[#272C35] bg-[#14171D] px-2 py-0.5 font-mono text-[9.5px] font-medium text-zinc-300 hover:border-[#4A9670] hover:text-[#6FB38E] disabled:opacity-45 cursor-pointer"
                          >
                            SELECT
                          </button>
                        </div>

                        {isCountryOpen && (
                          <div className="border-t border-[#161920] bg-[#0C0E12] pl-5">
                            {country.cities.map((city) => {
                              const cityKey = `${country.code}-${city.code}`
                              const isCityOpen = autoExpand || Boolean(expandedCities[cityKey])
                              const isCurrentCity =
                                isCurrentCountry &&
                                status?.city?.toLowerCase() === city.name.toLowerCase()

                              return (
                                <div key={cityKey} className="border-b border-[#151820] last:border-b-0">
                                  <div
                                    className={`flex items-center justify-between gap-2 px-3 py-1.5 hover:bg-[#13161C] ${
                                      isCurrentCity ? 'bg-[#121815]' : ''
                                    }`}
                                  >
                                    <button
                                      type="button"
                                      onClick={() => toggleCityExpand(cityKey)}
                                      className="flex min-w-0 flex-1 items-center gap-2 text-left cursor-pointer"
                                    >
                                      {isCityOpen ? (
                                        <ChevronDown className="h-3 w-3 shrink-0 text-zinc-400" />
                                      ) : (
                                        <ChevronRight className="h-3 w-3 shrink-0 text-zinc-500" />
                                      )}
                                      <span className="truncate text-[11.5px] text-zinc-200">
                                        {city.name}
                                      </span>
                                      <span className="font-mono text-[9.5px] text-zinc-500 uppercase">
                                        {city.code}
                                      </span>
                                      <span className="font-mono text-[9.5px] text-zinc-500 tabular-nums">
                                        ({city.relays.length})
                                      </span>
                                    </button>

                                    <button
                                      type="button"
                                      disabled={controlsDisabled}
                                      onClick={() =>
                                        void onSetLocation({
                                          country: country.code,
                                          city: city.code,
                                          hostname: null,
                                        })
                                      }
                                      className="shrink-0 rounded border border-[#242933] bg-[#13161B] px-2 py-0.5 font-mono text-[9.5px] text-zinc-400 hover:border-[#4A9670] hover:text-[#6FB38E] disabled:opacity-45 cursor-pointer"
                                    >
                                      USE CITY
                                    </button>
                                  </div>

                                  {isCityOpen && city.relays.length > 0 && (
                                    <div className="space-y-1 border-t border-[#151820] bg-[#090A0C] px-3 py-2">
                                      {city.relays.map((srv) => {
                                        const isActiveSrv =
                                          status?.hostname?.toLowerCase() ===
                                          srv.hostname.toLowerCase()
                                        const isOwned = srv.ownership.toLowerCase() === 'owned'
                                        return (
                                          <button
                                            key={srv.hostname}
                                            type="button"
                                            disabled={controlsDisabled}
                                            onClick={() =>
                                              void onSetLocation({
                                                country: country.code,
                                                city: city.code,
                                                hostname: srv.hostname,
                                              })
                                            }
                                            className={`flex w-full items-center justify-between gap-2 rounded border px-2.5 py-1.5 text-left font-mono text-[10.5px] transition-colors disabled:opacity-45 cursor-pointer ${
                                              isActiveSrv
                                                ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                                                : 'border-[#1C2028] bg-[#0F1115] text-zinc-300 hover:border-[#343B47] hover:bg-[#15181F]'
                                            }`}
                                          >
                                            <div className="flex min-w-0 items-center gap-2">
                                              <Server
                                                className={`h-3 w-3 shrink-0 ${
                                                  isActiveSrv ? 'text-[#6FB38E]' : 'text-zinc-500'
                                                }`}
                                              />
                                              <span className="truncate font-semibold">
                                                {srv.hostname}
                                              </span>
                                              <span className="hidden text-[9.5px] text-zinc-500 tabular-nums sm:inline">
                                                {srv.ipv4}
                                              </span>
                                            </div>
                                            <div className="flex shrink-0 items-center gap-1.5">
                                              <span className="text-[9.5px] text-zinc-400">
                                                {srv.provider}
                                              </span>
                                              <span
                                                className={`rounded border px-1.5 py-0.2 text-[8.5px] font-semibold uppercase ${
                                                  isOwned
                                                    ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                                                    : 'border-[#272C35] bg-[#181B20] text-[#9EA6B3]'
                                                }`}
                                              >
                                                {srv.ownership}
                                              </span>
                                            </div>
                                          </button>
                                        )
                                      })}
                                    </div>
                                  )}
                                </div>
                              )
                            })}
                          </div>
                        )}
                      </div>
                    )
                  })}
                </div>
              )}
            </div>
          </div>
        </section>
      </div>

      {/* ====================================================================
       * ROW 3: AUTONOMOUS DEFENSE & SPLIT-TUNNEL (LEFT) +
       *        NATIVE RUST DAEMON / TRAY & AUDIT LOG (RIGHT)
       * ==================================================================== */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* ROW 3 LEFT */}
        <div className="space-y-4 xl:col-span-6">
          {/* Autonomous Threat-Triggered Mullvad Defense */}
          <section className="obsidian-panel rounded-md overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-3">
              <div className="flex items-center gap-2">
                <Zap className="h-4 w-4 text-[#D4A24C]" />
                <div>
                  <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                    Autonomous Threat-Triggered Mullvad Defense
                  </h3>
                  <p className="font-mono text-[9.5px] text-zinc-500">
                    REACTIVE RUST BRIDGE · EDR CANARY / MEMORY / EXFIL / DNS → MULLVAD COUNTERMEASURES
                  </p>
                </div>
              </div>

              <span
                className={`rounded border px-2 py-0.5 font-mono text-[9.5px] font-semibold uppercase ${
                  td.armed
                    ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                    : 'border-[#272C35] bg-[#161920] text-zinc-400'
                }`}
              >
                {td.armed ? 'BRIDGE ARMED' : 'DISARMED'}
              </span>
            </div>

            <div className="space-y-3 p-4">
              {/* Trigger Stats Strip */}
              <div className="grid grid-cols-1 gap-2 rounded border border-[#1E222A] bg-[#0A0B0D] p-2.5 font-mono text-[10px] sm:grid-cols-3">
                <div>
                  <div className="text-[9px] text-zinc-500 uppercase">AUTO-TRIGGERS FIRED</div>
                  <div className="mt-0.5 text-[13px] font-semibold text-zinc-100 tabular-nums">
                    {td.triggered_count}
                  </div>
                </div>
                <div>
                  <div className="text-[9px] text-zinc-500 uppercase">LAST TRIGGER TIME</div>
                  <div className="mt-0.5 text-[11px] text-zinc-200 tabular-nums">
                    {td.last_trigger_ts ? formatDateTime(td.last_trigger_ts) : 'Never'}
                  </div>
                </div>
                <div>
                  <div className="text-[9px] text-zinc-500 uppercase">LAST REASON</div>
                  <div className="mt-0.5 truncate text-[11px] text-zinc-300" title={td.last_trigger_reason || ''}>
                    {td.last_trigger_reason || 'No autonomous actions yet'}
                  </div>
                </div>
              </div>

              <ShieldToggleRow
                label="Armed Master Switch"
                description="Enable automated Rust-to-Mullvad containment when tracebox fires critical host alerts"
                checked={td.armed}
                disabled={controlsDisabled}
                busy={busyAction === 'threat-defense'}
                tone="nominal"
                badge={td.armed ? 'ARMED' : 'OFF'}
                onToggle={() => void handleToggleThreatDefense({ armed: !td.armed })}
              />

              <ShieldToggleRow
                label="Auto-Rotate WG Key + Exit on Critical Alert"
                description="Rotate WireGuard keypair and switch exit session on canary trip or RWX/reflective PE detection"
                checked={td.auto_rotate_on_critical}
                disabled={controlsDisabled}
                busy={busyAction === 'threat-defense'}
                tone="warn"
                badge={td.auto_rotate_on_critical ? 'ENABLED' : 'OFF'}
                onToggle={() =>
                  void handleToggleThreatDefense({
                    auto_rotate_on_critical: !td.auto_rotate_on_critical,
                  })
                }
              />

              <ShieldToggleRow
                label="Auto-Lockdown Kill-Switch on Confirmed Exfil"
                description="Engage strict Mullvad Lockdown Mode automatically if high-confidence staging/exfiltration fires"
                checked={td.auto_lockdown_on_exfil}
                disabled={controlsDisabled}
                busy={busyAction === 'threat-defense'}
                tone="critical"
                badge={td.auto_lockdown_on_exfil ? 'ENABLED' : 'OFF'}
                onToggle={() =>
                  void handleToggleThreatDefense({
                    auto_lockdown_on_exfil: !td.auto_lockdown_on_exfil,
                  })
                }
              />

              <ShieldToggleRow
                label="Auto-Enable Malware & Tracker DNS Shield"
                description="Force Mullvad Malware + Tracker DNS blocking automatically when high-entropy DNS tunneling occurs"
                checked={td.auto_malware_dns_shield}
                disabled={controlsDisabled}
                busy={busyAction === 'threat-defense'}
                tone="nominal"
                badge={td.auto_malware_dns_shield ? 'ENABLED' : 'OFF'}
                onToggle={() =>
                  void handleToggleThreatDefense({
                    auto_malware_dns_shield: !td.auto_malware_dns_shield,
                  })
                }
              />
            </div>
          </section>

          {/* Split-Tunnel App Manager */}
          <section className="obsidian-panel rounded-md overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-3">
              <div className="flex items-center gap-2">
                <Layers className="h-4 w-4 text-zinc-300" />
                <div>
                  <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                    Split-Tunnel App Manager
                  </h3>
                  <p className="font-mono text-[9.5px] text-zinc-500">
                    BYPASS WIREGUARD FOR TRUSTED LOCAL EXECUTABLES ({splitTunnel.excluded_apps.length} EXCLUDED)
                  </p>
                </div>
              </div>

              <div className="flex items-center gap-2.5">
                {splitTunnel.excluded_apps.length > 0 && (
                  <button
                    type="button"
                    disabled={controlsDisabled}
                    onClick={() => void onSplitTunnel({ action: 'clear' })}
                    className="inline-flex items-center gap-1 rounded border border-[#442328] bg-[#1E1416] px-2 py-1 font-mono text-[9.5px] font-semibold text-[#E06464] hover:border-[#5C2D34] disabled:opacity-45 cursor-pointer"
                  >
                    <Trash2 className="h-3 w-3" />
                    <span>CLEAR ALL</span>
                  </button>
                )}
                <ToggleSwitch
                  checked={splitTunnel.enabled}
                  disabled={controlsDisabled}
                  busy={busyAction === 'split-tunnel'}
                  onChange={() =>
                    void onSplitTunnel({
                      action: splitTunnel.enabled ? 'disable' : 'enable',
                    })
                  }
                  ariaLabel="Toggle Split Tunneling"
                />
              </div>
            </div>

            <div className="space-y-3 p-4">
              <form onSubmit={(e) => void handleAddSplitApp(e)} className="flex items-center gap-2">
                <input
                  type="text"
                  value={newAppPath}
                  onChange={(e) => setNewAppPath(e.target.value)}
                  disabled={controlsDisabled}
                  placeholder="C:\Program Files\Example\app.exe"
                  className="flex-1 rounded border border-[#252A34] bg-[#090A0C] px-3 py-1.5 font-mono text-[11px] text-zinc-100 placeholder:text-zinc-600 outline-none focus:border-[#4A9670] disabled:opacity-50"
                />
                <button
                  type="submit"
                  disabled={controlsDisabled || !newAppPath.trim()}
                  className="inline-flex items-center gap-1.5 rounded border border-[#2E3440] bg-[#181C24] px-3 py-1.5 font-mono text-[10.5px] font-semibold text-zinc-100 transition-colors hover:border-[#424A59] hover:bg-[#202530] disabled:opacity-45 cursor-pointer"
                >
                  <FolderPlus className="h-3.5 w-3.5 text-[#6FB38E]" />
                  <span>ADD EXE</span>
                </button>
              </form>

              {splitTunnel.excluded_apps.length === 0 ? (
                <div className="rounded border border-[#1D2027] bg-[#0A0B0D] px-3 py-4 text-center font-mono text-[10.5px] text-zinc-500">
                  No applications excluded from the Mullvad tunnel. All host traffic routes through WireGuard.
                </div>
              ) : (
                <div className="max-h-44 space-y-1.5 overflow-y-auto rounded border border-[#1D2027] bg-[#0A0B0D] p-2">
                  {splitTunnel.excluded_apps.map((appPath) => (
                    <div
                      key={appPath}
                      className="flex items-center justify-between gap-2 rounded border border-[#1E222A] bg-[#111317] px-2.5 py-1.5"
                    >
                      <div className="min-w-0">
                        <div className="truncate font-mono text-[11px] font-semibold text-zinc-200">
                          {basenameWin(appPath)}
                        </div>
                        <div className="truncate font-mono text-[9.5px] text-zinc-500" title={appPath}>
                          {appPath}
                        </div>
                      </div>
                      <button
                        type="button"
                        disabled={controlsDisabled}
                        onClick={() => void onSplitTunnel({ action: 'remove', app_path: appPath })}
                        className="shrink-0 rounded border border-[#2C313B] bg-[#161920] px-2 py-0.5 font-mono text-[9.5px] text-zinc-400 hover:border-[#442328] hover:text-[#E06464] disabled:opacity-45 cursor-pointer"
                      >
                        REMOVE
                      </button>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </section>
        </div>

        {/* ROW 3 RIGHT */}
        <div className="space-y-4 xl:col-span-6">
          {/* Native Rust Desktop Daemon & Hidden-Icons Tray Panel */}
          <section className="obsidian-panel rounded-md overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-3">
              <div className="flex items-center gap-2">
                <AppWindow className="h-4 w-4 text-zinc-300" />
                <div>
                  <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                    Native Rust Desktop Daemon &amp; Hidden-Icons Tray
                  </h3>
                  <p className="font-mono text-[9.5px] text-zinc-500">
                    WIN32 WEBVIEW2 · TRAY-ICON · JOB-OBJECT SUPERVISOR · HKCU RUN AUTOSTART
                  </p>
                </div>
              </div>

              <span
                className={`rounded border px-2 py-0.5 font-mono text-[9.5px] font-semibold uppercase ${
                  isRustNative
                    ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                    : 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                }`}
              >
                {isRustNative ? 'RUST NATIVE' : 'WEB DEV MODE'}
              </span>
            </div>

            <div className="space-y-3 p-4">
              {/* 4-Cell Daemon Telemetry */}
              <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                <div className="rounded border border-[#1E222A] bg-[#0A0B0D] p-2.5 font-mono">
                  <div className="text-[9px] text-zinc-500 uppercase">RUST HOST PID</div>
                  <div className="mt-1 text-[13px] font-semibold text-zinc-100 tabular-nums">
                    {desktopStatus?.pid ?? '—'}
                  </div>
                  <div className="mt-0.5 text-[9.5px] text-zinc-500">
                    UP {formatUptime(desktopStatus?.rust_uptime_secs)}
                  </div>
                </div>

                <div className="rounded border border-[#1E222A] bg-[#0A0B0D] p-2.5 font-mono">
                  <div className="text-[9px] text-zinc-500 uppercase">HIDDEN ICONS TRAY</div>
                  <div
                    className={`mt-1 text-[12px] font-semibold ${
                      desktopStatus?.tray_active ? 'text-[#6FB38E]' : 'text-zinc-400'
                    }`}
                  >
                    {desktopStatus?.tray_active ? 'ACTIVE' : 'INACTIVE'}
                  </div>
                  <div className="mt-0.5 text-[9.5px] text-zinc-500">
                    {desktopStatus?.window_visible ? 'WINDOW OPEN' : 'MINIMIZED'}
                  </div>
                </div>

                <div className="rounded border border-[#1E222A] bg-[#0A0B0D] p-2.5 font-mono">
                  <div className="text-[9px] text-zinc-500 uppercase">
                    {isPureRustV5 ? 'PURE RUST ENGINE' : 'SENSOR :5178'}
                  </div>
                  <div
                    className={`mt-1 text-[12px] font-semibold uppercase ${
                      desktopStatus?.engine_supervisor.last_health_ok
                        ? 'text-[#6FB38E]'
                        : 'text-[#D4A24C]'
                    }`}
                  >
                    {isPureRustV5
                      ? 'IN-PROCESS'
                      : desktopStatus?.engine_supervisor.status || 'UNKNOWN'}
                  </div>
                  <div className="mt-0.5 text-[9.5px] text-zinc-500 tabular-nums">
                    {isPureRustV5
                      ? 'ZERO PYTHON · 100ms'
                      : `PID ${desktopStatus?.engine_supervisor.engine_pid ?? '—'} · RST ${desktopStatus?.engine_supervisor.restarts ?? 0}`}
                  </div>
                </div>

                <div className="rounded border border-[#1E222A] bg-[#0A0B0D] p-2.5 font-mono">
                  <div className="text-[9px] text-zinc-500 uppercase">ARCHITECTURE</div>
                  <div className="mt-1 text-[12px] font-semibold text-zinc-200">
                    {isPureRustV5
                      ? 'SINGLE .EXE'
                      : desktopStatus?.engine_supervisor.managed_by_rust
                        ? 'JOB OBJECT'
                        : 'EXTERNAL'}
                  </div>
                  <div className="mt-0.5 text-[9.5px] text-zinc-500">
                    {desktopStatus?.embedded_ui ? 'EMBED RAM UI' : 'VITE DEV'}
                  </div>
                </div>
              </div>

              {/* Start at Windows Login (HKCU Run) Toggle */}
              <div className="rounded border border-[#1E222A] bg-[#0D0F13] p-3">
                <div className="flex items-center justify-between gap-3">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-[12px] font-medium text-zinc-200">
                        Start at Windows Login (HKCU Run)
                      </span>
                      <span
                        className={`rounded border px-1.5 py-0.2 font-mono text-[9px] font-semibold ${
                          desktopStatus?.autostart_enabled
                            ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                            : 'border-[#272C35] bg-[#161920] text-zinc-500'
                        }`}
                      >
                        {desktopStatus?.autostart_enabled ? 'REGISTERED' : 'DISABLED'}
                      </span>
                    </div>
                    <p className="mt-0.5 text-[10.5px] text-zinc-500">
                      Launches silently in Windows Hidden Icons tray (--minimized) via{' '}
                      <code className="font-mono text-[10px] text-zinc-400">
                        HKCU\...\Run\Tracebox
                      </code>
                    </p>
                  </div>
                  <ToggleSwitch
                    checked={Boolean(desktopStatus?.autostart_enabled)}
                    disabled={!isRustNative || desktopBusyAction !== null}
                    busy={desktopBusyAction === 'autostart'}
                    onChange={() =>
                      void onToggleAutostart(!Boolean(desktopStatus?.autostart_enabled))
                    }
                    ariaLabel="Toggle Start at Windows Login"
                  />
                </div>
                {desktopStatus?.autostart_command && (
                  <div className="mt-2 truncate rounded border border-[#1A1E26] bg-[#090A0C] px-2.5 py-1 font-mono text-[9.5px] text-zinc-400" title={desktopStatus.autostart_command}>
                    {desktopStatus.autostart_command}
                  </div>
                )}
              </div>

              {/* Native Desktop Action Buttons */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="font-mono text-[10px] text-zinc-500">
                  {isRustNative
                    ? `Engine URL: ${desktopStatus?.engine_supervisor.engine_url ?? 'http://127.0.0.1:5178'} · Uptime ${formatUptime(desktopStatus?.engine_supervisor.uptime_secs)}`
                    : 'Run compiled tracebox.exe to enable native tray, HKCU autostart & job-object control.'}
                </div>

                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={!isRustNative || desktopBusyAction !== null}
                    onClick={() => void onRestartEngine()}
                    className="inline-flex items-center gap-1.5 rounded border border-[#3D311E] bg-[#1C1812] px-2.5 py-1.5 font-mono text-[10px] font-semibold tracking-wider text-[#D4A24C] transition-colors hover:border-[#594629] disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
                  >
                    {desktopBusyAction === 'restart-engine' ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Cpu className="h-3.5 w-3.5" />
                    )}
                    <span>{isPureRustV5 ? 'SWEEP MEM + YARA' : 'RESTART ENGINE'}</span>
                  </button>

                  <button
                    type="button"
                    disabled={!isRustNative || desktopBusyAction !== null}
                    onClick={() => void onHideToTray()}
                    className="inline-flex items-center gap-1.5 rounded border border-[#2C313B] bg-[#161920] px-2.5 py-1.5 font-mono text-[10px] font-semibold tracking-wider text-zinc-200 transition-colors hover:border-[#424A59] hover:text-white disabled:opacity-40 disabled:cursor-not-allowed cursor-pointer"
                    title="Minimize WebView2 window silently to Windows Hidden Icons system tray"
                  >
                    {desktopBusyAction === 'hide' ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <EyeOff className="h-3.5 w-3.5" />
                    )}
                    <span>HIDE TO TRAY</span>
                  </button>
                </div>
              </div>
            </div>
          </section>

          {/* v2.0 Wave 3: Per-Domain Split-Proxy & PAC Helper */}
          <section className="obsidian-panel rounded-md overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-3">
              <div className="flex items-center gap-2">
                <Globe className="h-4 w-4 text-[#6FB38E]" />
                <div>
                  <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                    Per-Domain Split-Proxy &amp; PAC Engine (127.0.0.1)
                  </h3>
                  <p className="font-mono text-[9.5px] text-zinc-500">
                    SOCKS5 / HTTP CONNECT · SPLIT-DNS · SSRF-GUARDED ALLOWLIST · MULLVAD SPLIT-TUNNEL HELPER
                  </p>
                </div>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <span
                  className={`rounded border px-2 py-0.5 font-mono text-[9.5px] font-semibold uppercase ${
                    splitProxy?.enabled
                      ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                      : 'border-[#272C35] bg-[#14171D] text-zinc-400'
                  }`}
                >
                  {splitProxy?.enabled ? 'PROXY ARMED' : 'STANDBY'}
                </span>
                {onRefreshSplitProxy && (
                  <button
                    type="button"
                    onClick={() => void onRefreshSplitProxy()}
                    className="rounded border border-[#2B303A] bg-[#181C23] px-2 py-1 font-mono text-[9.5px] text-zinc-300 hover:bg-[#222731] cursor-pointer"
                  >
                    SYNC
                  </button>
                )}
                {onUpdateSplitProxy && (
                  <button
                    type="button"
                    disabled={updatingSplitProxy}
                    onClick={() => void onUpdateSplitProxy({ enabled: !(splitProxy?.enabled ?? false) })}
                    className={`inline-flex items-center gap-1 rounded border px-2.5 py-1 font-mono text-[9.5px] font-semibold cursor-pointer disabled:opacity-50 ${
                      splitProxy?.enabled
                        ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                        : 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                    }`}
                  >
                    {updatingSplitProxy && <Loader2 className="h-3 w-3 animate-spin" />}
                    <span>{splitProxy?.enabled ? 'DISABLE PROXY' : 'ENABLE SPLIT-PROXY'}</span>
                  </button>
                )}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 p-3.5 font-mono text-[10.5px] lg:grid-cols-2">
              <div className="space-y-2 rounded border border-[#1E222A] bg-[#0B0D10] p-3">
                <div className="flex flex-wrap items-center justify-between gap-2 text-zinc-300">
                  <span>SOCKS5: {splitProxy?.socks5_addr || '127.0.0.1:1080'}</span>
                  <span>HTTP: {splitProxy?.http_addr || '127.0.0.1:8118'}</span>
                  <span>DNS: {splitProxy?.split_dns_addr || '127.0.0.1:5353'}</span>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] text-zinc-400">
                  <span>
                    Active/Total Conn: {splitProxy?.active_connections ?? 0}/
                    {splitProxy?.total_connections ?? 0}
                  </span>
                  <span>
                    SSRF Blocked: {splitProxy?.ssrf_blocked_count ?? 0} · Allowlist Blocked:{' '}
                    {splitProxy?.allowlist_blocked_count ?? 0}
                  </span>
                </div>
                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <button
                    type="button"
                    onClick={() => {
                      const pacFull = `${window.location.origin}${splitProxy?.pac_url || '/proxy.pac'}`
                      void copyText(pacFull)
                      setCopiedPac(true)
                      setTimeout(() => setCopiedPac(false), 1600)
                    }}
                    className="inline-flex items-center gap-1 rounded border border-[#2B303A] bg-[#181C23] px-2 py-1 text-[9.5px] text-zinc-200 hover:bg-[#222731] cursor-pointer"
                  >
                    {copiedPac ? <Check className="h-3 w-3 text-[#6FB38E]" /> : <Copy className="h-3 w-3" />}
                    <span>{copiedPac ? 'COPIED PAC URL' : 'COPY PAC URL'}</span>
                  </button>
                  {onLoadSplitProxyPac && (
                    <button
                      type="button"
                      onClick={() => void onLoadSplitProxyPac()}
                      className="rounded border border-[#2B303A] bg-[#181C23] px-2 py-1 text-[9.5px] text-zinc-300 hover:bg-[#222731] cursor-pointer"
                    >
                      PREVIEW proxy.pac
                    </button>
                  )}
                  {onUpdateSplitProxy && (
                    <button
                      type="button"
                      disabled={updatingSplitProxy}
                      onClick={() =>
                        void onUpdateSplitProxy({
                          exclude_mullvad_app: !(splitProxy?.mullvad_app_excluded ?? false),
                        })
                      }
                      className="rounded border border-[#272C35] bg-[#14171D] px-2 py-1 text-[9.5px] text-zinc-300 hover:border-zinc-500 cursor-pointer"
                    >
                      MULLVAD SPLIT-APP: {splitProxy?.mullvad_app_excluded ? 'EXCLUDED' : 'INCLUDE'}
                    </button>
                  )}
                </div>
                {splitProxyPac && (
                  <pre className="max-h-24 overflow-auto rounded border border-[#1E222A] bg-[#090A0C] p-2 text-[9.5px] text-zinc-400">
                    {splitProxyPac}
                  </pre>
                )}
              </div>

              <div className="space-y-2 rounded border border-[#1E222A] bg-[#0B0D10] p-3">
                <form
                  onSubmit={(e) => {
                    e.preventDefault()
                    const d = splitDomainInput.trim().toLowerCase()
                    if (!d || !onUpdateSplitProxy) return
                    const cur = splitProxy?.domains ?? []
                    if (!cur.includes(d)) {
                      void onUpdateSplitProxy({ domains: [...cur, d] })
                    }
                    setSplitDomainInput('')
                  }}
                  className="flex items-center gap-2"
                >
                  <input
                    type="text"
                    value={splitDomainInput}
                    onChange={(e) => setSplitDomainInput(e.target.value)}
                    placeholder="Add split-tunnel domain (e.g. .internal.example)…"
                    className="flex-1 rounded border border-[#272C35] bg-[#090A0C] px-2.5 py-1 text-[10.5px] text-zinc-200 placeholder:text-zinc-600 focus:border-zinc-500 focus:outline-none"
                  />
                  <button
                    type="submit"
                    disabled={updatingSplitProxy || !splitDomainInput.trim() || !onUpdateSplitProxy}
                    className="rounded bg-zinc-100 px-2.5 py-1 text-[10px] font-semibold text-zinc-950 hover:bg-white disabled:opacity-45 cursor-pointer"
                  >
                    ADD DOMAIN
                  </button>
                </form>
                <div className="flex flex-wrap gap-1.5">
                  {(splitProxy?.domains ?? []).length === 0 ? (
                    <span className="text-[10px] text-zinc-500">
                      No split-proxy domains configured (allowlist-only egress guard).
                    </span>
                  ) : (
                    (splitProxy?.domains ?? []).map((dom) => (
                      <span
                        key={dom}
                        className="inline-flex items-center gap-1 rounded border border-[#272C35] bg-[#14171D] px-2 py-0.5 text-[10px] text-zinc-200"
                      >
                        <span>{dom}</span>
                        {onUpdateSplitProxy && (
                          <button
                            type="button"
                            onClick={() =>
                              void onUpdateSplitProxy({
                                domains: (splitProxy?.domains ?? []).filter((x) => x !== dom),
                              })
                            }
                            className="text-zinc-500 hover:text-[#E06464] cursor-pointer"
                            title={`Remove ${dom}`}
                          >
                            <X className="h-2.5 w-2.5" />
                          </button>
                        )}
                      </span>
                    ))
                  )}
                </div>
              </div>
            </div>
          </section>

          {/* Chronological Mullvad Action Audit Log */}
          <section className="obsidian-panel rounded-md overflow-hidden">
            <div className="flex items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-3">
              <div className="flex items-center gap-2">
                <Terminal className="h-4 w-4 text-zinc-300" />
                <div>
                  <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                    Mullvad Action Audit Log
                  </h3>
                  <p className="font-mono text-[9.5px] text-zinc-500">
                    CHRONOLOGICAL RECORD OF UI, TRAY &amp; AUTONOMOUS THREAT-GUARD ACTIONS
                  </p>
                </div>
              </div>
              <span className="rounded border border-[#22262E] bg-[#0D0F13] px-2 py-0.5 font-mono text-[9.5px] text-zinc-400 tabular-nums">
                {actionLog.length} EVENTS
              </span>
            </div>

            <div className="p-3">
              {actionLog.length === 0 ? (
                <div className="rounded border border-[#1D2027] bg-[#0A0B0D] px-3 py-8 text-center font-mono text-[10.5px] text-zinc-500">
                  No Mullvad control events recorded yet. Status syncs and VPN actions appear here live.
                </div>
              ) : (
                <div className="max-h-[268px] space-y-1.5 overflow-y-auto rounded border border-[#1D2027] bg-[#090A0C] p-2">
                  {actionLog.map((entry, idx) => {
                    const src = entry.source.toLowerCase()
                    const srcBadgeCls =
                      src === 'threat_guard'
                        ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                        : src === 'tray'
                          ? 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                          : 'border-[#272C35] bg-[#161920] text-zinc-300'

                    return (
                      <div
                        key={`${entry.ts}_${entry.action}_${idx}`}
                        className="rounded border border-[#1A1E26] bg-[#0E1015] px-2.5 py-2 font-mono text-[10.5px]"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span
                              className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                                entry.ok ? 'bg-[#4A9670]' : 'bg-[#D95353]'
                              }`}
                            />
                            <span className="font-semibold text-zinc-200 uppercase">
                              {entry.action.replace(/_/g, ' ')}
                            </span>
                            <span
                              className={`rounded border px-1.5 py-0.2 text-[8.5px] font-semibold uppercase ${srcBadgeCls}`}
                            >
                              {entry.source}
                            </span>
                          </div>
                          <span className="text-[9.5px] text-zinc-500 tabular-nums">
                            {formatTimeShort(entry.ts)}
                          </span>
                        </div>
                        <div className="mt-1 pl-3.5 text-[10px] leading-snug text-zinc-400">
                          {entry.detail}
                        </div>
                      </div>
                    )
                  })}
                </div>
              )}
            </div>
          </section>
        </div>
      </div>

      {/* Subtle Footer Capability Strip */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#1D2027] bg-[#0D0F13] px-3.5 py-2 font-mono text-[10px] text-zinc-500">
        <span className="inline-flex items-center gap-1.5">
          <Lock className="h-3 w-3 text-[#6FB38E]" />
          <span>ZERO TELEMETRY SIMULATION · DIRECT NATIVE RUST EXECUTION AGAINST HOST MULLVAD DAEMON</span>
        </span>
        <span className="inline-flex items-center gap-1.5">
          <Radio className="h-3 w-3 text-zinc-400" />
          <span>AUTO-POLL: MULLVAD 5s · DESKTOP DAEMON 10s</span>
          <Activity className="ml-1 h-3 w-3 text-[#6FB38E]" />
        </span>
      </div>
    </div>
  )
}

/* ============================================================================
 * Matte-Carbon Subcomponents
 * ========================================================================== */

function StatusChip({
  label,
  active,
  tone = 'nominal',
}: {
  label: string
  active: boolean
  tone?: 'nominal' | 'warn' | 'neutral'
}) {
  const cls = !active
    ? 'border-[#22262E] bg-[#0E1014] text-zinc-500'
    : tone === 'warn'
      ? 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
      : 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
  return (
    <span className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[9px] font-semibold ${cls}`}>
      <span
        className={`h-1.5 w-1.5 rounded-full ${
          !active ? 'bg-zinc-600' : tone === 'warn' ? 'bg-[#C9963A]' : 'bg-[#4A9670]'
        }`}
      />
      {label}
    </span>
  )
}

function ToggleSwitch({
  checked,
  disabled,
  busy,
  onChange,
  ariaLabel,
  tone = 'nominal',
}: {
  checked: boolean
  disabled?: boolean
  busy?: boolean
  onChange: () => void
  ariaLabel: string
  tone?: 'nominal' | 'warn' | 'critical'
}) {
  const activeBg =
    tone === 'critical'
      ? 'bg-[#D95353] border-[#E06464]'
      : tone === 'warn'
        ? 'bg-[#C9963A] border-[#D4A24C]'
        : 'bg-[#4A9670] border-[#6FB38E]'

  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      disabled={disabled || busy}
      onClick={onChange}
      className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors disabled:opacity-45 disabled:cursor-not-allowed cursor-pointer ${
        checked ? activeBg : 'border-[#2E333E] bg-[#161920]'
      }`}
    >
      <span
        className={`inline-block h-3.5 w-3.5 transform rounded-full bg-[#E4E7EC] transition-transform ${
          checked ? 'translate-x-4' : 'translate-x-0.5'
        }`}
      />
    </button>
  )
}

function ShieldToggleRow({
  label,
  description,
  checked,
  disabled,
  busy,
  tone = 'nominal',
  badge,
  onToggle,
}: {
  label: string
  description: string
  checked: boolean
  disabled?: boolean
  busy?: boolean
  tone?: 'nominal' | 'warn' | 'critical'
  badge?: string
  onToggle: () => void
}) {
  const badgeCls = !checked
    ? 'border-[#272C35] bg-[#161920] text-zinc-500'
    : tone === 'critical'
      ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
      : tone === 'warn'
        ? 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
        : 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'

  return (
    <div className="flex items-center justify-between gap-3 rounded border border-[#1E222A] bg-[#0D0F13] px-3 py-2.5">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[12px] font-medium text-zinc-200">{label}</span>
          {badge && (
            <span className={`rounded border px-1.5 py-0.2 font-mono text-[9px] font-semibold ${badgeCls}`}>
              {badge}
            </span>
          )}
        </div>
        <p className="mt-0.5 text-[10.5px] leading-snug text-zinc-500">{description}</p>
      </div>
      <ToggleSwitch
        checked={checked}
        disabled={disabled}
        busy={busy}
        tone={tone}
        onChange={onToggle}
        ariaLabel={label}
      />
    </div>
  )
}

function CompactToggleTile({
  label,
  sublabel,
  checked,
  disabled,
  busy,
  onToggle,
}: {
  label: string
  sublabel: string
  checked: boolean
  disabled?: boolean
  busy?: boolean
  onToggle: () => void
}) {
  return (
    <div className="flex items-center justify-between gap-2 rounded border border-[#1E222A] bg-[#0D0F13] px-2.5 py-2">
      <div className="min-w-0">
        <div className="truncate text-[11px] font-medium text-zinc-200">{label}</div>
        <div className="truncate font-mono text-[9.5px] text-zinc-500">{sublabel}</div>
      </div>
      <ToggleSwitch
        checked={checked}
        disabled={disabled}
        busy={busy}
        onChange={onToggle}
        ariaLabel={label}
      />
    </div>
  )
}

function DnsBlockerTile({
  label,
  active,
  disabled,
  onClick,
}: {
  label: string
  active: boolean
  disabled?: boolean
  onClick: () => void
}) {
  return (
    <button
      type="button"
      disabled={disabled}
      onClick={onClick}
      className={`flex items-center justify-between gap-2 rounded border px-2.5 py-2 font-mono text-[10.5px] transition-colors disabled:opacity-45 cursor-pointer ${
        active
          ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
          : 'border-[#22262E] bg-[#0D0F13] text-zinc-400 hover:border-[#323741] hover:text-zinc-200'
      }`}
    >
      <span className="inline-flex items-center gap-1.5">
        <Shield className="h-3 w-3 shrink-0" />
        <span className="font-medium">{label}</span>
      </span>
      <span className="text-[9px] font-semibold uppercase">{active ? 'BLOCK' : 'OFF'}</span>
    </button>
  )
}
