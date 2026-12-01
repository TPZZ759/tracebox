import { useMemo, useState } from 'react'
import {
  Bell,
  Check,
  Copy,
  Cpu,
  FileWarning,
  Fingerprint,
  FolderPlus,
  KeyRound,
  ListChecks,
  Loader2,
  Plus,
  RefreshCw,
  ScrollText,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  X,
} from 'lucide-react'
import type {
  AllowlistConfig,
  AllowlistKind,
  AllowlistMutationRequest,
  CredentialVaultConfigUpdate,
  CredentialVaultStatus,
  DeceptionStatus,
  EtwSpineStatus,
  Profile99Status,
  SecuritySaclEvent,
  SubjectType,
  SurveillanceStatus,
  SysmonEvent,
  WindowsEventLog,
} from '../types'
import {
  copyText,
  formatBytes,
  formatDateTime,
  formatTimeShort,
  severityBadgeClass,
  truncateHash,
  truncateText,
} from '../utils'

interface CanaryAndLogsTabProps {
  deception: DeceptionStatus | null
  eventLogs: WindowsEventLog[]
  loadingLogs: boolean
  logSource: string
  sysmonEvents: SysmonEvent[]
  sysmonActive: boolean
  loadingSysmon: boolean
  sysmonFilter: string
  saclEvents: SecuritySaclEvent[]
  saclActive: boolean
  loadingSacl: boolean
  runningProbe: 'canary' | 'exec' | null
  addingDir: boolean
  // v1.0–v2.0: Credential-Vault Guard, Profile 99, Unified ETW Spine & Anti-Surveillance
  credentialGuard: CredentialVaultStatus | null
  updatingCredentialGuard: boolean
  allowlist: AllowlistConfig | null
  mutatingAllowlist: boolean
  togglingToast: boolean
  testingToast: boolean
  profile99?: Profile99Status | null
  armingProfile99?: boolean
  etwStatus?: EtwSpineStatus | null
  surveillanceStatus?: SurveillanceStatus | null
  onRefreshProfile99?: () => Promise<void>
  onArmProfile99?: () => Promise<void>
  onRefreshSurveillance?: () => Promise<void>
  onRefreshCredentialGuard: () => Promise<void>
  onUpdateCredentialGuard: (upd: CredentialVaultConfigUpdate) => Promise<void>
  onRefreshAllowlist: () => Promise<void>
  onAddAllowlist: (req: AllowlistMutationRequest) => Promise<void>
  onRemoveAllowlist: (req: AllowlistMutationRequest) => Promise<void>
  onToggleToast: (enabled: boolean) => Promise<void>
  onTestToast: () => Promise<void>
  onChangeLogSource: (source: string) => void
  onChangeSysmonFilter: (eventId: string) => void
  onRefreshDeception: () => Promise<void>
  onRefreshLogs: () => Promise<void>
  onRefreshSysmon: () => Promise<void>
  onRefreshSacl: () => Promise<void>
  onAddWatchDir: (path: string) => Promise<void>
  onRunCanaryProbe: () => Promise<void>
  onInvestigate: (
    subjectType: SubjectType,
    subjectId: string,
    context: Record<string, unknown>,
  ) => void
}

type LogSubTab = 'sysmon' | 'sacl' | 'windows'

const LOG_SOURCES = [
  { id: 'all', label: 'ALL LOGS' },
  { id: 'powershell', label: 'POWERSHELL' },
  { id: 'defender', label: 'DEFENDER' },
  { id: 'system', label: 'SYSTEM' },
  { id: 'security', label: 'SECURITY' },
]

const SYSMON_FILTERS = [
  { id: 'all', label: 'ALL' },
  { id: '1', label: 'ID 1 Proc' },
  { id: '3', label: 'ID 3 Net' },
  { id: '11', label: 'ID 11 File' },
  { id: '22', label: 'ID 22 DNS' },
]

const SACL_FILTERS = [
  { id: 'all', label: 'ALL' },
  { id: '4663', label: '4663 Canary' },
  { id: '4625', label: '4625 Logon' },
  { id: '4698', label: '4698 Task' },
]

function sysmonEventBadge(eventId: number): { short: string; cls: string } {
  switch (eventId) {
    case 1:
      return { short: 'ID 1 · PROC', cls: 'border-[#2B303A] bg-[#14171D] text-zinc-200' }
    case 3:
      return { short: 'ID 3 · NET', cls: 'border-[#24382E] bg-[#141A17] text-[#6FB38E]' }
    case 11:
      return { short: 'ID 11 · FILE', cls: 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]' }
    case 22:
      return { short: 'ID 22 · DNS', cls: 'border-[#2F3540] bg-[#161920] text-zinc-300' }
    default:
      return { short: `ID ${eventId}`, cls: 'border-[#22262E] bg-[#111317] text-zinc-400' }
  }
}

function saclEventBadge(eventId: number, isCanary: boolean): { label: string; cls: string } {
  if (eventId === 4663) {
    return {
      label: isCanary ? '4663 · CANARY ACCESS' : '4663 · OBJECT ACCESS',
      cls: isCanary
        ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
        : 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]',
    }
  }
  if (eventId === 4625) {
    return { label: '4625 · FAILED LOGON', cls: 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]' }
  }
  if (eventId === 4698) {
    return { label: '4698 · SCHED TASK', cls: 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]' }
  }
  if (eventId === 4720 || eventId === 4732) {
    return {
      label: eventId === 4720 ? '4720 · ACCOUNT ADD' : '4732 · GROUP ADD',
      cls: 'border-[#442328] bg-[#1E1416] text-[#E06464]',
    }
  }
  return { label: `EVENT ${eventId}`, cls: 'border-[#272C35] bg-[#14171D] text-zinc-300' }
}

const ALLOWLIST_TABS: Array<{
  kind: AllowlistKind
  label: string
  placeholder: string
}> = [
  { kind: 'domain', label: 'Domains', placeholder: 'e.g. *.run.app or api.tailscale.com' },
  { kind: 'process', label: 'Processes', placeholder: 'e.g. desktop-assistant.exe' },
  { kind: 'signer', label: 'Signers', placeholder: 'e.g. Microsoft Corporation' },
  { kind: 'ip', label: 'IPs', placeholder: 'e.g. 127.0.0.1 or 100.64.0.1' },
]

function vaultCategoryBadge(category: string): { label: string; cls: string } {
  switch (category.toLowerCase()) {
    case 'browser':
      return { label: 'BROWSER', cls: 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]' }
    case 'ssh':
      return { label: 'SSH KEYS', cls: 'border-[#24382E] bg-[#141A17] text-[#6FB38E]' }
    case 'cloud':
      return { label: 'CLOUD IAM', cls: 'border-[#2F3540] bg-[#161920] text-zinc-200' }
    case 'docker':
      return { label: 'DOCKER', cls: 'border-[#272C35] bg-[#14171D] text-zinc-300' }
    case 'crypto':
      return { label: 'CRYPTO', cls: 'border-[#442328] bg-[#1E1416] text-[#E06464]' }
    default:
      return {
        label: category.toUpperCase() || 'VAULT',
        cls: 'border-[#272C35] bg-[#14171D] text-zinc-400',
      }
  }
}

export function CanaryAndLogsTab({
  deception,
  eventLogs,
  loadingLogs,
  logSource,
  sysmonEvents,
  sysmonActive,
  loadingSysmon,
  sysmonFilter,
  saclEvents,
  saclActive,
  loadingSacl,
  runningProbe,
  addingDir,
  credentialGuard,
  updatingCredentialGuard,
  allowlist,
  mutatingAllowlist,
  togglingToast,
  testingToast,
  profile99,
  armingProfile99 = false,
  etwStatus,
  surveillanceStatus,
  onRefreshProfile99,
  onArmProfile99,
  onRefreshSurveillance,
  onRefreshCredentialGuard,
  onUpdateCredentialGuard,
  onRefreshAllowlist,
  onAddAllowlist,
  onRemoveAllowlist,
  onToggleToast,
  onTestToast,
  onChangeLogSource,
  onChangeSysmonFilter,
  onRefreshDeception,
  onRefreshLogs,
  onRefreshSysmon,
  onRefreshSacl,
  onAddWatchDir,
  onRunCanaryProbe,
  onInvestigate,
}: CanaryAndLogsTabProps) {
  const [newDir, setNewDir] = useState('')
  const [activeSubTab, setActiveSubTab] = useState<LogSubTab>('sysmon')
  const [logSearch, setLogSearch] = useState('')
  const [onlyRiskyLogs, setOnlyRiskyLogs] = useState(false)
  const [saclFilter, setSaclFilter] = useState('all')
  const [expandedLogId, setExpandedLogId] = useState<string | null>(null)
  const [expandedSysmonId, setExpandedSysmonId] = useState<string | null>(null)
  const [copiedSha, setCopiedSha] = useState<string | null>(null)

  // v6.0 Smart Allowlist state
  const [allowlistTab, setAllowlistTab] = useState<AllowlistKind>('domain')
  const [newAllowKind, setNewAllowKind] = useState<AllowlistKind>('domain')
  const [newAllowValue, setNewAllowValue] = useState('')
  const [newAllowNote, setNewAllowNote] = useState('')

  const handleAddDir = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!newDir.trim() || addingDir) return
    await onAddWatchDir(newDir.trim())
    setNewDir('')
  }

  const handleAddAllowlistSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    const val = newAllowValue.trim()
    if (!val || mutatingAllowlist) return
    await onAddAllowlist({
      kind: newAllowKind,
      value: val,
      note: newAllowNote.trim() || 'Analyst allowlisted via Console',
    })
    setAllowlistTab(newAllowKind)
    setNewAllowValue('')
    setNewAllowNote('')
  }

  const activeAllowlistEntries = useMemo(() => {
    if (!allowlist) return []
    switch (allowlistTab) {
      case 'domain':
        return allowlist.domains
      case 'process':
        return allowlist.processes
      case 'signer':
        return allowlist.signers
      case 'ip':
        return allowlist.ips
    }
  }, [allowlist, allowlistTab])

  const activeAllowPlaceholder =
    ALLOWLIST_TABS.find((t) => t.kind === newAllowKind)?.placeholder ?? 'Enter value…'

  const handleCopySha = async (sha: string) => {
    await copyText(sha)
    setCopiedSha(sha)
    setTimeout(() => setCopiedSha(null), 1500)
  }

  const filteredSysmon = useMemo(() => {
    const q = logSearch.trim().toLowerCase()
    return sysmonEvents.filter((ev) => {
      if (sysmonFilter !== 'all' && String(ev.event_id) !== sysmonFilter) return false
      if (onlyRiskyLogs && ev.risk_score <= 0) return false
      if (!q) return true
      const hay = `${ev.event_id} ${ev.event_name} ${ev.pid ?? ''} ${ev.parent_pid ?? ''} ${ev.process_name ?? ''} ${ev.parent_name ?? ''} ${ev.image ?? ''} ${ev.command_line ?? ''} ${ev.sha256 ?? ''} ${ev.target_filename ?? ''} ${ev.destination_ip ?? ''} ${ev.query_name ?? ''} ${ev.user ?? ''} ${ev.mitre_hint ?? ''}`.toLowerCase()
      return hay.includes(q)
    })
  }, [sysmonEvents, sysmonFilter, onlyRiskyLogs, logSearch])

  const filteredSacl = useMemo(() => {
    const q = logSearch.trim().toLowerCase()
    return saclEvents.filter((ev) => {
      if (saclFilter !== 'all' && String(ev.event_id) !== saclFilter) return false
      if (onlyRiskyLogs && ev.risk_score <= 0) return false
      if (!q) return true
      const hay = `${ev.event_id} ${ev.event_name} ${ev.pid ?? ''} ${ev.process_name ?? ''} ${ev.object_name ?? ''} ${ev.access_mask ?? ''} ${ev.accesses ?? ''} ${ev.user ?? ''} ${ev.source_ip ?? ''} ${ev.task_name ?? ''} ${ev.message ?? ''} ${ev.mitre_hint ?? ''}`.toLowerCase()
      return hay.includes(q)
    })
  }, [saclEvents, saclFilter, onlyRiskyLogs, logSearch])

  const filteredLogs = useMemo(() => {
    const q = logSearch.trim().toLowerCase()
    return eventLogs.filter((ev) => {
      if (onlyRiskyLogs && ev.risk_score <= 0) return false
      if (!q) return true
      const hay = `${ev.event_id} ${ev.source} ${ev.level} ${ev.message} ${ev.mitre_hint ?? ''}`.toLowerCase()
      return hay.includes(q)
    })
  }, [eventLogs, logSearch, onlyRiskyLogs])

  const guardEnabled = credentialGuard?.enabled ?? true
  const autoSuspend = credentialGuard?.auto_suspend_unauthorized ?? false
  const vaultAlerts = credentialGuard?.recent_alerts ?? []
  const discoveredVaultList = credentialGuard?.vaults ?? []

  return (
    <div className="space-y-4">
      {/* v6.0 Section 1: Infostealer Credential-Vault Guard */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
          <div className="flex items-center gap-2">
            <KeyRound
              className={`h-4 w-4 ${
                (credentialGuard?.total_alerts ?? 0) > 0
                  ? 'text-[#E06464]'
                  : guardEnabled
                    ? 'text-[#6FB38E]'
                    : 'text-[#D4A24C]'
              }`}
            />
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                  Infostealer Credential-Vault Guard
                </h2>
                <span
                  className={`rounded border px-1.5 py-0.2 font-mono text-[9px] font-semibold ${
                    (credentialGuard?.total_alerts ?? 0) > 0
                      ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                      : guardEnabled
                        ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                        : 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                  }`}
                >
                  {(credentialGuard?.total_alerts ?? 0) > 0
                    ? `${credentialGuard?.total_alerts} VAULT ALERT${(credentialGuard?.total_alerts ?? 0) > 1 ? 'S' : ''}`
                    : guardEnabled
                      ? 'METADATA-ONLY GUARD ARMED'
                      : 'GUARD PAUSED'}
                </span>
              </div>
              <p className="font-mono text-[9.5px] text-zinc-500">
                REAL HOST CREDENTIAL STORES (BROWSER LOGIN DATA &amp; LOCAL STATE · ~/.SSH · ~/.AWS · ~/.DOCKER) · NEVER READS SECRET CONTENTS
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={updatingCredentialGuard || !credentialGuard}
              onClick={() =>
                void onUpdateCredentialGuard({ enabled: !guardEnabled })
              }
              className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 font-mono text-[10px] font-semibold transition-colors disabled:opacity-50 cursor-pointer ${
                guardEnabled
                  ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E] hover:bg-[#19221E]'
                  : 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C] hover:bg-[#251F16]'
              }`}
            >
              {updatingCredentialGuard ? (
                <Loader2 className="h-3 w-3 animate-spin" />
              ) : (
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    guardEnabled ? 'bg-[#4A9670]' : 'bg-[#C9963A]'
                  }`}
                />
              )}
              <span>{guardEnabled ? 'ARMED' : 'PAUSED'}</span>
            </button>

            <button
              type="button"
              disabled={updatingCredentialGuard || !credentialGuard}
              onClick={() =>
                void onUpdateCredentialGuard({
                  auto_suspend_unauthorized: !autoSuspend,
                })
              }
              title="Automatically freeze non-protected unauthorized PIDs caught accessing credential vaults via SACL 4663"
              className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 font-mono text-[10px] font-semibold transition-colors disabled:opacity-50 cursor-pointer ${
                autoSuspend
                  ? 'border-[#442328] bg-[#1E1416] text-[#E06464] hover:bg-[#29191C]'
                  : 'border-[#272C35] bg-[#14171D] text-zinc-400 hover:border-[#323741] hover:text-zinc-200'
              }`}
            >
              <ShieldCheck className="h-3 w-3" />
              <span>AUTO-SUSPEND UNAUTHORIZED PIDS: {autoSuspend ? 'ON' : 'OFF'}</span>
            </button>

            <button
              type="button"
              onClick={() => void onRefreshCredentialGuard()}
              className="rounded border border-[#2F3540] bg-[#181C23] p-1.5 text-zinc-300 hover:text-white cursor-pointer"
              title="Refresh Infostealer Credential-Vault Guard"
            >
              <RefreshCw className="h-3 w-3" />
            </button>
          </div>
        </div>

        {/* Summary Counters Strip */}
        <div className="grid grid-cols-2 divide-y divide-[#1D2027] border-b border-[#1E222A] bg-[#0B0C0F] sm:grid-cols-4 sm:divide-x sm:divide-y-0">
          <div className="px-4 py-2.5">
            <div className="font-mono text-[9.5px] tracking-wider text-zinc-500 uppercase">
              Discovered Vaults
            </div>
            <div className="mt-0.5 flex items-baseline gap-2">
              <span className="font-mono text-[16px] font-semibold text-zinc-100 tabular-nums">
                {credentialGuard?.discovered_vaults ?? 0}
              </span>
              <span className="font-mono text-[9.5px] text-zinc-500">
                REAL HOST TARGETS
              </span>
            </div>
          </div>
          <div className="px-4 py-2.5">
            <div className="font-mono text-[9.5px] tracking-wider text-zinc-500 uppercase">
              Watched
            </div>
            <div className="mt-0.5 flex items-baseline gap-2">
              <span className="font-mono text-[16px] font-semibold text-[#6FB38E] tabular-nums">
                {credentialGuard?.watched_vaults ?? 0}
              </span>
              <span className="font-mono text-[9.5px] text-zinc-500">
                READDIRECTORYCHANGESW
              </span>
            </div>
          </div>
          <div className="px-4 py-2.5">
            <div className="font-mono text-[9.5px] tracking-wider text-zinc-500 uppercase">
              SACL 4663 Armed
            </div>
            <div className="mt-0.5 flex items-baseline gap-2">
              <span
                className={`font-mono text-[16px] font-semibold tabular-nums ${
                  (credentialGuard?.sacl_armed_vaults ?? 0) > 0
                    ? 'text-[#6FB38E]'
                    : 'text-[#D4A24C]'
                }`}
              >
                {credentialGuard?.sacl_armed_vaults ?? 0}
              </span>
              <span className="font-mono text-[9.5px] text-zinc-500">
                KERNEL PID ATTRIBUTION
              </span>
            </div>
          </div>
          <div className="px-4 py-2.5">
            <div className="font-mono text-[9.5px] tracking-wider text-zinc-500 uppercase">
              Auto-Suspended
            </div>
            <div className="mt-0.5 flex items-baseline gap-2">
              <span
                className={`font-mono text-[16px] font-semibold tabular-nums ${
                  (credentialGuard?.total_auto_suspended ?? 0) > 0 ||
                  (credentialGuard?.total_alerts ?? 0) > 0
                    ? 'text-[#E06464]'
                    : 'text-zinc-100'
                }`}
              >
                {credentialGuard?.total_auto_suspended ?? 0}
              </span>
              <span className="font-mono text-[9.5px] text-zinc-500 tabular-nums">
                {credentialGuard?.total_alerts ?? 0} TOTAL ALERTS
              </span>
            </div>
          </div>
        </div>

        {/* Discovered Vaults Table + Recent Vault Alerts Feed */}
        <div className="grid grid-cols-1 divide-y divide-[#1E222A] xl:grid-cols-12 xl:divide-x xl:divide-y-0">
          {/* Discovered Host Vaults Table */}
          <div className="xl:col-span-8 max-h-[300px] overflow-auto bg-[#0B0D10]">
            <table className="w-full text-left font-mono text-[11px]">
              <thead className="sticky top-0 z-10 border-b border-[#1E222A] bg-[#0D0F13] text-[9.5px] text-zinc-500 uppercase">
                <tr>
                  <th className="px-4 py-2">DISCOVERED HOST VAULT</th>
                  <th className="px-3 py-2">CATEGORY</th>
                  <th className="px-3 py-2">GUARD STATUS</th>
                  <th className="px-4 py-2">TRUSTED OWNERS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1B1F27]">
                {discoveredVaultList.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-8 text-center text-zinc-500">
                      {credentialGuard
                        ? 'No host browser/SSH/cloud/docker credential vaults discovered on this user profile.'
                        : 'Connecting to /api/tracebox/v6/credential-guard…'}
                    </td>
                  </tr>
                ) : (
                  discoveredVaultList.map((v) => {
                    const catBadge = vaultCategoryBadge(v.category)
                    return (
                      <tr
                        key={v.id}
                        className={
                          v.access_alerts > 0
                            ? 'bg-[#191315] hover:bg-[#20171A]'
                            : 'hover:bg-[#15181F]'
                        }
                      >
                        <td className="max-w-sm px-4 py-2">
                          <div className="flex items-center gap-1.5">
                            <span className="font-semibold text-zinc-100">{v.name}</span>
                            {!v.exists && (
                              <span className="rounded border border-[#272C35] bg-[#14171D] px-1 py-0.2 text-[8.5px] text-zinc-500">
                                ABSENT
                              </span>
                            )}
                          </div>
                          <div
                            className="truncate text-[9.5px] text-zinc-500"
                            title={v.path}
                          >
                            {v.path}
                          </div>
                        </td>
                        <td className="whitespace-nowrap px-3 py-2">
                          <span
                            className={`rounded border px-1.5 py-0.5 text-[9px] font-semibold uppercase ${catBadge.cls}`}
                          >
                            {catBadge.label}
                          </span>
                        </td>
                        <td className="whitespace-nowrap px-3 py-2">
                          <div className="flex flex-wrap items-center gap-1">
                            <span
                              className={`rounded border px-1.5 py-0.2 text-[9px] font-semibold ${
                                v.watched
                                  ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                                  : 'border-[#272C35] bg-[#14171D] text-zinc-500'
                              }`}
                            >
                              {v.watched ? 'WATCHED' : 'UNWATCHED'}
                            </span>
                            <span
                              className={`rounded border px-1.5 py-0.2 text-[9px] font-semibold ${
                                v.sacl_armed
                                  ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                                  : 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                              }`}
                            >
                              {v.sacl_armed ? 'SACL 4663' : 'SACL OFF'}
                            </span>
                            {v.access_alerts > 0 && (
                              <span className="rounded border border-[#442328] bg-[#1E1416] px-1.5 py-0.2 text-[9px] font-semibold text-[#E06464] tabular-nums">
                                {v.access_alerts} HIT{v.access_alerts > 1 ? 'S' : ''}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="px-4 py-2">
                          <div className="flex flex-wrap items-center gap-1">
                            {v.trusted_owners.length === 0 ? (
                              <span className="text-[9.5px] text-zinc-500">—</span>
                            ) : (
                              v.trusted_owners.map((owner) => (
                                <span
                                  key={owner}
                                  className="rounded border border-[#22262E] bg-[#111317] px-1.5 py-0.2 text-[9.5px] text-zinc-300"
                                >
                                  {owner}
                                </span>
                              ))
                            )}
                          </div>
                        </td>
                      </tr>
                    )
                  })
                )}
              </tbody>
            </table>
          </div>

          {/* Recent Infostealer Vault Alerts Feed */}
          <div className="xl:col-span-4 flex flex-col bg-[#090A0C]">
            <div className="flex items-center justify-between border-b border-[#1E222A] bg-[#0D0F13] px-3.5 py-2">
              <span className="font-mono text-[9.5px] font-semibold tracking-wider text-zinc-400 uppercase">
                Recent Infostealer Vault Alerts
              </span>
              <span
                className={`rounded border px-1.5 py-0.2 font-mono text-[9px] font-semibold tabular-nums ${
                  vaultAlerts.length > 0
                    ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                    : 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                }`}
              >
                {vaultAlerts.length} ALERTS
              </span>
            </div>

            <div className="max-h-[264px] flex-1 overflow-y-auto divide-y divide-[#1B1F27]">
              {vaultAlerts.length === 0 ? (
                <div className="p-6 text-center font-mono text-[10.5px] leading-relaxed text-zinc-500">
                  Zero unauthorized credential-vault reads detected. Trusted owner binaries operate cleanly; unauthorized PIDs trigger instant alerts &amp; optional auto-suspend.
                </div>
              ) : (
                vaultAlerts.map((al) => (
                  <div
                    key={al.id}
                    className="space-y-1.5 p-3 font-mono text-[10px] hover:bg-[#15181F]"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="rounded border border-[#442328] bg-[#1E1416] px-1.5 py-0.2 text-[8.5px] font-semibold text-[#E06464] uppercase">
                          {al.source === 'sacl_4663' ? 'SACL 4663' : 'WATCHER'}
                        </span>
                        <span className="font-semibold text-zinc-100">{al.vault_name}</span>
                      </div>
                      <span className="shrink-0 text-[9.5px] text-zinc-500 tabular-nums">
                        {formatTimeShort(al.ts)}
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 text-[9.5px]">
                      <span className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.2 text-zinc-200">
                        {al.process_name}
                        {al.pid != null ? ` (PID ${al.pid})` : ''}
                      </span>
                      <span className="rounded border border-[#22262E] bg-[#111317] px-1.5 py-0.2 text-zinc-400">
                        {al.signature_status}
                      </span>
                      {al.auto_suspended && (
                        <span className="rounded border border-[#442328] bg-[#1E1416] px-1.5 py-0.2 font-semibold text-[#E06464]">
                          AUTO-SUSPENDED
                        </span>
                      )}
                    </div>

                    <div className="text-[9.5px] text-zinc-400">{al.action_detail}</div>
                    <div className="truncate text-[9px] text-zinc-500" title={al.file_path}>
                      {al.file_path}
                    </div>

                    <div className="flex items-center justify-between pt-0.5">
                      <span className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.2 text-[9px] text-zinc-400">
                        {al.mitre} · RISK {Math.round(al.risk_score)}
                      </span>
                      <button
                        type="button"
                        onClick={() =>
                          onInvestigate('detection', al.id, {
                            type: 'infostealer_vault_access',
                            ...al,
                          })
                        }
                        className="inline-flex items-center gap-1 rounded border border-[#2F3540] bg-[#181C23] px-2 py-0.5 text-[9px] font-semibold text-zinc-200 hover:border-zinc-400 hover:text-white cursor-pointer"
                      >
                        <Sparkles className="h-2.5 w-2.5" />
                        <span>INVESTIGATE</span>
                      </button>
                    </div>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>
      </section>

      {/* v2.0 Section 1B: Profile 99 Honey Browser, Unified ETW Spine & Anti-Surveillance Guard */}
      <section className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        {/* Profile 99 Honey Browser Decoy Vault */}
        <div className="obsidian-panel rounded-md overflow-hidden">
          <div className="flex items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
            <div>
              <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                Profile 99 Honey Browser Decoy
              </h3>
              <p className="font-mono text-[9.5px] text-zinc-500">
                SYNTHETIC DECOY CREDS · REAL LOCAL STATE UNTOUCHED
              </p>
            </div>
            <div className="flex items-center gap-1.5">
              <span
                className={`rounded border px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase ${
                  profile99?.armed
                    ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                    : 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                }`}
              >
                {profile99?.armed ? 'ARMED' : 'UNARMED'}
              </span>
              {onRefreshProfile99 && (
                <button
                  type="button"
                  onClick={() => void onRefreshProfile99()}
                  className="rounded border border-[#2B303A] bg-[#181C23] px-2 py-0.5 font-mono text-[9.5px] text-zinc-300 hover:bg-[#222731] cursor-pointer"
                >
                  SYNC
                </button>
              )}
              {onArmProfile99 && (
                <button
                  type="button"
                  disabled={armingProfile99}
                  onClick={() => void onArmProfile99()}
                  className="inline-flex items-center gap-1 rounded border border-[#24382E] bg-[#141A17] px-2 py-0.5 font-mono text-[9.5px] font-semibold text-[#6FB38E] hover:bg-[#19231E] disabled:opacity-50 cursor-pointer"
                >
                  {armingProfile99 && <Loader2 className="h-2.5 w-2.5 animate-spin" />}
                  <span>{profile99?.armed ? 'RE-ARM' : 'ARM PROFILE 99'}</span>
                </button>
              )}
            </div>
          </div>
          <div className="space-y-2 p-3 font-mono text-[10px] text-zinc-300">
            <div className="flex items-center justify-between">
              <span className="text-zinc-500">Browser Target</span>
              <span>{profile99?.browser || 'Chromium Profile 99'}</span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-zinc-500">Local State Guard</span>
              <span className={profile99?.local_state_untouched !== false ? 'text-[#6FB38E]' : 'text-[#E06464]'}>
                {profile99?.local_state_untouched !== false ? 'VERIFIED UNTOUCHED' : 'MODIFIED'}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-zinc-500">Decoy Files / Trips</span>
              <span className="tabular-nums">
                {profile99?.files.length ?? 0} files · {profile99?.alerts_count ?? 0} trips
              </span>
            </div>
            {profile99?.profile_dir && (
              <div className="truncate rounded border border-[#1E222A] bg-[#0B0D10] px-2 py-1 text-[9.5px] text-zinc-400" title={profile99.profile_dir}>
                {profile99.profile_dir}
              </div>
            )}
          </div>
        </div>

        {/* Unified ETW Spine */}
        <div className="obsidian-panel rounded-md overflow-hidden">
          <div className="flex items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
            <div>
              <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                Unified In-Process ETW Spine
              </h3>
              <p className="font-mono text-[9.5px] text-zinc-500">
                12 KERNEL/USER PROVIDERS · {etwStatus?.session_name || 'TraceboxUnifiedEtwSpine'}
              </p>
            </div>
            <span
              className={`rounded border px-1.5 py-0.5 font-mono text-[9px] font-semibold uppercase ${
                etwStatus?.active
                  ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                  : 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
              }`}
            >
              {etwStatus?.active ? 'ETW ACTIVE' : (etwStatus?.fallback_mode || 'POLLING').toUpperCase()}
            </span>
          </div>
          <div className="space-y-2 p-3 font-mono text-[10px] text-zinc-300">
            <div className="grid grid-cols-3 gap-2">
              <div className="rounded border border-[#1E222A] bg-[#0B0D10] p-2">
                <div className="text-[9px] text-zinc-500">PROVIDERS</div>
                <div className="text-[13px] font-semibold text-zinc-100 tabular-nums">
                  {etwStatus?.providers_active.length ?? 0}/{etwStatus?.providers_configured ?? 12}
                </div>
              </div>
              <div className="rounded border border-[#1E222A] bg-[#0B0D10] p-2">
                <div className="text-[9px] text-zinc-500">EVENTS</div>
                <div className="text-[13px] font-semibold text-[#6FB38E] tabular-nums">
                  {(etwStatus?.events_total ?? 0).toLocaleString()}
                </div>
              </div>
              <div className="rounded border border-[#1E222A] bg-[#0B0D10] p-2">
                <div className="text-[9px] text-zinc-500">DROPPED</div>
                <div className="text-[13px] font-semibold text-zinc-300 tabular-nums">
                  {etwStatus?.events_dropped ?? 0}
                </div>
              </div>
            </div>
            <div className="truncate text-[9.5px] text-zinc-500">
              Stack Walk: {etwStatus?.stack_walk_enabled ? 'ENABLED' : 'STANDARD'} ·{' '}
              {etwStatus?.elevation_required ? 'Elevation unlocks kernel providers' : 'Elevated session active'}
            </div>
          </div>
        </div>

        {/* Anti-Surveillance Guard (Wave 2) */}
        <div className="obsidian-panel rounded-md overflow-hidden">
          <div className="flex items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
            <div>
              <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                Anti-Surveillance Guard
              </h3>
              <p className="font-mono text-[9.5px] text-zinc-500">
                CRYPTO-CLIPPER ROLLBACK · CLICKFIX · WIN32K KEYLOGGER · CONSENTSTORE
              </p>
            </div>
            {onRefreshSurveillance && (
              <button
                type="button"
                onClick={() => void onRefreshSurveillance()}
                className="rounded border border-[#2B303A] bg-[#181C23] px-2 py-0.5 font-mono text-[9.5px] text-zinc-300 hover:bg-[#222731] cursor-pointer"
              >
                SYNC
              </button>
            )}
          </div>
          <div className="space-y-2 p-3 font-mono text-[10px] text-zinc-300">
            <div className="grid grid-cols-3 gap-2">
              <div className="rounded border border-[#1E222A] bg-[#0B0D10] p-2">
                <div className="text-[9px] text-zinc-500">CLIPPER ROLLBACK</div>
                <div className="text-[13px] font-semibold text-zinc-100 tabular-nums">
                  {surveillanceStatus?.clipper_rollbacks ?? 0}
                </div>
              </div>
              <div className="rounded border border-[#1E222A] bg-[#0B0D10] p-2">
                <div className="text-[9px] text-zinc-500">CLICKFIX HITS</div>
                <div className="text-[13px] font-semibold text-zinc-100 tabular-nums">
                  {surveillanceStatus?.clickfix_detections ?? 0}
                </div>
              </div>
              <div className="rounded border border-[#1E222A] bg-[#0B0D10] p-2">
                <div className="text-[9px] text-zinc-500">CAM/MIC LIVE</div>
                <div className="text-[13px] font-semibold text-[#6FB38E] tabular-nums">
                  {surveillanceStatus?.consent_active_captures.filter((c) => c.active_now).length ?? 0}
                </div>
              </div>
            </div>
            <div className="text-[9.5px] text-zinc-500">
              SLA {surveillanceStatus?.rollback_sla_ms ?? 50}ms · Keylogger Guard:{' '}
              {surveillanceStatus?.win32k_keylogger_mode || 'polling'} ({surveillanceStatus?.keylogger_alerts ?? 0} alerts)
            </div>
          </div>
        </div>
      </section>

      {/* v6.0 Section 2: Smart Allowlist & Windows 11 Native Toast Alerts */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
          <div className="flex items-center gap-2">
            <ListChecks className="h-4 w-4 text-zinc-400" />
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                  Smart Allowlist &amp; Windows 11 Native Toast Alerts
                </h2>
                <span className="rounded border border-[#272C35] bg-[#0B0D10] px-1.5 py-0.2 font-mono text-[9px] font-semibold text-zinc-300 tabular-nums">
                  SUPPRESSED FP: {allowlist?.suppressed_count ?? 0}
                </span>
              </div>
              <p className="font-mono text-[9.5px] text-zinc-500">
                PERSISTENT FALSE-POSITIVE SUPPRESSION (DOMAINS · PROCESSES · SIGNERS · IPS) &amp; HIDDEN-ICONS WINRT TOAST NOTIFICATIONS
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={togglingToast || !allowlist}
              onClick={() => void onToggleToast(!(allowlist?.toast_enabled ?? true))}
              className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 font-mono text-[10px] font-semibold transition-colors disabled:opacity-50 cursor-pointer ${
                allowlist?.toast_enabled
                  ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E] hover:bg-[#19221E]'
                  : 'border-[#272C35] bg-[#14171D] text-zinc-400 hover:text-zinc-200'
              }`}
            >
              {togglingToast ? (
                <Loader2 className="h-3 w-3 animate-spin" />
              ) : (
                <Bell className="h-3 w-3" />
              )}
              <span>
                WIN11 TOAST NOTIFICATIONS: {allowlist?.toast_enabled ? 'ON' : 'OFF'}
              </span>
            </button>

            <button
              type="button"
              disabled={testingToast}
              onClick={() => void onTestToast()}
              className="inline-flex items-center gap-1.5 rounded border border-[#3D311E] bg-[#1C1812] px-2.5 py-1 font-mono text-[10px] font-semibold text-[#D4A24C] hover:bg-[#262016] disabled:opacity-50 cursor-pointer"
            >
              {testingToast ? (
                <Loader2 className="h-3 w-3 animate-spin" />
              ) : (
                <Bell className="h-3 w-3" />
              )}
              <span>TEST TOAST</span>
            </button>

            <button
              type="button"
              onClick={() => void onRefreshAllowlist()}
              className="rounded border border-[#2F3540] bg-[#181C23] p-1.5 text-zinc-300 hover:text-white cursor-pointer"
              title="Refresh Smart Allowlist"
            >
              <RefreshCw className="h-3 w-3" />
            </button>
          </div>
        </div>

        {/* Inline Add Form + 4-Tab Bar */}
        <div className="space-y-2.5 border-b border-[#1E222A] bg-[#0D0F13] px-4 py-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-0.5 rounded border border-[#22262E] bg-[#0A0B0D] p-0.5">
              {ALLOWLIST_TABS.map((tab) => {
                const count =
                  tab.kind === 'domain'
                    ? allowlist?.domains.length ?? 0
                    : tab.kind === 'process'
                      ? allowlist?.processes.length ?? 0
                      : tab.kind === 'signer'
                        ? allowlist?.signers.length ?? 0
                        : allowlist?.ips.length ?? 0
                return (
                  <button
                    key={tab.kind}
                    type="button"
                    onClick={() => {
                      setAllowlistTab(tab.kind)
                      setNewAllowKind(tab.kind)
                    }}
                    className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 font-mono text-[10px] font-medium transition-colors cursor-pointer ${
                      allowlistTab === tab.kind
                        ? 'bg-[#1C2028] text-zinc-100'
                        : 'text-zinc-400 hover:bg-[#14171D] hover:text-zinc-200'
                    }`}
                  >
                    <span>{tab.label}</span>
                    <span className="rounded border border-[#22262E] bg-[#111317] px-1 text-[9px] text-zinc-400 tabular-nums">
                      {count}
                    </span>
                  </button>
                )
              })}
            </div>

            <span className="font-mono text-[9.5px] text-zinc-500">
              Canary trips, Vault breaches &amp; MalwareBazaar hits are NEVER suppressed.
            </span>
          </div>

          <form onSubmit={handleAddAllowlistSubmit} className="flex flex-wrap items-center gap-2">
            <select
              value={newAllowKind}
              onChange={(e) => setNewAllowKind(e.target.value as AllowlistKind)}
              aria-label="Allowlist entry kind"
              className="rounded border border-[#272C35] bg-[#090A0C] px-2.5 py-1.5 font-mono text-[10.5px] text-zinc-200 focus:border-zinc-500 focus:outline-none"
            >
              <option value="domain">Domain</option>
              <option value="process">Process</option>
              <option value="signer">Signer</option>
              <option value="ip">IP</option>
            </select>

            <input
              type="text"
              value={newAllowValue}
              onChange={(e) => setNewAllowValue(e.target.value)}
              placeholder={activeAllowPlaceholder}
              className="min-w-[200px] flex-1 rounded border border-[#272C35] bg-[#090A0C] px-3 py-1.5 font-mono text-[10.5px] text-zinc-200 placeholder:text-zinc-600 focus:border-zinc-500 focus:outline-none"
            />

            <input
              type="text"
              value={newAllowNote}
              onChange={(e) => setNewAllowNote(e.target.value)}
              placeholder="Note (e.g. Benign JIT / Cloud Run CDN)…"
              className="min-w-[180px] flex-1 rounded border border-[#272C35] bg-[#090A0C] px-3 py-1.5 font-mono text-[10.5px] text-zinc-200 placeholder:text-zinc-600 focus:border-zinc-500 focus:outline-none"
            />

            <button
              type="submit"
              disabled={mutatingAllowlist || !newAllowValue.trim()}
              className="inline-flex items-center gap-1.5 rounded border border-[#24382E] bg-[#141A17] px-3 py-1.5 font-mono text-[10px] font-semibold text-[#6FB38E] hover:bg-[#19221E] disabled:opacity-50 cursor-pointer"
            >
              {mutatingAllowlist ? (
                <Loader2 className="h-3 w-3 animate-spin" />
              ) : (
                <Plus className="h-3 w-3" />
              )}
              <span>ADD</span>
            </button>
          </form>
        </div>

        {/* Allowlist Entries Table */}
        <div className="max-h-[220px] overflow-auto bg-[#0B0D10]">
          <table className="w-full text-left font-mono text-[11px]">
            <thead className="sticky top-0 z-10 border-b border-[#1E222A] bg-[#0D0F13] text-[9.5px] text-zinc-500 uppercase">
              <tr>
                <th className="px-4 py-1.5">VALUE ({allowlistTab.toUpperCase()})</th>
                <th className="px-3 py-1.5">ANALYST NOTE</th>
                <th className="px-3 py-1.5">ADDED</th>
                <th className="px-4 py-1.5 text-right">REMOVE</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1B1F27]">
              {activeAllowlistEntries.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-4 py-6 text-center text-zinc-500">
                    No allowlisted {allowlistTab} entries yet. Add one above or click ALLOWLIST on any suppressible detection.
                  </td>
                </tr>
              ) : (
                activeAllowlistEntries.map((entry) => (
                  <tr key={`${allowlistTab}_${entry.value}`} className="hover:bg-[#15181F]">
                    <td className="px-4 py-2 font-semibold text-zinc-100">{entry.value}</td>
                    <td className="px-3 py-2 text-[10px] text-zinc-400">
                      {entry.note || '—'}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 text-[10px] text-zinc-500 tabular-nums">
                      {entry.added_at ? formatDateTime(entry.added_at) : 'Seeded default'}
                    </td>
                    <td className="whitespace-nowrap px-4 py-2 text-right">
                      <button
                        type="button"
                        disabled={mutatingAllowlist}
                        onClick={() =>
                          void onRemoveAllowlist({
                            kind: allowlistTab,
                            value: entry.value,
                          })
                        }
                        title={`Remove ${entry.value} from ${allowlistTab} allowlist`}
                        className="inline-flex items-center justify-center rounded border border-[#272C35] bg-[#14171D] p-1 text-zinc-400 transition-colors hover:border-[#442328] hover:bg-[#1E1416] hover:text-[#E06464] disabled:opacity-50 cursor-pointer"
                      >
                        <X className="h-3 w-3" />
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Top Row: Real Canary Vault + Live Trip History */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* Canary Vault Decoys & Monitored Directories */}
        <section className="obsidian-panel rounded-md overflow-hidden xl:col-span-7 flex flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
            <div className="flex items-center gap-2">
              <Fingerprint className="h-4 w-4 text-[#6FB38E]" />
              <div>
                <h2 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                  Real OS Canary Vault · Windows ReadDirectoryChangesW
                </h2>
                <p className="font-mono text-[9.5px] text-zinc-500">
                  %USERPROFILE%\Documents\Tracebox-Canary\ · REAL WATCHDOG KERNEL NOTIFICATIONS
                </p>
              </div>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={runningProbe !== null}
                onClick={onRunCanaryProbe}
                className="flex items-center gap-1.5 rounded border border-[#3D311E] bg-[#1C1812] px-2.5 py-1 font-mono text-[10px] font-semibold text-[#D4A24C] hover:bg-[#262016] disabled:opacity-50 cursor-pointer"
              >
                {runningProbe === 'canary' ? (
                  <Loader2 className="h-3 w-3 animate-spin" />
                ) : (
                  <Fingerprint className="h-3 w-3" />
                )}
                <span>TEST CANARY TOUCH</span>
              </button>
              <button
                type="button"
                onClick={onRefreshDeception}
                className="rounded border border-[#2F3540] bg-[#181C23] p-1.5 text-zinc-300 hover:text-white cursor-pointer"
                title="Refresh Canary Vault status"
              >
                <RefreshCw className="h-3 w-3" />
              </button>
            </div>
          </div>

          {/* Watched Dirs + Add Custom Folder Form */}
          <div className="border-b border-[#1E222A] bg-[#0D0F13] px-4 py-2.5 space-y-2">
            <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
              <span className="text-zinc-500">WATCHED DIRS:</span>
              {(deception?.watched_dirs ?? []).map((dir) => (
                <span
                  key={dir}
                  className="rounded border border-[#24382E] bg-[#141A17] px-2 py-0.5 text-[#6FB38E]"
                >
                  {dir}
                </span>
              ))}
            </div>

            <form onSubmit={handleAddDir} className="flex gap-2">
              <input
                type="text"
                value={newDir}
                onChange={(e) => setNewDir(e.target.value)}
                placeholder="Add any real local Windows folder to live watchdog monitoring (e.g. C:\Users\Analyst\Documents\Finance)…"
                className="flex-1 rounded border border-[#272C35] bg-[#090A0C] px-3 py-1.5 font-mono text-[10.5px] text-zinc-200 placeholder:text-zinc-600 focus:border-zinc-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={addingDir || !newDir.trim()}
                className="flex items-center gap-1.5 rounded border border-[#323741] bg-[#1C2028] px-3 py-1.5 font-mono text-[10px] font-semibold text-zinc-200 hover:bg-[#242934] disabled:opacity-50 cursor-pointer"
              >
                {addingDir ? <Loader2 className="h-3 w-3 animate-spin" /> : <FolderPlus className="h-3 w-3" />}
                <span>WATCH DIR</span>
              </button>
            </form>
          </div>

          {/* Planted Canary Files Table */}
          <div className="overflow-auto">
            <table className="w-full text-left font-mono text-[11px]">
              <thead className="border-b border-[#1E222A] bg-[#0D0F13] text-[9.5px] text-zinc-500 uppercase">
                <tr>
                  <th className="px-4 py-2">DECOY FILE</th>
                  <th className="px-3 py-2">SIZE</th>
                  <th className="px-3 py-2">SHA-256 INTEGRITY</th>
                  <th className="px-4 py-2">MODIFIED</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1B1F27]">
                {(deception?.canary_files ?? []).length === 0 ? (
                  <tr>
                    <td colSpan={4} className="px-4 py-8 text-center text-zinc-500">
                      Loading planted canary decoy files…
                    </td>
                  </tr>
                ) : (
                  (deception?.canary_files ?? []).map((f) => (
                    <tr key={f.path} className="hover:bg-[#15181F]">
                      <td className="px-4 py-2">
                        <div className="font-semibold text-zinc-100">{f.name}</div>
                        <div className="truncate text-[9.5px] text-zinc-500">{f.path}</div>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2 text-zinc-300 tabular-nums">
                        {formatBytes(f.size_bytes)}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2">
                        <button
                          type="button"
                          onClick={() => void handleCopySha(f.sha256)}
                          className="inline-flex items-center gap-1 text-[10px] text-zinc-400 hover:text-zinc-200 cursor-pointer"
                          title={f.sha256}
                        >
                          <span>{truncateHash(f.sha256, 16)}</span>
                          {copiedSha === f.sha256 ? (
                            <Check className="h-3 w-3 text-[#6FB38E]" />
                          ) : (
                            <Copy className="h-3 w-3" />
                          )}
                        </button>
                      </td>
                      <td className="whitespace-nowrap px-4 py-2 text-[10px] text-zinc-400 tabular-nums">
                        {formatDateTime(f.last_modified)}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </section>

        {/* Live Canary Trip History */}
        <section className="obsidian-panel rounded-md overflow-hidden xl:col-span-5 flex flex-col">
          <div className="flex items-center justify-between border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
            <div className="flex items-center gap-2">
              <FileWarning className="h-4 w-4 text-[#E06464]" />
              <div>
                <h2 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                  Live Canary Trip History
                </h2>
                <p className="font-mono text-[9.5px] text-zinc-500">
                  REAL FILESYSTEM ACCESS EVENTS &amp; ACTIVE PROCESS SNAPSHOT
                </p>
              </div>
            </div>
            <span
              className={`rounded border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold tabular-nums ${
                (deception?.trips.length ?? 0) > 0
                  ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                  : 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
              }`}
            >
              {deception?.trips.length ?? 0} TRIPS
            </span>
          </div>

          <div className="max-h-[340px] flex-1 overflow-y-auto divide-y divide-[#1B1F27] bg-[#0B0D10]">
            {(deception?.trips ?? []).length === 0 ? (
              <div className="p-8 text-center font-mono text-[11px] text-zinc-500">
                Zero canary trips recorded. Open or edit any file in{' '}
                <span className="text-zinc-300">Tracebox-Canary</span> or click{' '}
                <span className="text-[#D4A24C]">TEST CANARY TOUCH</span> to verify live kernel detection.
              </div>
            ) : (
              (deception?.trips ?? []).map((trip, idx) => (
                <div key={trip.id ?? `${trip.ts}_${idx}`} className="p-3.5 hover:bg-[#15181F] space-y-1.5 font-mono text-[10.5px]">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="rounded border border-[#442328] bg-[#1E1416] px-1.5 py-0.5 text-[9px] font-semibold text-[#E06464] uppercase">
                        {trip.event_type}
                      </span>
                      <span className="font-semibold text-zinc-100">{trip.file_name}</span>
                    </div>
                    <span className="text-[10px] text-zinc-500 tabular-nums">
                      {formatTimeShort(trip.ts)}
                    </span>
                  </div>
                  <div className="truncate text-[9.5px] text-zinc-500">{trip.file_path}</div>

                  {trip.recent_active_processes && trip.recent_active_processes.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1 pt-0.5">
                      <span className="text-[9px] text-zinc-500">ACTIVE PROCS:</span>
                      {trip.recent_active_processes.slice(0, 4).map((p, pi) => (
                        <span
                          key={pi}
                          className="rounded border border-[#22262E] bg-[#111317] px-1.5 py-0.2 text-[9px] text-zinc-300"
                        >
                          {p.name || 'proc'} ({p.pid ?? '?'})
                        </span>
                      ))}
                    </div>
                  )}

                  <div className="flex items-center justify-between pt-1">
                    <span className="text-[9.5px] text-zinc-500">
                      {trip.audit_hash ? `SHA ${truncateHash(trip.audit_hash, 12)}` : 'Watchdog Verified'}
                    </span>
                    <button
                      type="button"
                      onClick={() =>
                        onInvestigate('detection', trip.id ?? `canary_${idx}`, {
                          type: 'canary_trip',
                          ...trip,
                        })
                      }
                      className="inline-flex items-center gap-1 rounded border border-[#2F3540] bg-[#181C23] px-2 py-0.5 text-[9.5px] font-semibold text-zinc-200 hover:border-zinc-400 hover:text-white cursor-pointer"
                    >
                      <Sparkles className="h-3 w-3" />
                      <span>INVESTIGATE</span>
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </section>
      </div>

      {/* Bottom: Unified Kernel Telemetry & Windows Forensics Stream (Sysmon / SACL 4663 / Windows Logs) */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        {/* Header Bar with Sub-Tabs */}
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
          <div className="flex flex-wrap items-center gap-3">
            <div className="flex items-center gap-2">
              {activeSubTab === 'sysmon' ? (
                <Cpu className="h-4 w-4 text-zinc-400" />
              ) : activeSubTab === 'sacl' ? (
                <ShieldAlert className="h-4 w-4 text-[#D4A24C]" />
              ) : (
                <ScrollText className="h-4 w-4 text-zinc-400" />
              )}
              <div>
                <h2 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                  {activeSubTab === 'sysmon'
                    ? 'Sysmon Kernel Telemetry · Live Driver Stream'
                    : activeSubTab === 'sacl'
                      ? 'Security SACL (4663/4625) · Kernel Object Access & Logon Audits'
                      : 'Real Windows Event Logs · Live Forensics Stream'}
                </h2>
                <p className="font-mono text-[9.5px] text-zinc-500">
                  {activeSubTab === 'sysmon'
                    ? 'ID 1 PROCESS CREATE (PARENT→CHILD + SHA-256) · ID 3 NETWORK · ID 11 FILE CREATE · ID 22 EXACT-PID DNS'
                    : activeSubTab === 'sacl'
                      ? 'KERNEL-VERIFIED CANARY READ AUDITS (4663) · FAILED LOGONS (4625) · SCHEDULED TASKS (4698)'
                      : 'POWERSHELL/OPERATIONAL · WINDOWS DEFENDER/OPERATIONAL · SYSTEM · SECURITY'}
                </p>
              </div>
            </div>

            {/* Clean Sub-Tab Switcher */}
            <div className="flex flex-wrap items-center gap-0.5 rounded border border-[#22262E] bg-[#0A0B0D] p-0.5">
              <button
                type="button"
                onClick={() => setActiveSubTab('sysmon')}
                className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 font-mono text-[10px] font-medium transition-colors cursor-pointer ${
                  activeSubTab === 'sysmon'
                    ? 'bg-[#1C2028] text-zinc-100'
                    : 'text-zinc-400 hover:bg-[#14171D] hover:text-zinc-200'
                }`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    sysmonActive ? 'bg-[#4A9670]' : 'bg-[#C9963A]'
                  }`}
                />
                <span>Sysmon Kernel</span>
                <span className="rounded border border-[#22262E] bg-[#111317] px-1 text-[9px] text-zinc-400 tabular-nums">
                  {sysmonEvents.length}
                </span>
              </button>

              <button
                type="button"
                onClick={() => setActiveSubTab('sacl')}
                className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 font-mono text-[10px] font-medium transition-colors cursor-pointer ${
                  activeSubTab === 'sacl'
                    ? 'bg-[#1C2028] text-zinc-100'
                    : 'text-zinc-400 hover:bg-[#14171D] hover:text-zinc-200'
                }`}
              >
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    saclActive ? 'bg-[#4A9670]' : 'bg-[#C9963A]'
                  }`}
                />
                <span>Security SACL (4663/4625)</span>
                <span
                  className={`rounded border px-1 text-[9px] tabular-nums ${
                    saclEvents.some((e) => e.event_id === 4663)
                      ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                      : 'border-[#22262E] bg-[#111317] text-zinc-400'
                  }`}
                >
                  {saclEvents.length}
                </span>
              </button>

              <button
                type="button"
                onClick={() => setActiveSubTab('windows')}
                className={`inline-flex items-center gap-1.5 rounded px-2.5 py-1 font-mono text-[10px] font-medium transition-colors cursor-pointer ${
                  activeSubTab === 'windows'
                    ? 'bg-[#1C2028] text-zinc-100'
                    : 'text-zinc-400 hover:bg-[#14171D] hover:text-zinc-200'
                }`}
              >
                <span>Windows Logs</span>
                <span className="rounded border border-[#22262E] bg-[#111317] px-1 text-[9px] text-zinc-400 tabular-nums">
                  {eventLogs.length}
                </span>
              </button>
            </div>
          </div>

          {/* Right Filter Controls (Dynamic per Sub-Tab) */}
          <div className="flex flex-wrap items-center gap-2">
            {activeSubTab === 'sysmon' && (
              <div className="flex items-center gap-0.5 rounded border border-[#22262E] bg-[#0A0B0D] p-0.5">
                {SYSMON_FILTERS.map((flt) => (
                  <button
                    key={flt.id}
                    type="button"
                    onClick={() => onChangeSysmonFilter(flt.id)}
                    className={`rounded px-2 py-1 font-mono text-[9.5px] font-medium cursor-pointer ${
                      sysmonFilter === flt.id
                        ? 'bg-[#1F242D] text-zinc-100'
                        : 'text-zinc-500 hover:text-zinc-300'
                    }`}
                  >
                    {flt.label}
                  </button>
                ))}
              </div>
            )}

            {activeSubTab === 'sacl' && (
              <div className="flex items-center gap-0.5 rounded border border-[#22262E] bg-[#0A0B0D] p-0.5">
                {SACL_FILTERS.map((flt) => (
                  <button
                    key={flt.id}
                    type="button"
                    onClick={() => setSaclFilter(flt.id)}
                    className={`rounded px-2 py-1 font-mono text-[9.5px] font-medium cursor-pointer ${
                      saclFilter === flt.id
                        ? 'bg-[#1F242D] text-zinc-100'
                        : 'text-zinc-500 hover:text-zinc-300'
                    }`}
                  >
                    {flt.label}
                  </button>
                ))}
              </div>
            )}

            {activeSubTab === 'windows' && (
              <div className="flex items-center gap-0.5 rounded border border-[#22262E] bg-[#0A0B0D] p-0.5">
                {LOG_SOURCES.map((src) => (
                  <button
                    key={src.id}
                    type="button"
                    onClick={() => onChangeLogSource(src.id)}
                    className={`rounded px-2 py-1 font-mono text-[9.5px] font-medium cursor-pointer ${
                      logSource === src.id
                        ? 'bg-[#1F242D] text-zinc-100'
                        : 'text-zinc-500 hover:text-zinc-300'
                    }`}
                  >
                    {src.label}
                  </button>
                ))}
              </div>
            )}

            <button
              type="button"
              onClick={() => setOnlyRiskyLogs((v) => !v)}
              className={`rounded border px-2 py-1 font-mono text-[9.5px] font-medium cursor-pointer ${
                onlyRiskyLogs
                  ? 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                  : 'border-[#272C35] bg-[#14171D] text-zinc-400 hover:text-zinc-200'
              }`}
            >
              RISK &gt; 0
            </button>

            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1.5 h-3.5 w-3.5 text-zinc-500" />
              <input
                type="text"
                value={logSearch}
                onChange={(e) => setLogSearch(e.target.value)}
                placeholder={
                  activeSubTab === 'sysmon'
                    ? 'Filter PID, parent, SHA-256, DNS…'
                    : activeSubTab === 'sacl'
                      ? 'Filter PID, image, object, user…'
                      : 'Filter Event ID, text, MITRE…'
                }
                className="w-48 rounded border border-[#272C35] bg-[#0A0B0D] py-1 pl-8 pr-2.5 font-mono text-[10.5px] text-zinc-200 placeholder:text-zinc-600 focus:border-zinc-500 focus:outline-none"
              />
            </div>

            <button
              type="button"
              disabled={
                activeSubTab === 'sysmon'
                  ? loadingSysmon
                  : activeSubTab === 'sacl'
                    ? loadingSacl
                    : loadingLogs
              }
              onClick={() => {
                if (activeSubTab === 'sysmon') void onRefreshSysmon()
                else if (activeSubTab === 'sacl') void onRefreshSacl()
                else void onRefreshLogs()
              }}
              className="flex items-center gap-1 rounded border border-[#2F3540] bg-[#181C23] px-2.5 py-1 font-mono text-[10px] text-zinc-300 hover:text-white disabled:opacity-50 cursor-pointer"
            >
              <RefreshCw
                className={`h-3 w-3 ${
                  (activeSubTab === 'sysmon' && loadingSysmon) ||
                  (activeSubTab === 'sacl' && loadingSacl) ||
                  (activeSubTab === 'windows' && loadingLogs)
                    ? 'animate-spin'
                    : ''
                }`}
              />
              <span>REFRESH</span>
            </button>
          </div>
        </div>

        {/* Sub-Tab 1: Sysmon Kernel Stream */}
        {activeSubTab === 'sysmon' && (
          <div className="max-h-[480px] overflow-auto">
            <table className="w-full text-left font-mono text-[11px]">
              <thead className="sticky top-0 z-10 border-b border-[#1E222A] bg-[#0D0F13] text-[9.5px] text-zinc-500 uppercase">
                <tr>
                  <th className="px-3.5 py-2">TIMESTAMP</th>
                  <th className="px-3 py-2">EVENT</th>
                  <th className="px-3 py-2">PID &amp; PROCESS</th>
                  <th className="px-3 py-2">KERNEL TELEMETRY DETAIL</th>
                  <th className="px-3 py-2">RISK / MITRE</th>
                  <th className="px-3.5 py-2 text-right">AI SOC</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1B1F27]">
                {filteredSysmon.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-10 text-center text-zinc-500">
                      {loadingSysmon
                        ? 'Querying Microsoft-Windows-Sysmon/Operational…'
                        : !sysmonActive
                          ? 'Sysmon64 kernel driver is currently in STANDBY — install/start Sysmon64 to stream real ID 1 ProcessCreate, ID 3 NetworkConnect, ID 11 FileCreate, and ID 22 exact-PID DNS events.'
                          : 'No Sysmon kernel events match the active filter.'}
                    </td>
                  </tr>
                ) : (
                  filteredSysmon.map((ev) => {
                    const badge = sysmonEventBadge(ev.event_id)
                    const isExpanded = expandedSysmonId === ev.id
                    const touchesCanary = (ev.target_filename || '')
                      .toLowerCase()
                      .includes('tracebox-canary')

                    return (
                      <tr
                        key={ev.id}
                        onClick={() =>
                          setExpandedSysmonId((prev) => (prev === ev.id ? null : ev.id))
                        }
                        className={`cursor-pointer transition-colors ${
                          ev.risk_score >= 70 || touchesCanary
                            ? 'bg-[#191315] hover:bg-[#20171A]'
                            : ev.risk_score > 0
                              ? 'bg-[#171410] hover:bg-[#1D1913]'
                              : 'hover:bg-[#15181F]'
                        }`}
                      >
                        <td className="whitespace-nowrap px-3.5 py-2 align-top text-[10px] text-zinc-500 tabular-nums">
                          {formatDateTime(ev.timestamp)}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2 align-top">
                          <span
                            className={`inline-block rounded border px-1.5 py-0.5 text-[9px] font-semibold uppercase ${badge.cls}`}
                          >
                            {badge.short}
                          </span>
                          <div className="mt-0.5 text-[9px] text-zinc-500">{ev.event_name}</div>
                        </td>
                        <td className="whitespace-nowrap px-3 py-2 align-top tabular-nums">
                          <div className="font-semibold text-zinc-100">
                            {ev.process_name || 'unknown'}
                          </div>
                          <div className="text-[9.5px] text-zinc-400">
                            PID {ev.pid ?? '—'}
                            {ev.user ? ` · ${truncateText(ev.user, 22)}` : ''}
                          </div>
                        </td>
                        <td className="max-w-xl px-3 py-2 align-top text-[10.5px] text-zinc-300 space-y-1">
                          {ev.event_id === 1 && (
                            <>
                              <div className="flex flex-wrap items-center gap-1.5 text-[10px]">
                                <span className="text-zinc-400">
                                  {ev.parent_name || 'parent'}
                                  {ev.parent_pid != null ? ` (${ev.parent_pid})` : ''}
                                </span>
                                <span className="text-zinc-600">→</span>
                                <span className="font-semibold text-zinc-100">
                                  {ev.process_name || 'child'}
                                  {ev.pid != null ? ` (${ev.pid})` : ''}
                                </span>
                                {ev.sha256 && (
                                  <button
                                    type="button"
                                    onClick={(e) => {
                                      e.stopPropagation()
                                      void handleCopySha(ev.sha256 || '')
                                    }}
                                    title={ev.sha256}
                                    className="inline-flex items-center gap-1 rounded border border-[#22262E] bg-[#111317] px-1.5 py-0.2 text-[9px] text-zinc-400 hover:border-[#323741] hover:text-zinc-200 cursor-pointer"
                                  >
                                    <span>SHA {truncateHash(ev.sha256, 12)}</span>
                                    {copiedSha === ev.sha256 ? (
                                      <Check className="h-2.5 w-2.5 text-[#6FB38E]" />
                                    ) : (
                                      <Copy className="h-2.5 w-2.5" />
                                    )}
                                  </button>
                                )}
                              </div>
                              <div
                                className={
                                  isExpanded
                                    ? 'whitespace-pre-wrap break-all text-zinc-300'
                                    : 'truncate text-zinc-400'
                                }
                              >
                                {ev.command_line || ev.image || '—'}
                              </div>
                            </>
                          )}

                          {ev.event_id === 3 && (
                            <div>
                              <span className="font-semibold text-zinc-100 tabular-nums">
                                {ev.destination_ip || '—'}
                                {ev.destination_port != null ? `:${ev.destination_port}` : ''}
                              </span>
                              {ev.image && (
                                <div className="truncate text-[9.5px] text-zinc-500">{ev.image}</div>
                              )}
                            </div>
                          )}

                          {ev.event_id === 11 && (
                            <div>
                              <span
                                className={`break-all ${
                                  touchesCanary ? 'font-semibold text-[#E06464]' : 'text-zinc-200'
                                }`}
                              >
                                {ev.target_filename || '—'}
                              </span>
                              {ev.image && (
                                <div className="truncate text-[9.5px] text-zinc-500">
                                  by {ev.image}
                                </div>
                              )}
                            </div>
                          )}

                          {ev.event_id === 22 && (
                            <div>
                              <span className="font-semibold text-zinc-100">
                                {ev.query_name || '—'}
                              </span>
                              <span className="ml-2 rounded border border-[#22262E] bg-[#111317] px-1.5 py-0.2 text-[9px] text-zinc-400 tabular-nums">
                                PID {ev.pid ?? '?'}
                              </span>
                              {ev.image && (
                                <div className="truncate text-[9.5px] text-zinc-500">{ev.image}</div>
                              )}
                            </div>
                          )}

                          {![1, 3, 11, 22].includes(ev.event_id) && (
                            <div className="truncate text-zinc-300">
                              {ev.command_line ||
                                ev.target_filename ||
                                ev.query_name ||
                                ev.destination_ip ||
                                ev.image ||
                                '—'}
                            </div>
                          )}

                          {isExpanded && (
                            <div className="mt-1.5 rounded border border-[#1E222A] bg-[#0B0D10] p-2 text-[9.5px] text-zinc-400 space-y-0.5">
                              {ev.image && <div className="break-all">Image: {ev.image}</div>}
                              {ev.parent_image && (
                                <div className="break-all">Parent: {ev.parent_image}</div>
                              )}
                              {ev.hashes && <div className="break-all">Hashes: {ev.hashes}</div>}
                              {ev.risk_reasons && ev.risk_reasons.length > 0 && (
                                <div className="text-[#D4A24C]">
                                  Signals: {ev.risk_reasons.join(' · ')}
                                </div>
                              )}
                            </div>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2 align-top">
                          <div className="flex flex-col items-start gap-1">
                            <span
                              className={`rounded border px-1.5 py-0.5 text-[9px] font-semibold tabular-nums uppercase ${severityBadgeClass(
                                ev.risk_score >= 75
                                  ? 'CRITICAL'
                                  : ev.risk_score >= 45
                                    ? 'MEDIUM'
                                    : ev.risk_score > 0
                                      ? 'LOW'
                                      : 'INFO',
                              )}`}
                            >
                              RISK {Math.round(ev.risk_score)}
                            </span>
                            {ev.mitre_hint && (
                              <span className="rounded border border-[#272C35] bg-[#14171D] px-1 py-0.5 text-[9px] text-zinc-400">
                                {ev.mitre_hint}
                              </span>
                            )}
                          </div>
                        </td>
                        <td
                          className="whitespace-nowrap px-3.5 py-2 align-top text-right"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <button
                            type="button"
                            onClick={() =>
                              onInvestigate(
                                'eventlog',
                                `Sysmon:${ev.event_id}:PID${ev.pid ?? 0}`,
                                { source: 'Sysmon', ...ev },
                              )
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
          </div>
        )}

        {/* Sub-Tab 2: Security SACL (4663 / 4625 / 4698) */}
        {activeSubTab === 'sacl' && (
          <div className="max-h-[480px] overflow-auto">
            <table className="w-full text-left font-mono text-[11px]">
              <thead className="sticky top-0 z-10 border-b border-[#1E222A] bg-[#0D0F13] text-[9.5px] text-zinc-500 uppercase">
                <tr>
                  <th className="px-3.5 py-2">TIMESTAMP</th>
                  <th className="px-3 py-2">EVENT ID</th>
                  <th className="px-3 py-2">EXACT PID &amp; PROCESS IMAGE</th>
                  <th className="px-3 py-2">OBJECT PATH / AUDIT TARGET</th>
                  <th className="px-3 py-2">ACCESS MASK &amp; WINDOWS USER</th>
                  <th className="px-3.5 py-2 text-right">AI SOC</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1B1F27]">
                {filteredSacl.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-10 text-center text-zinc-500">
                      {loadingSacl
                        ? 'Reading kernel Security SACL tail (4663 / 4625 / 4698)…'
                        : !saclActive
                          ? 'Security SACL tail (Tracebox-SecTail → data/security_events_tail.json) is pending elevation setup. Once armed, exact accessing PID, Process Image, Object Path, Access Mask, and Windows User appear here for every Canary read (4663), failed logon (4625), and scheduled task (4698).'
                          : 'No Security SACL (4663 / 4625 / 4698) audit events match the active filter.'}
                    </td>
                  </tr>
                ) : (
                  filteredSacl.map((ev) => {
                    const isCanary = (ev.object_name || '')
                      .toLowerCase()
                      .includes('tracebox-canary')
                    const badge = saclEventBadge(ev.event_id, isCanary)

                    return (
                      <tr
                        key={ev.id}
                        className={`transition-colors ${
                          (ev.event_id === 4663 && isCanary) || ev.risk_score >= 70
                            ? 'bg-[#191315] hover:bg-[#20171A]'
                            : ev.risk_score > 0 || ev.event_id === 4625 || ev.event_id === 4698
                              ? 'bg-[#171410] hover:bg-[#1D1913]'
                              : 'hover:bg-[#15181F]'
                        }`}
                      >
                        <td className="whitespace-nowrap px-3.5 py-2 align-top text-[10px] text-zinc-500 tabular-nums">
                          {formatDateTime(ev.timestamp)}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2 align-top">
                          <span
                            className={`inline-block rounded border px-1.5 py-0.5 text-[9px] font-semibold uppercase ${badge.cls}`}
                          >
                            {badge.label}
                          </span>
                          {ev.mitre_hint && (
                            <div className="mt-1">
                              <span className="rounded border border-[#272C35] bg-[#14171D] px-1 py-0.5 text-[9px] text-zinc-400">
                                {ev.mitre_hint}
                              </span>
                            </div>
                          )}
                        </td>
                        <td className="max-w-xs px-3 py-2 align-top tabular-nums">
                          <div className="flex items-center gap-1.5">
                            <span className="rounded border border-[#2B303A] bg-[#14171D] px-1.5 py-0.2 text-[9.5px] font-semibold text-zinc-100">
                              PID {ev.pid ?? '—'}
                            </span>
                            {ev.risk_score > 0 && (
                              <span className="text-[9.5px] font-semibold text-[#D4A24C]">
                                RISK {Math.round(ev.risk_score)}
                              </span>
                            )}
                          </div>
                          <div
                            className="mt-0.5 truncate text-[10px] text-zinc-300"
                            title={ev.process_name || ''}
                          >
                            {ev.process_name || 'Kernel / Logon Subsystem'}
                          </div>
                        </td>
                        <td className="max-w-md px-3 py-2 align-top text-[10.5px]">
                          {ev.object_name ? (
                            <div
                              className={`break-all ${
                                isCanary ? 'font-semibold text-[#E06464]' : 'text-zinc-200'
                              }`}
                            >
                              {ev.object_name}
                            </div>
                          ) : ev.task_name ? (
                            <div className="break-all text-zinc-200">Task: {ev.task_name}</div>
                          ) : ev.source_ip ? (
                            <div className="text-zinc-200 tabular-nums">
                              Source IP: {ev.source_ip}
                            </div>
                          ) : (
                            <div className="text-zinc-400">{ev.message || '—'}</div>
                          )}
                          {ev.message && (ev.object_name || ev.task_name || ev.source_ip) && (
                            <div className="mt-0.5 line-clamp-1 text-[9.5px] text-zinc-500">
                              {ev.message}
                            </div>
                          )}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2 align-top text-[10px]">
                          <div className="text-zinc-200">
                            {ev.access_mask || ev.accesses || (ev.event_id === 4625 ? 'Auth Failure' : 'Audit')}
                          </div>
                          <div className="mt-0.5 text-[9.5px] text-zinc-400">
                            User: <span className="text-zinc-200">{ev.user || '—'}</span>
                          </div>
                        </td>
                        <td className="whitespace-nowrap px-3.5 py-2 align-top text-right">
                          <button
                            type="button"
                            onClick={() =>
                              onInvestigate(
                                'eventlog',
                                `SecuritySACL:${ev.event_id}:PID${ev.pid ?? 0}`,
                                { source: 'Security-SACL', ...ev },
                              )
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
          </div>
        )}

        {/* Sub-Tab 3: Existing Windows Event Logs (PowerShell / Defender / System / Security) */}
        {activeSubTab === 'windows' && (
          <div className="max-h-[460px] overflow-auto">
            <table className="w-full text-left font-mono text-[11px]">
              <thead className="sticky top-0 z-10 border-b border-[#1E222A] bg-[#0D0F13] text-[9.5px] text-zinc-500 uppercase">
                <tr>
                  <th className="px-3.5 py-2">TIMESTAMP</th>
                  <th className="px-3 py-2">SOURCE</th>
                  <th className="px-3 py-2">EVENT ID</th>
                  <th className="px-3 py-2">LEVEL / RISK</th>
                  <th className="px-3 py-2">EVENT MESSAGE</th>
                  <th className="px-3.5 py-2 text-right">AI SOC</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1B1F27]">
                {filteredLogs.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-10 text-center text-zinc-500">
                      {loadingLogs
                        ? 'Querying Windows Event Logs…'
                        : 'No matching Windows Event Log records found.'}
                    </td>
                  </tr>
                ) : (
                  filteredLogs.map((ev) => {
                    const isExpanded = expandedLogId === ev.id
                    return (
                      <tr
                        key={ev.id}
                        onClick={() => setExpandedLogId((prev) => (prev === ev.id ? null : ev.id))}
                        className={`cursor-pointer transition-colors ${
                          ev.risk_score >= 50
                            ? 'bg-[#191315] hover:bg-[#20171A]'
                            : ev.risk_score > 0
                              ? 'bg-[#171410] hover:bg-[#1D1913]'
                              : 'hover:bg-[#15181F]'
                        }`}
                      >
                        <td className="whitespace-nowrap px-3.5 py-2 align-top text-[10px] text-zinc-500 tabular-nums">
                          {formatDateTime(ev.timestamp)}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2 align-top text-zinc-300">
                          {ev.source}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2 align-top font-semibold text-zinc-100 tabular-nums">
                          {ev.event_id}
                        </td>
                        <td className="whitespace-nowrap px-3 py-2 align-top">
                          <div className="flex items-center gap-1.5">
                            <span
                              className={`rounded border px-1.5 py-0.5 text-[9px] font-semibold uppercase ${severityBadgeClass(
                                ev.risk_score >= 70
                                  ? 'CRITICAL'
                                  : ev.risk_score >= 40
                                    ? 'MEDIUM'
                                    : ev.level,
                              )}`}
                            >
                              {ev.level} · {Math.round(ev.risk_score)}
                            </span>
                            {ev.mitre_hint && (
                              <span className="rounded border border-[#272C35] bg-[#14171D] px-1 py-0.5 text-[9px] text-zinc-400">
                                {ev.mitre_hint}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="max-w-xl px-3 py-2 align-top text-[10.5px] text-zinc-300">
                          <div className={isExpanded ? 'whitespace-pre-wrap break-words' : 'line-clamp-2'}>
                            {ev.message || '—'}
                          </div>
                        </td>
                        <td
                          className="whitespace-nowrap px-3.5 py-2 align-top text-right"
                          onClick={(e) => e.stopPropagation()}
                        >
                          <button
                            type="button"
                            onClick={() =>
                              onInvestigate('eventlog', `${ev.source}:${ev.event_id}`, { ...ev })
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
          </div>
        )}
      </section>
    </div>
  )
}
