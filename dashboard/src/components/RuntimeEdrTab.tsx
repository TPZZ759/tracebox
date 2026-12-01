import { useMemo, useState } from 'react'
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  Cpu,
  FileSearch,
  Loader2,
  Lock,
  Pause,
  Play,
  Radar,
  RefreshCw,
  Search,
  ShieldCheck,
  Skull,
  Sparkles,
  Terminal,
} from 'lucide-react'
import type {
  GpuBenchmarkResult,
  GpuComputeStatus,
  LiveProcess,
  MemoryScanResult,
  ProcessIntegrityVerdict,
  SubjectType,
  YaraXScanResult,
} from '../types'
import {
  copyText,
  formatNumRate,
  riskBarClass,
  severityBadgeClass,
  truncateHash,
  truncateText,
} from '../utils'

interface RuntimeEdrTabProps {
  processes: LiveProcess[]
  total: number
  loading: boolean
  busyPid: number | null
  processIntegrity?: ProcessIntegrityVerdict[]
  loadingIntegrity?: boolean
  gpuStatus?: GpuComputeStatus | null
  gpuBenchmark?: GpuBenchmarkResult | null
  runningGpuBench?: boolean
  onToggleGpu?: (enabled: boolean) => Promise<void>
  onRunGpuBenchmark?: () => Promise<void>
  onRefresh: () => Promise<void>
  onRefreshIntegrity?: () => Promise<void>
  onSuspendPid: (pid: number) => Promise<void>
  onResumePid: (pid: number) => Promise<void>
  onKillPid: (pid: number) => Promise<void>
  onScanMemoryPid: (pid: number) => Promise<MemoryScanResult | null>
  onScanYaraXPid: (pid: number) => Promise<YaraXScanResult | null>
  onInvestigate: (
    subjectType: SubjectType,
    subjectId: string,
    context: Record<string, unknown>,
  ) => void
}

type SortKey =
  | 'risk_score'
  | 'read_mbps'
  | 'memory_mb'
  | 'external_socket_count'
  | 'pid'
  | 'name'
  | 'signature_status'

function formatSignerShort(signer?: string | null): string {
  if (!signer) return 'Publisher'
  let clean = signer.trim()
  const cnMatch = clean.match(/CN=([^,]+)/i)
  if (cnMatch) {
    clean = cnMatch[1].trim().replace(/^"|"$/g, '')
  } else {
    const oMatch = clean.match(/O=([^,]+)/i)
    if (oMatch) clean = oMatch[1].trim().replace(/^"|"$/g, '')
  }
  const lower = clean.toLowerCase()
  if (lower.includes('microsoft')) return 'Microsoft'
  if (lower.includes('nvidia')) return 'NVIDIA'
  if (lower.includes('google')) return 'Google'
  if (lower.includes('intel')) return 'Intel'
  if (lower.includes('brave')) return 'Brave'
  if (lower.includes('tailscale')) return 'Tailscale'
  if (lower.includes('python software foundation')) return 'Python'
  if (lower.includes('valve')) return 'Valve'
  if (lower.includes('realtek')) return 'Realtek'
  if (lower.includes('adobe')) return 'Adobe'
  if (lower.includes('apple')) return 'Apple'
  clean = clean.replace(/,?\s*(Inc\.?|LLC|Corp\.?|Corporation|Ltd\.?|Limited|GmbH)\.?$/i, '').trim()
  return truncateText(clean || 'Publisher', 18)
}

function signatureSortRank(proc: LiveProcess): number {
  if (proc.malwarebazaar_status === 'MALICIOUS') return 4
  const st = String(proc.signature_status || 'UNKNOWN').toUpperCase()
  if (st === 'UNSIGNED') return 3
  if (st === 'UNKNOWN') return 2
  if (st === 'SIGNED_OTHER') return 1
  return 0
}

export function RuntimeEdrTab({
  processes,
  total,
  loading,
  busyPid,
  processIntegrity = [],
  loadingIntegrity = false,
  gpuStatus = null,
  gpuBenchmark = null,
  runningGpuBench = false,
  onToggleGpu,
  onRunGpuBenchmark,
  onRefresh,
  onRefreshIntegrity,
  onSuspendPid,
  onResumePid,
  onKillPid,
  onScanMemoryPid,
  onScanYaraXPid,
  onInvestigate,
}: RuntimeEdrTabProps) {
  const integrityByPid = useMemo(() => {
    const map = new Map<number, ProcessIntegrityVerdict>()
    for (const v of processIntegrity) {
      map.set(v.pid, v)
    }
    return map
  }, [processIntegrity])

  const integrityStats = useMemo(() => {
    const trusted = processIntegrity.filter((v) => v.trusted).length
    const untrusted = processIntegrity.filter((v) => !v.trusted).length
    const cdpCount = processIntegrity.filter((v) => v.cdp_flags_detected.length > 0).length
    return { total: processIntegrity.length, trusted, untrusted, cdpCount }
  }, [processIntegrity])
  const [search, setSearch] = useState('')
  const [onlyNetworked, setOnlyNetworked] = useState(false)
  const [onlyRisky, setOnlyRisky] = useState(false)
  const [onlyScripts, setOnlyScripts] = useState(false)
  const [onlyUnsigned, setOnlyUnsigned] = useState(false)
  const [sortKey, setSortKey] = useState<SortKey>('risk_score')
  const [sortDir, setSortDir] = useState<'desc' | 'asc'>('desc')
  const [expandedPid, setExpandedPid] = useState<number | null>(null)
  const [confirmKillPid, setConfirmKillPid] = useState<number | null>(null)
  const [copiedShaPid, setCopiedShaPid] = useState<number | null>(null)
  const [memResultsByPid, setMemResultsByPid] = useState<Record<number, MemoryScanResult>>({})
  const [yaraResultsByPid, setYaraResultsByPid] = useState<Record<number, YaraXScanResult>>({})
  const [scanningMemPid, setScanningMemPid] = useState<number | null>(null)
  const [scanningYaraPid, setScanningYaraPid] = useState<number | null>(null)

  const handleTriggerMemScan = async (pid: number) => {
    setExpandedPid(pid)
    setScanningMemPid(pid)
    try {
      const res = await onScanMemoryPid(pid)
      if (res) {
        setMemResultsByPid((prev) => ({ ...prev, [pid]: res }))
      }
    } finally {
      setScanningMemPid((prev) => (prev === pid ? null : prev))
    }
  }

  const handleTriggerYaraScan = async (pid: number) => {
    setExpandedPid(pid)
    setScanningYaraPid(pid)
    try {
      const res = await onScanYaraXPid(pid)
      if (res) {
        setYaraResultsByPid((prev) => ({ ...prev, [pid]: res }))
      }
    } finally {
      setScanningYaraPid((prev) => (prev === pid ? null : prev))
    }
  }

  const handleCopySha = async (pid: number, sha256: string) => {
    await copyText(sha256)
    setCopiedShaPid(pid)
    setTimeout(() => setCopiedShaPid((prev) => (prev === pid ? null : prev)), 1600)
  }

  const handleSort = (key: SortKey) => {
    if (sortKey === key) {
      setSortDir((d) => (d === 'desc' ? 'asc' : 'desc'))
    } else {
      setSortKey(key)
      setSortDir(key === 'name' ? 'asc' : 'desc')
    }
  }

  const summary = useMemo(() => {
    let networked = 0
    let risky = 0
    let scripts = 0
    let unsigned = 0
    let malicious = 0
    let suspended = 0
    let totalRead = 0
    for (const p of processes) {
      if (p.socket_count > 0 || p.external_socket_count > 0) networked += 1
      if (p.risk_score > 0) risky += 1
      if (p.is_script_interpreter) scripts += 1
      if (String(p.signature_status || '').toUpperCase() === 'UNSIGNED') unsigned += 1
      if (String(p.malwarebazaar_status || '').toUpperCase() === 'MALICIOUS') malicious += 1
      if (p.status.toLowerCase().includes('stop') || p.status.toLowerCase().includes('suspend')) {
        suspended += 1
      }
      totalRead += p.read_mbps
    }
    return { networked, risky, scripts, unsigned, malicious, suspended, totalRead }
  }, [processes])

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    const list = processes.filter((p) => {
      if (onlyNetworked && p.socket_count <= 0 && p.external_socket_count <= 0) return false
      if (onlyRisky && p.risk_score <= 0) return false
      if (onlyScripts && !p.is_script_interpreter) return false
      if (onlyUnsigned && String(p.signature_status || '').toUpperCase() !== 'UNSIGNED') return false
      if (!q) return true
      const hay = `${p.pid} ${p.ppid} ${p.name} ${p.parent_name} ${p.exe} ${p.cmdline} ${p.username} ${p.remote_ips.join(' ')} ${p.signature_status ?? ''} ${p.signer ?? ''} ${p.sha256 ?? ''} ${p.malwarebazaar_family ?? ''}`.toLowerCase()
      return hay.includes(q)
    })

    const sorted = [...list].sort((a, b) => {
      let cmp = 0
      if (sortKey === 'name') {
        cmp = a.name.localeCompare(b.name)
      } else if (sortKey === 'read_mbps') {
        cmp = a.read_mbps + a.write_mbps - (b.read_mbps + b.write_mbps)
      } else if (sortKey === 'signature_status') {
        cmp = signatureSortRank(a) - signatureSortRank(b)
      } else {
        cmp = a[sortKey] - b[sortKey]
      }
      if (cmp === 0) cmp = b.external_socket_count - a.external_socket_count
      return sortDir === 'desc' ? -cmp : cmp
    })
    return sorted
  }, [processes, search, onlyNetworked, onlyRisky, onlyScripts, onlyUnsigned, sortKey, sortDir])

  return (
    <div className="space-y-4">
      {/* Runtime EDR KPI Strip */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
          <div className="flex items-center gap-2.5">
            <Cpu className="h-4 w-4 text-zinc-400" />
            <div>
              <h2 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                Runtime EDR · Live Windows Process Tree &amp; OS Containment Controls
              </h2>
              <p className="font-mono text-[10px] text-zinc-500">
                REAL PSUTIL TELEMETRY · AUTHENTICODE · VIRTUALQUERYEX MEMORY · RUST YARA-X · SHA-256 LOGGED CONTAINMENT
              </p>
            </div>
          </div>

          <button
            type="button"
            disabled={loading}
            onClick={onRefresh}
            className="flex items-center gap-1.5 rounded border border-[#2F3540] bg-[#181C23] px-3 py-1.5 font-mono text-[10.5px] font-medium text-zinc-200 hover:bg-[#222731] disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} />
            <span>REFRESH ({total || processes.length})</span>
          </button>
        </div>

        <div className="grid grid-cols-2 divide-y divide-[#1D2027] bg-[#0B0C0F] sm:grid-cols-3 lg:grid-cols-6 lg:divide-x lg:divide-y-0">
          <StatCell label="LIVE PROCESSES" value={String(total || processes.length)} sub="ALL WINDOWS PIDS" dot="nominal" />
          <StatCell label="NETWORKED" value={String(summary.networked)} sub="OPEN INET SOCKETS" dot="neutral" />
          <StatCell
            label="UNSIGNED BINARIES"
            value={String(summary.unsigned)}
            sub={
              summary.malicious > 0
                ? `${summary.malicious} MALWAREBAZAAR HIT`
                : 'AUTHENTICODE CHECKED'
            }
            dot={summary.malicious > 0 ? 'critical' : summary.unsigned > 0 ? 'warn' : 'nominal'}
          />
          <StatCell
            label="RISK > 0"
            value={String(summary.risky)}
            sub="HEURISTIC + LINEAGE"
            dot={summary.risky > 0 ? 'warn' : 'nominal'}
          />
          <StatCell
            label="SCRIPT INTERPRETERS"
            value={String(summary.scripts)}
            sub="PS / PY / CMD / LOLBIN"
            dot={summary.scripts > 0 ? 'warn' : 'neutral'}
          />
          <StatCell
            label="AGGREGATE DISK READ"
            value={`${formatNumRate(summary.totalRead, 2)} MB/s`}
            sub={summary.suspended > 0 ? `${summary.suspended} SUSPENDED` : 'ZERO SUSPENDED'}
            dot={summary.suspended > 0 ? 'warn' : 'nominal'}
          />
        </div>

        {/* v2.0 Wave 1: Trusted-Owner Process Integrity Gate Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#1E222A] bg-[#0E1014] px-4 py-2 font-mono text-[10px]">
          <div className="flex flex-wrap items-center gap-2">
            <ShieldCheck className="h-3.5 w-3.5 text-[#6FB38E]" />
            <span className="font-semibold tracking-wider text-zinc-300 uppercase">
              Trusted-Owner Integrity Gate:
            </span>
            <span className="rounded border border-[#24382E] bg-[#141A17] px-1.5 py-0.5 text-[#6FB38E] tabular-nums">
              {integrityStats.trusted} TRUSTED
            </span>
            <span
              className={`rounded border px-1.5 py-0.5 tabular-nums ${
                integrityStats.untrusted > 0
                  ? 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                  : 'border-[#272C35] bg-[#14171D] text-zinc-400'
              }`}
            >
              {integrityStats.untrusted} UNTRUSTED
            </span>
            {integrityStats.cdpCount > 0 && (
              <span className="rounded border border-[#442328] bg-[#1E1416] px-1.5 py-0.5 font-semibold text-[#E06464] tabular-nums">
                {integrityStats.cdpCount} CDP REMOTE DEBUG
              </span>
            )}
            <span className="text-zinc-500">
              CANONICAL PATH · PEB IMAGEBASE · AUTHENTICODE · THREAD START-ADDR · CDP FLAGS
            </span>
          </div>
          {onRefreshIntegrity && (
            <button
              type="button"
              disabled={loadingIntegrity}
              onClick={() => void onRefreshIntegrity()}
              className="flex items-center gap-1 rounded border border-[#2B303A] bg-[#181C23] px-2 py-0.5 text-[9.5px] text-zinc-300 hover:bg-[#222731] disabled:opacity-50 cursor-pointer"
            >
              <RefreshCw className={`h-2.5 w-2.5 ${loadingIntegrity ? 'animate-spin' : ''}`} />
              <span>VERIFY INTEGRITY ({integrityStats.total})</span>
            </button>
          )}
        </div>

        {/* Direct3D 11 GPU Compute Offload & Windows 11 EcoQoS E-Core Efficiency Strip */}
        {gpuStatus && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#1E222A] bg-[#0B0D11] px-4 py-2 font-mono text-[10px]">
            <div className="flex flex-wrap items-center gap-2">
              <Sparkles
                className={`h-3.5 w-3.5 ${
                  gpuStatus.available && gpuStatus.enabled ? 'text-[#6FB38E]' : 'text-zinc-500'
                }`}
              />
              <span className="font-semibold tracking-wider text-zinc-300 uppercase">
                GPU Compute &amp; EcoQoS:
              </span>
              <span
                className={`rounded border px-1.5 py-0.5 tabular-nums ${
                  gpuStatus.available && gpuStatus.enabled
                    ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                    : 'border-[#22262E] bg-[#111317] text-zinc-400'
                }`}
              >
                {gpuStatus.adapter_name}
                {gpuStatus.dedicated_vram_mb > 0 ? ` · ${gpuStatus.dedicated_vram_mb} MiB` : ''}
              </span>
              <span className="rounded border border-[#22262E] bg-[#111317] px-1.5 py-0.5 text-zinc-400 tabular-nums">
                {gpuStatus.total_mb_gpu_scanned.toFixed(1)} MiB OFFLOADED ·{' '}
                {gpuStatus.yara_regions_prefiltered_skipped} YARA SKIPS
              </span>
              <span className="rounded border border-[#22262E] bg-[#111317] px-1.5 py-0.5 text-zinc-400 tabular-nums">
                E-CORE {gpuStatus.cpu_efficiency.eco_qos_applied ? 'ECOQOS' : 'READY'} · PID-DIFF{' '}
                {gpuStatus.cpu_efficiency.watchdog_pid_diff_skips} SKIPS · CACHE{' '}
                {gpuStatus.cpu_efficiency.memory_dirty_cache_hits} HITS
              </span>
              {gpuBenchmark && (
                <span className="rounded border border-[#24382E] bg-[#141A17] px-1.5 py-0.5 text-[#6FB38E] tabular-nums">
                  BENCH {gpuBenchmark.payload_mb} MiB: {gpuBenchmark.gpu_elapsed_ms.toFixed(2)} ms (
                  {gpuBenchmark.gpu_throughput_gbps.toFixed(2)} GB/s ·{' '}
                  {gpuBenchmark.speedup_ratio.toFixed(1)}x vs CPU ·{' '}
                  {gpuBenchmark.flags_exact_match ? 'EXACT' : 'DRIFT'})
                </span>
              )}
            </div>
            <div className="flex items-center gap-1.5">
              {onToggleGpu && gpuStatus.available && (
                <button
                  type="button"
                  onClick={() => void onToggleGpu(!gpuStatus.enabled)}
                  className="rounded border border-[#2B303A] bg-[#181C23] px-2 py-0.5 text-[9.5px] text-zinc-200 hover:bg-[#222731] cursor-pointer"
                >
                  {gpuStatus.enabled ? 'GPU OFFLOAD: ON' : 'GPU OFFLOAD: OFF'}
                </button>
              )}
              {onRunGpuBenchmark && (
                <button
                  type="button"
                  disabled={runningGpuBench}
                  onClick={() => void onRunGpuBenchmark()}
                  className="flex items-center gap-1 rounded border border-[#24382E] bg-[#141A17] px-2 py-0.5 text-[9.5px] text-[#6FB38E] hover:bg-[#1A241F] disabled:opacity-50 cursor-pointer"
                >
                  {runningGpuBench ? (
                    <Loader2 className="h-2.5 w-2.5 animate-spin" />
                  ) : (
                    <Play className="h-2.5 w-2.5" />
                  )}
                  <span>BENCH GPU (8 MiB)</span>
                </button>
              )}
            </div>
          </div>
        )}
      </section>

      {/* Searchable, Sortable High-Density Process Table */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <FilterToggle
              active={onlyNetworked}
              onClick={() => setOnlyNetworked((v) => !v)}
              label={`Networked Only (${summary.networked})`}
            />
            <FilterToggle
              active={onlyRisky}
              onClick={() => setOnlyRisky((v) => !v)}
              label={`Risk > 0 (${summary.risky})`}
              tone="warn"
            />
            <FilterToggle
              active={onlyScripts}
              onClick={() => setOnlyScripts((v) => !v)}
              label={`Script Interpreters (${summary.scripts})`}
              tone="warn"
            />
            <FilterToggle
              active={onlyUnsigned}
              onClick={() => setOnlyUnsigned((v) => !v)}
              label={`Unsigned Only (${summary.unsigned})`}
              tone="critical"
            />
          </div>

          <div className="flex items-center gap-2">
            <span className="font-mono text-[10px] text-zinc-500 tabular-nums">
              SHOWING {filtered.length} OF {processes.length}
            </span>
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-500" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search PID, process, signer, SHA-256, IP…"
                className="w-56 rounded border border-[#272C35] bg-[#0A0B0D] py-1.5 pl-8 pr-3 font-mono text-[11px] text-zinc-200 placeholder:text-zinc-600 focus:border-zinc-500 focus:outline-none sm:w-72"
              />
            </div>
          </div>
        </div>

        <div className="max-h-[600px] overflow-auto">
          <table className="w-full text-left font-mono text-[11px]">
            <thead className="sticky top-0 z-10 border-b border-[#1E222A] bg-[#0D0F13] text-[9.5px] text-zinc-500 uppercase">
              <tr>
                <SortableTh label="PID / PPID" sortKey="pid" activeKey={sortKey} dir={sortDir} onSort={handleSort} className="px-3.5 py-2" />
                <SortableTh label="PROCESS & PARENT LINEAGE" sortKey="name" activeKey={sortKey} dir={sortDir} onSort={handleSort} className="px-3 py-2" />
                <SortableTh label="SIGNATURE / TRUST" sortKey="signature_status" activeKey={sortKey} dir={sortDir} onSort={handleSort} className="px-3 py-2" />
                <th className="px-3 py-2">PATH / CMDLINE</th>
                <SortableTh label="DISK R/W (MB/s)" sortKey="read_mbps" activeKey={sortKey} dir={sortDir} onSort={handleSort} className="px-3 py-2" />
                <SortableTh label="MEMORY" sortKey="memory_mb" activeKey={sortKey} dir={sortDir} onSort={handleSort} className="px-3 py-2" />
                <SortableTh label="EXT SOCKETS" sortKey="external_socket_count" activeKey={sortKey} dir={sortDir} onSort={handleSort} className="px-3 py-2" />
                <SortableTh label="RISK" sortKey="risk_score" activeKey={sortKey} dir={sortDir} onSort={handleSort} className="px-3 py-2" />
                <th className="px-3.5 py-2 text-right">REAL OS CONTROLS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1B1F27]">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={9} className="px-4 py-10 text-center text-zinc-500">
                    No running processes match the active filter.
                  </td>
                </tr>
              ) : (
                filtered.map((proc) => {
                  const isSuspended =
                    proc.status.toLowerCase().includes('stop') ||
                    proc.status.toLowerCase().includes('suspend')
                  const isBusy = busyPid === proc.pid
                  const isExpanded = expandedPid === proc.pid

                  return (
                    <ProcessRow
                      key={proc.pid}
                      proc={proc}
                      integrity={integrityByPid.get(proc.pid) ?? null}
                      isSuspended={isSuspended}
                      isBusy={isBusy}
                      isExpanded={isExpanded}
                      copiedSha={copiedShaPid === proc.pid}
                      confirmKill={confirmKillPid === proc.pid}
                      memScanResult={memResultsByPid[proc.pid] ?? null}
                      yaraScanResult={yaraResultsByPid[proc.pid] ?? null}
                      scanningMem={scanningMemPid === proc.pid}
                      scanningYara={scanningYaraPid === proc.pid}
                      onToggleExpand={() =>
                        setExpandedPid((prev) => (prev === proc.pid ? null : proc.pid))
                      }
                      onCopySha={(sha) => void handleCopySha(proc.pid, sha)}
                      onRequestKillConfirm={() => setConfirmKillPid(proc.pid)}
                      onCancelKillConfirm={() => setConfirmKillPid(null)}
                      onSuspend={() => void onSuspendPid(proc.pid)}
                      onResume={() => void onResumePid(proc.pid)}
                      onKill={() => {
                        setConfirmKillPid(null)
                        void onKillPid(proc.pid)
                      }}
                      onScanMem={() => void handleTriggerMemScan(proc.pid)}
                      onScanYara={() => void handleTriggerYaraScan(proc.pid)}
                      onInvestigate={() =>
                        onInvestigate('process', String(proc.pid), {
                          ...proc,
                          memory_scan: memResultsByPid[proc.pid] ?? undefined,
                          yarax_scan: yaraResultsByPid[proc.pid] ?? undefined,
                        })
                      }
                    />
                  )
                })
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  )
}

function ProcessRow({
  proc,
  integrity,
  isSuspended,
  isBusy,
  isExpanded,
  copiedSha,
  confirmKill,
  memScanResult,
  yaraScanResult,
  scanningMem,
  scanningYara,
  onToggleExpand,
  onCopySha,
  onRequestKillConfirm,
  onCancelKillConfirm,
  onSuspend,
  onResume,
  onKill,
  onScanMem,
  onScanYara,
  onInvestigate,
}: {
  proc: LiveProcess
  integrity: ProcessIntegrityVerdict | null
  isSuspended: boolean
  isBusy: boolean
  isExpanded: boolean
  copiedSha: boolean
  confirmKill: boolean
  memScanResult: MemoryScanResult | null
  yaraScanResult: YaraXScanResult | null
  scanningMem: boolean
  scanningYara: boolean
  onToggleExpand: () => void
  onCopySha: (sha: string) => void
  onRequestKillConfirm: () => void
  onCancelKillConfirm: () => void
  onSuspend: () => void
  onResume: () => void
  onKill: () => void
  onScanMem: () => void
  onScanYara: () => void
  onInvestigate: () => void
}) {
  const sigStatus = String(proc.signature_status || 'UNKNOWN').toUpperCase()
  const isMalwareHit = String(proc.malwarebazaar_status || '').toUpperCase() === 'MALICIOUS'
  const shortSigner = formatSignerShort(proc.signer)

  return (
    <>
      <tr
        className={`transition-colors ${
          isMalwareHit || proc.risk_score >= 60
            ? 'bg-[#191315] hover:bg-[#20171A]'
            : isSuspended
              ? 'bg-[#171410] hover:bg-[#1E1A14]'
              : 'hover:bg-[#15181F]'
        }`}
      >
        <td className="whitespace-nowrap px-3.5 py-2 align-top tabular-nums">
          <button
            type="button"
            onClick={onToggleExpand}
            className="flex items-center gap-1 text-left cursor-pointer"
          >
            {isExpanded ? (
              <ChevronDown className="h-3 w-3 text-zinc-500" />
            ) : (
              <ChevronRight className="h-3 w-3 text-zinc-600" />
            )}
            <span className="font-semibold text-zinc-100">{proc.pid}</span>
          </button>
          <div className="pl-4 text-[9.5px] text-zinc-500">PPID {proc.ppid}</div>
        </td>

        <td className="px-3 py-2 align-top">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="font-semibold text-zinc-100">{proc.name}</span>
            {proc.is_protected && (
              <span
                title="Protected Windows / tracebox process"
                className="inline-flex items-center gap-0.5 rounded border border-[#272C35] bg-[#14171D] px-1 py-0.2 text-[8.5px] text-zinc-500"
              >
                <Lock className="h-2.5 w-2.5" />
                OS
              </span>
            )}
            {proc.is_script_interpreter && (
              <span className="inline-flex items-center gap-0.5 rounded border border-[#3D311E] bg-[#1C1812] px-1 py-0.2 text-[8.5px] text-[#D4A24C]">
                <Terminal className="h-2.5 w-2.5" />
                SCRIPT
              </span>
            )}
            {isSuspended && (
              <span className="rounded border border-[#3D311E] bg-[#1C1812] px-1 py-0.2 text-[8.5px] font-semibold text-[#D4A24C]">
                SUSPENDED
              </span>
            )}
            {memScanResult && (
              <span
                className={`rounded border px-1 py-0.2 text-[8.5px] font-semibold ${
                  memScanResult.reflective_pe_detected ||
                  (memScanResult.unbacked_rwx_regions > 0 && !memScanResult.is_jit_process)
                    ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                    : memScanResult.unbacked_rwx_regions > 0
                      ? 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                      : 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                }`}
              >
                {memScanResult.reflective_pe_detected
                  ? 'PE HIT'
                  : memScanResult.unbacked_rwx_regions > 0
                    ? `RWX:${memScanResult.unbacked_rwx_regions}`
                    : 'MEM OK'}
              </span>
            )}
            {yaraScanResult && (
              <span
                className={`rounded border px-1 py-0.2 text-[8.5px] font-semibold ${
                  yaraScanResult.matches.length > 0
                    ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                    : 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                }`}
              >
                {yaraScanResult.matches.length > 0
                  ? `YARA:${yaraScanResult.matches.length}`
                  : 'YARA OK'}
              </span>
            )}
            {integrity && (
              <span
                title={
                  integrity.trusted
                    ? `Trusted-Owner Gate: verified (${integrity.signer_cn})`
                    : `Integrity Gate: ${integrity.failure_reasons.join('; ') || 'untrusted'}`
                }
                className={`rounded border px-1 py-0.2 text-[8.5px] font-semibold ${
                  integrity.trusted
                    ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                    : 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                }`}
              >
                {integrity.trusted ? 'TRUSTED' : 'UNTRUSTED'}
              </span>
            )}
            {integrity && integrity.cdp_flags_detected.length > 0 && (
              <span className="rounded border border-[#442328] bg-[#1E1416] px-1 py-0.2 text-[8.5px] font-semibold text-[#E06464]">
                CDP
              </span>
            )}
          </div>
          <div className="mt-0.5 text-[9.5px] text-zinc-500">
            ← {proc.parent_name || 'System'}
          </div>
        </td>

        <td className="whitespace-nowrap px-3 py-2 align-top">
          <div className="flex flex-col items-start gap-1">
            {sigStatus === 'VALID_SIGNED' ? (
              <span
                title={proc.signer || 'Valid Authenticode signature'}
                className="inline-flex items-center gap-1.5 rounded border border-[#24382E] bg-[#141A17] px-1.5 py-0.5 text-[9.5px] font-medium text-[#84B89B]"
              >
                <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[#4A9670]" />
                <span>SIGNED · {shortSigner}</span>
              </span>
            ) : sigStatus === 'SIGNED_OTHER' ? (
              <span
                title={proc.signer || 'Signed Authenticode publisher'}
                className="inline-flex items-center gap-1.5 rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.5 text-[9.5px] font-medium text-zinc-300"
              >
                <ShieldCheck className="h-2.5 w-2.5 text-zinc-400" />
                <span>SIGNED · {shortSigner}</span>
              </span>
            ) : sigStatus === 'UNSIGNED' ? (
              <span
                title="Executable lacks a valid Authenticode signature"
                className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 text-[9.5px] font-semibold ${
                  proc.external_socket_count > 0 || proc.risk_score >= 45
                    ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                    : 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                }`}
              >
                <AlertTriangle className="h-2.5 w-2.5" />
                <span>UNSIGNED</span>
              </span>
            ) : (
              <span
                title="Signature verification pending or protected system path"
                className="inline-flex items-center rounded border border-[#22262E] bg-[#111317] px-1.5 py-0.5 text-[9px] text-zinc-500"
              >
                UNVERIFIED
              </span>
            )}

            {isMalwareHit && (
              <span
                title={`Abuse.ch MalwareBazaar positive hash match${proc.malwarebazaar_family ? `: ${proc.malwarebazaar_family}` : ''}`}
                className="inline-flex items-center gap-1 rounded border border-[#6E2C33] bg-[#291316] px-1.5 py-0.5 text-[9px] font-semibold text-[#E06464]"
              >
                <span>MALWAREBAZAAR HIT</span>
                {proc.malwarebazaar_family && (
                  <span className="text-[#F08080]">· {truncateText(proc.malwarebazaar_family, 14)}</span>
                )}
              </span>
            )}
          </div>
        </td>

        <td className="max-w-sm px-3 py-2 align-top">
          <div className="truncate text-[10.5px] text-zinc-300" title={proc.cmdline || proc.exe}>
            {truncateText(proc.cmdline || proc.exe || 'System / Restricted Access', 64)}
          </div>
          {proc.risk_reasons.length > 0 && (
            <div className="mt-0.5 truncate text-[9.5px] text-[#D4A24C]">
              {proc.risk_reasons[0]}
            </div>
          )}
        </td>

        <td className="whitespace-nowrap px-3 py-2 align-top tabular-nums">
          <div className={proc.read_mbps >= 10 ? 'font-semibold text-[#E06464]' : 'text-zinc-200'}>
            R {formatNumRate(proc.read_mbps, 2)} / W {formatNumRate(proc.write_mbps, 2)}
          </div>
          <div className="text-[9.5px] text-zinc-500">
            tot {formatNumRate(proc.total_read_mb, 1)} / {formatNumRate(proc.total_write_mb, 1)} MB
          </div>
        </td>

        <td className="whitespace-nowrap px-3 py-2 align-top text-zinc-300 tabular-nums">
          {formatNumRate(proc.memory_mb, 1)} MB
          <div className="text-[9.5px] text-zinc-500">CPU {proc.cpu_percent.toFixed(1)}%</div>
        </td>

        <td className="whitespace-nowrap px-3 py-2 align-top tabular-nums">
          <div className={proc.external_socket_count > 0 ? 'font-semibold text-zinc-100' : 'text-zinc-500'}>
            {proc.external_socket_count} ext / {proc.socket_count} tot
          </div>
          {proc.remote_ips.length > 0 && (
            <div className="text-[9.5px] text-zinc-500">
              {proc.remote_ips[0]}
              {proc.remote_ips.length > 1 ? ` +${proc.remote_ips.length - 1}` : ''}
            </div>
          )}
        </td>

        <td className="whitespace-nowrap px-3 py-2 align-top tabular-nums">
          <div className="flex items-center gap-1.5">
            <span className="w-6 text-right font-semibold text-zinc-200">
              {Math.round(proc.risk_score)}
            </span>
            <div className="h-1.5 w-10 overflow-hidden rounded-full bg-[#1C2028]">
              <div
                className={`h-full ${riskBarClass(proc.risk_score)}`}
                style={{ width: `${Math.min(100, Math.max(4, proc.risk_score))}%` }}
              />
            </div>
          </div>
        </td>

        <td className="whitespace-nowrap px-3.5 py-2 align-top text-right">
          <div className="inline-flex items-center justify-end gap-1.5">
            {isSuspended ? (
              <button
                type="button"
                disabled={isBusy || proc.is_protected}
                onClick={onResume}
                title={
                  proc.is_protected
                    ? 'Protected Windows system process — control disabled'
                    : `Resume suspended PID ${proc.pid}`
                }
                className="inline-flex items-center gap-1 rounded border border-[#24382E] bg-[#141A17] px-2 py-1 text-[9.5px] font-semibold text-[#6FB38E] hover:bg-[#19231E] disabled:cursor-not-allowed disabled:opacity-35 cursor-pointer"
              >
                {isBusy ? <Loader2 className="h-3 w-3 animate-spin" /> : <Play className="h-3 w-3" />}
                <span>RESUME</span>
              </button>
            ) : (
              <button
                type="button"
                disabled={isBusy || proc.is_protected}
                onClick={onSuspend}
                title={
                  proc.is_protected
                    ? 'Protected Windows system process — suspend disabled'
                    : `Freeze real Windows PID ${proc.pid} (100% reversible)`
                }
                className="inline-flex items-center gap-1 rounded border border-[#3D311E] bg-[#1C1812] px-2 py-1 text-[9.5px] font-semibold text-[#D4A24C] hover:bg-[#262016] disabled:cursor-not-allowed disabled:opacity-35 cursor-pointer"
              >
                {isBusy ? <Loader2 className="h-3 w-3 animate-spin" /> : <Pause className="h-3 w-3" />}
                <span>SUSPEND</span>
              </button>
            )}

            {confirmKill && !proc.is_protected ? (
              <span className="inline-flex items-center gap-1">
                <button
                  type="button"
                  disabled={isBusy}
                  onClick={onKill}
                  className="inline-flex items-center gap-1 rounded border border-[#6E2C33] bg-[#361619] px-2 py-1 text-[9.5px] font-semibold text-[#F08080] hover:bg-[#471D21] cursor-pointer"
                >
                  <Skull className="h-3 w-3" />
                  <span>CONFIRM</span>
                </button>
                <button
                  type="button"
                  onClick={onCancelKillConfirm}
                  className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-1 text-[9.5px] text-zinc-400 hover:text-zinc-200 cursor-pointer"
                >
                  ✕
                </button>
              </span>
            ) : (
              <button
                type="button"
                disabled={isBusy || proc.is_protected}
                onClick={onRequestKillConfirm}
                title={
                  proc.is_protected
                    ? 'Protected Windows system / tracebox process — termination permanently blocked by safety guardrails'
                    : `Terminate real OS PID ${proc.pid} with SHA-256 forensic capture`
                }
                className="inline-flex items-center gap-1 rounded border border-[#442328] bg-[#1E1416] px-2 py-1 text-[9.5px] font-semibold text-[#E06464] hover:bg-[#29191C] disabled:cursor-not-allowed disabled:opacity-35 cursor-pointer"
              >
                {proc.is_protected ? <Lock className="h-3 w-3" /> : <Skull className="h-3 w-3" />}
                <span>KILL</span>
              </button>
            )}

            <button
              type="button"
              disabled={scanningMem}
              onClick={onScanMem}
              title={`Scan live virtual memory of PID ${proc.pid} via Win32 VirtualQueryEx`}
              className="inline-flex items-center gap-1 rounded border border-[#272C35] bg-[#14171D] px-2 py-1 text-[9.5px] font-semibold text-zinc-300 hover:border-[#3A404D] hover:text-zinc-100 disabled:opacity-45 cursor-pointer"
            >
              {scanningMem ? <Loader2 className="h-3 w-3 animate-spin" /> : <Radar className="h-3 w-3" />}
              <span>SCAN MEM</span>
            </button>

            <button
              type="button"
              disabled={scanningYara}
              onClick={onScanYara}
              title={`Scan PID ${proc.pid} executable & scripts with Rust YARA-X`}
              className="inline-flex items-center gap-1 rounded border border-[#272C35] bg-[#14171D] px-2 py-1 text-[9.5px] font-semibold text-zinc-300 hover:border-[#3A404D] hover:text-zinc-100 disabled:opacity-45 cursor-pointer"
            >
              {scanningYara ? <Loader2 className="h-3 w-3 animate-spin" /> : <FileSearch className="h-3 w-3" />}
              <span>YARA-X</span>
            </button>

            <button
              type="button"
              onClick={onInvestigate}
              className="inline-flex items-center gap-1 rounded border border-[#2F3540] bg-[#181C23] px-2 py-1 text-[9.5px] font-semibold text-zinc-200 hover:border-zinc-400 hover:text-white cursor-pointer"
            >
              <Sparkles className="h-3 w-3" />
              <span>INVESTIGATE</span>
            </button>
          </div>
        </td>
      </tr>

      {isExpanded && (
        <tr className="bg-[#0B0D10]">
          <td colSpan={9} className="px-6 py-3">
            <div className="grid grid-cols-1 gap-2.5 text-[10.5px] lg:grid-cols-2">
              <div className="space-y-1.5">
                <div className="text-[9.5px] text-zinc-500 uppercase">FULL EXECUTABLE &amp; COMMAND LINE</div>
                <div className="break-all rounded border border-[#1E222A] bg-[#111317] p-2 text-zinc-200">
                  {proc.cmdline || proc.exe || 'Restricted by Windows OS privilege boundary'}
                </div>
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px] text-zinc-500">
                  <span>
                    User: <span className="text-zinc-300">{proc.username || 'N/A'}</span>
                  </span>
                  <span>
                    Status: <span className="text-zinc-300">{proc.status}</span>
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span>SHA-256:</span>
                    {proc.sha256 ? (
                      <button
                        type="button"
                        onClick={() => onCopySha(proc.sha256 || '')}
                        title={proc.sha256}
                        className="inline-flex items-center gap-1 rounded border border-[#22262E] bg-[#111317] px-1.5 py-0.5 text-[10px] text-zinc-300 hover:border-[#323741] hover:text-zinc-100 cursor-pointer"
                      >
                        <span>{truncateHash(proc.sha256, 20)}</span>
                        {copiedSha ? (
                          <Check className="h-3 w-3 text-[#6FB38E]" />
                        ) : (
                          <Copy className="h-3 w-3 text-zinc-400" />
                        )}
                      </button>
                    ) : (
                      <span className="text-zinc-600">Not computed</span>
                    )}
                  </span>
                </div>
              </div>
              <div className="space-y-1.5">
                <div className="text-[9.5px] text-zinc-500 uppercase">
                  BINARY TRUST · REMOTE ENDPOINTS &amp; RISK SIGNALS
                </div>
                <div className="rounded border border-[#1E222A] bg-[#111317] p-2 space-y-1">
                  <div className="text-zinc-300">
                    <span className="text-zinc-500">Authenticode: </span>
                    <span
                      className={
                        sigStatus === 'VALID_SIGNED'
                          ? 'text-[#6FB38E]'
                          : sigStatus === 'UNSIGNED'
                            ? 'text-[#D4A24C]'
                            : 'text-zinc-300'
                      }
                    >
                      {sigStatus}
                    </span>
                    {proc.signer && (
                      <span className="text-zinc-400"> · {proc.signer}</span>
                    )}
                  </div>
                  <div className="text-zinc-300">
                    <span className="text-zinc-500">MalwareBazaar: </span>
                    <span
                      className={
                        isMalwareHit
                          ? 'font-semibold text-[#E06464]'
                          : proc.malwarebazaar_status === 'CLEAN'
                            ? 'text-[#6FB38E]'
                            : 'text-zinc-400'
                      }
                    >
                      {proc.malwarebazaar_status || 'UNCHECKED'}
                      {proc.malwarebazaar_family ? ` (${proc.malwarebazaar_family})` : ''}
                    </span>
                  </div>
                  <div className="text-zinc-300">
                    <span className="text-zinc-500">Remote IPs: </span>
                    {proc.remote_ips.length > 0 ? proc.remote_ips.join(', ') : 'None'}
                  </div>
                  <div className="text-zinc-300">
                    <span className="text-zinc-500">Risk Reasons: </span>
                    {proc.risk_reasons.length > 0 ? (
                      <span className="text-[#D4A24C]">{proc.risk_reasons.join(' · ')}</span>
                    ) : (
                      <span className="text-[#6FB38E]">No anomalous heuristics triggered</span>
                    )}
                  </div>
                  {integrity && (
                    <div className="mt-1.5 border-t border-[#1D2027] pt-1.5 text-[10px] space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-zinc-500">Integrity Gate:</span>
                        <span className={integrity.trusted ? 'text-[#6FB38E]' : 'text-[#D4A24C]'}>
                          {integrity.trusted ? 'TRUSTED' : 'UNTRUSTED'} ({integrity.signer_cn})
                        </span>
                        <span className="text-zinc-500">
                          · PEB Base: {integrity.peb_image_base_ok ? 'OK' : 'MISMATCH'} · Canon Path:{' '}
                          {integrity.canonical_path_ok ? 'OK' : 'UNEXPECTED'} · Unbacked Threads:{' '}
                          {integrity.unbacked_thread_count}
                        </span>
                      </div>
                      {integrity.cdp_flags_detected.length > 0 && (
                        <div className="text-[#E06464]">
                          CDP Flags: {integrity.cdp_flags_detected.join(', ')}
                          {integrity.cdp_loopback_ports.length > 0
                            ? ` (ports ${integrity.cdp_loopback_ports.join(', ')})`
                            : ''}
                        </div>
                      )}
                      {integrity.failure_reasons.length > 0 && (
                        <div className="text-[#D4A24C]">
                          Reasons: {integrity.failure_reasons.join(' · ')}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              </div>
            </div>

            {/* v3.0 Inline Virtual Memory (VirtualQueryEx) & Rust YARA-X Forensic Results */}
            <div className="mt-3 grid grid-cols-1 gap-2.5 border-t border-[#1C2028] pt-3 lg:grid-cols-2">
              {/* Memory Scan Inline Strip */}
              <div className="rounded border border-[#1E222A] bg-[#111317] p-2.5 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[9.5px] font-semibold tracking-wider text-zinc-400 uppercase">
                    LIVE MEMORY FORENSICS (VIRTUALQUERYEX)
                  </span>
                  <button
                    type="button"
                    disabled={scanningMem}
                    onClick={onScanMem}
                    className="inline-flex items-center gap-1 rounded border border-[#2B303A] bg-[#181C23] px-2 py-0.5 text-[9px] font-semibold text-zinc-200 hover:bg-[#222731] disabled:opacity-45 cursor-pointer"
                  >
                    {scanningMem ? (
                      <Loader2 className="h-2.5 w-2.5 animate-spin" />
                    ) : (
                      <Radar className="h-2.5 w-2.5" />
                    )}
                    <span>{memScanResult ? 'RESCAN MEM' : 'RUN SCAN MEM'}</span>
                  </button>
                </div>

                {scanningMem && !memScanResult ? (
                  <div className="text-[10px] text-zinc-500">
                    Walking Win32 virtual memory regions for PID {proc.pid}…
                  </div>
                ) : !memScanResult ? (
                  <div className="text-[10px] text-zinc-500">
                    Click SCAN MEM to inspect unbacked RWX allocations &amp; Reflective PE headers live.
                  </div>
                ) : memScanResult.error ? (
                  <div className="rounded border border-[#3D311E] bg-[#1C1812] px-2 py-1 text-[10px] text-[#D4A24C]">
                    {memScanResult.error}
                  </div>
                ) : (
                  <div className="space-y-1.5 text-[10px]">
                    <div className="flex flex-wrap items-center gap-2 tabular-nums">
                      <span className="rounded border border-[#22262E] bg-[#0B0D10] px-1.5 py-0.5 text-zinc-300">
                        REGIONS: <strong className="text-zinc-100">{memScanResult.total_regions}</strong>
                      </span>
                      <span className="rounded border border-[#22262E] bg-[#0B0D10] px-1.5 py-0.5 text-zinc-300">
                        UNBACKED RWX:{' '}
                        <strong
                          className={
                            memScanResult.unbacked_rwx_regions > 0 && !memScanResult.is_jit_process
                              ? 'text-[#E06464]'
                              : memScanResult.unbacked_rwx_regions > 0
                                ? 'text-[#D4A24C]'
                                : 'text-[#6FB38E]'
                          }
                        >
                          {memScanResult.unbacked_rwx_regions}
                        </strong>
                      </span>
                      <span
                        className={`rounded border px-1.5 py-0.5 font-semibold ${
                          memScanResult.reflective_pe_detected
                            ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                            : 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                        }`}
                      >
                        REFLECTIVE PE: {memScanResult.reflective_pe_detected ? 'DETECTED' : 'CLEAN'}
                      </span>
                      <span className="text-zinc-500">
                        {memScanResult.is_jit_process ? 'JIT' : 'NON-JIT'} · {memScanResult.scan_ms.toFixed(1)} ms
                      </span>
                    </div>
                    {memScanResult.suspicious_regions.length > 0 && (
                      <div className="max-h-28 overflow-auto rounded border border-[#1E222A] bg-[#0A0B0D]">
                        <table className="w-full text-left text-[9.5px]">
                          <thead className="border-b border-[#1E222A] bg-[#111317] text-[8.5px] text-zinc-500 uppercase">
                            <tr>
                              <th className="px-2 py-1">BaseAddr</th>
                              <th className="px-2 py-1">Size KB</th>
                              <th className="px-2 py-1">Protect</th>
                              <th className="px-2 py-1">PE</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[#181B22]">
                            {memScanResult.suspicious_regions.slice(0, 6).map((r, i) => (
                              <tr key={`${r.base_address}_${i}`}>
                                <td className="px-2 py-1 text-zinc-300 tabular-nums">{r.base_address}</td>
                                <td className="px-2 py-1 text-zinc-400 tabular-nums">{r.size_kb.toFixed(1)}</td>
                                <td className="px-2 py-1 text-[#D4A24C]">{r.protect}</td>
                                <td className="px-2 py-1">
                                  {r.has_pe_header ? (
                                    <span className="font-semibold text-[#E06464]">MZ/PE</span>
                                  ) : (
                                    <span className="text-zinc-500">NONE</span>
                                  )}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* YARA-X Inline Strip */}
              <div className="rounded border border-[#1E222A] bg-[#111317] p-2.5 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[9.5px] font-semibold tracking-wider text-zinc-400 uppercase">
                    RUST YARA-X BINARY &amp; SCRIPT SCAN
                  </span>
                  <button
                    type="button"
                    disabled={scanningYara}
                    onClick={onScanYara}
                    className="inline-flex items-center gap-1 rounded border border-[#2B303A] bg-[#181C23] px-2 py-0.5 text-[9px] font-semibold text-zinc-200 hover:bg-[#222731] disabled:opacity-45 cursor-pointer"
                  >
                    {scanningYara ? (
                      <Loader2 className="h-2.5 w-2.5 animate-spin" />
                    ) : (
                      <FileSearch className="h-2.5 w-2.5" />
                    )}
                    <span>{yaraScanResult ? 'RESCAN YARA-X' : 'RUN YARA-X'}</span>
                  </button>
                </div>

                {scanningYara && !yaraScanResult ? (
                  <div className="text-[10px] text-zinc-500">
                    Scanning PID {proc.pid} binary &amp; command-line targets in Rust YARA-X…
                  </div>
                ) : !yaraScanResult ? (
                  <div className="text-[10px] text-zinc-500">
                    Click YARA-X to scan this process&apos;s executable &amp; loaded script against compiled Rust rules.
                  </div>
                ) : yaraScanResult.error ? (
                  <div className="rounded border border-[#3D311E] bg-[#1C1812] px-2 py-1 text-[10px] text-[#D4A24C]">
                    {yaraScanResult.error}
                  </div>
                ) : (
                  <div className="space-y-1.5 text-[10px]">
                    <div className="flex flex-wrap items-center justify-between gap-2 tabular-nums">
                      <span
                        className={`rounded border px-1.5 py-0.5 font-semibold ${
                          yaraScanResult.matches.length > 0
                            ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                            : 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                        }`}
                      >
                        {yaraScanResult.matches.length > 0
                          ? `${yaraScanResult.matches.length} YARA-X MATCH${yaraScanResult.matches.length > 1 ? 'ES' : ''}`
                          : 'CLEAN · 0 YARA-X MATCHES'}
                      </span>
                      <span className="text-zinc-500">
                        {yaraScanResult.scanned_files} files · {yaraScanResult.scan_ms.toFixed(1)} ms
                      </span>
                    </div>
                    {yaraScanResult.matches.length > 0 && (
                      <div className="space-y-1">
                        {yaraScanResult.matches.map((m, idx) => (
                          <div
                            key={`${m.rule}_${idx}`}
                            className="flex flex-wrap items-center justify-between gap-1.5 rounded border border-[#442328] bg-[#1A1214] px-2 py-1"
                          >
                            <div className="flex flex-wrap items-center gap-1.5">
                              <span className="font-semibold text-[#E06464]">{m.rule}</span>
                              <span className={`rounded border px-1 py-0.2 text-[8.5px] ${severityBadgeClass(m.severity)}`}>
                                {m.severity}
                              </span>
                              {m.mitre && <span className="text-zinc-400">{m.mitre}</span>}
                            </div>
                            <span className="truncate text-[9.5px] text-zinc-400 max-w-[200px]" title={m.file_path}>
                              {m.file_path}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>
          </td>
        </tr>
      )}
    </>
  )
}

function SortableTh({
  label,
  sortKey,
  activeKey,
  dir,
  onSort,
  className,
}: {
  label: string
  sortKey: SortKey
  activeKey: SortKey
  dir: 'asc' | 'desc'
  onSort: (k: SortKey) => void
  className?: string
}) {
  const isActive = activeKey === sortKey
  return (
    <th className={className}>
      <button
        type="button"
        onClick={() => onSort(sortKey)}
        className={`inline-flex items-center gap-1 uppercase cursor-pointer ${
          isActive ? 'text-zinc-200' : 'text-zinc-500 hover:text-zinc-300'
        }`}
      >
        <span>{label}</span>
        {isActive &&
          (dir === 'desc' ? <ArrowDown className="h-3 w-3" /> : <ArrowUp className="h-3 w-3" />)}
      </button>
    </th>
  )
}

function FilterToggle({
  active,
  onClick,
  label,
  tone = 'neutral',
}: {
  active: boolean
  onClick: () => void
  label: string
  tone?: 'neutral' | 'warn' | 'critical'
}) {
  const activeCls =
    tone === 'critical'
      ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
      : tone === 'warn'
        ? 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
        : 'border-[#3E4552] bg-[#1D2129] text-zinc-100'
  return (
    <button
      type="button"
      onClick={onClick}
      className={`rounded border px-2.5 py-1 font-mono text-[10px] font-medium transition-colors cursor-pointer ${
        active
          ? activeCls
          : 'border-[#272C35] bg-[#14171D] text-zinc-400 hover:border-[#3A404D] hover:text-zinc-200'
      }`}
    >
      {label}
    </button>
  )
}

function StatCell({
  label,
  value,
  sub,
  dot,
}: {
  label: string
  value: string
  sub: string
  dot: 'nominal' | 'warn' | 'critical' | 'neutral'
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
    <div className="px-4 py-2.5">
      <div className="flex items-center justify-between font-mono text-[9.5px] font-medium text-zinc-500">
        <span>{label}</span>
        <span className={`h-1.5 w-1.5 rounded-full ${dotCls}`} />
      </div>
      <div className="mt-1 font-mono text-lg font-semibold text-zinc-100 tabular-nums">{value}</div>
      <div className="truncate font-mono text-[9.5px] text-zinc-500">{sub}</div>
    </div>
  )
}
