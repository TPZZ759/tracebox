import { useMemo, useState } from 'react'
import {
  CheckCircle2,
  Fingerprint,
  FlaskConical,
  Loader2,
  Search,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
} from 'lucide-react'
import type { LiveDetection, ProbeResult, SubjectType } from '../types'
import {
  actionBadgeClass,
  deriveAllowlistTargetFromDetection,
  detectionTypeBadgeClass,
  detectionTypeLabel,
  formatTimeShort,
  riskBarClass,
  severityBadgeClass,
  truncateHash,
} from '../utils'

interface LiveDetectionsPanelProps {
  detections: LiveDetection[]
  runningProbe: 'canary' | 'exec' | null
  lastProbeResult: { kind: 'canary' | 'exec'; result: ProbeResult; ts: string } | null
  allowlistingId?: string | null
  onRunCanaryProbe: () => Promise<void>
  onRunExecProbe: () => Promise<void>
  onAllowlistDetection?: (det: LiveDetection) => Promise<void>
  onInvestigate: (
    subjectType: SubjectType,
    subjectId: string,
    context: Record<string, unknown>,
  ) => void
}

const SENSOR_FILTERS = [
  { id: 'all', label: 'ALL' },
  { id: 'canary', label: 'CANARY' },
  { id: 'vault', label: 'VAULT' },
  { id: 'block', label: 'PROC BLOCKED' },
  { id: 'dns', label: 'DNS ENTROPY' },
  { id: 'port', label: 'PORTS' },
  { id: 'log', label: 'WIN LOGS' },
  { id: 'netpulse', label: 'NETPULSE' },
  { id: 'io', label: 'IO SPIKE' },
] as const

export function LiveDetectionsPanel({
  detections,
  runningProbe,
  lastProbeResult,
  allowlistingId,
  onRunCanaryProbe,
  onRunExecProbe,
  onAllowlistDetection,
  onInvestigate,
}: LiveDetectionsPanelProps) {
  const [sensorFilter, setSensorFilter] = useState<string>('all')
  const [search, setSearch] = useState('')

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase()
    return detections.filter((d) => {
      const t = d.type.toLowerCase()
      if (sensorFilter !== 'all') {
        if (sensorFilter === 'log' && !t.includes('powershell') && !t.includes('defender') && !t.includes('log')) {
          return false
        } else if (sensorFilter === 'vault' && !t.includes('vault') && !t.includes('infostealer')) {
          return false
        } else if (sensorFilter === 'block' && !t.includes('block') && !t.includes('kill') && !t.includes('os_exec')) {
          return false
        } else if (sensorFilter !== 'log' && sensorFilter !== 'block' && sensorFilter !== 'vault' && !t.includes(sensorFilter)) {
          return false
        }
      }
      if (!q) return true
      const hay = `${d.type} ${d.title} ${d.summary} ${d.process_name ?? ''} ${d.ip ?? ''} ${d.file_path ?? ''} ${d.mitre_hint ?? ''}`.toLowerCase()
      return hay.includes(q)
    })
  }, [detections, sensorFilter, search])

  return (
    <div className="space-y-4">
      {/* Compact Honest Live Host Verification Probes Strip */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 bg-[#12151A]">
          <div className="flex items-center gap-2.5">
            <FlaskConical className="h-3.5 w-3.5 text-zinc-400" />
            <div>
              <div className="flex items-center gap-2">
                <h3 className="text-[11px] font-semibold tracking-[0.11em] text-zinc-200 uppercase">
                  Live Host Verification Probes
                </h3>
                <span className="rounded border border-[#24382E] bg-[#141A17] px-1.5 py-0.2 font-mono text-[9px] text-[#6FB38E]">
                  REAL WINDOWS OS PRIMITIVES
                </span>
              </div>
              <p className="font-mono text-[10px] text-zinc-500">
                Execute genuine benign OS actions on this host to verify ReadDirectoryChangesW canary detection &amp; live 100ms PID auto-termination.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={runningProbe !== null}
              onClick={onRunCanaryProbe}
              title="Touches a real decoy file inside %USERPROFILE%\Documents\Tracebox-Canary\ so Windows ReadDirectoryChangesW fires live"
              className="flex items-center gap-1.5 rounded border border-[#3D311E] bg-[#1C1812] px-3 py-1.5 font-mono text-[10.5px] font-semibold text-[#D4A24C] transition-colors hover:bg-[#262016] disabled:opacity-50 cursor-pointer"
            >
              {runningProbe === 'canary' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Fingerprint className="h-3.5 w-3.5" />
              )}
              <span>Trigger Real Canary Read</span>
            </button>

            <button
              type="button"
              disabled={runningProbe !== null}
              onClick={onRunExecProbe}
              title="Spawns a real benign local Python script caught and genuinely terminated by tracebox's live 500ms OS watchdog"
              className="flex items-center gap-1.5 rounded border border-[#442328] bg-[#1E1416] px-3 py-1.5 font-mono text-[10.5px] font-semibold text-[#E06464] transition-colors hover:bg-[#29191C] disabled:opacity-50 cursor-pointer"
            >
              {runningProbe === 'exec' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Terminal className="h-3.5 w-3.5" />
              )}
              <span>Test Real OS Auto-Kill</span>
            </button>
          </div>
        </div>

        {/* Inline Probe Verification Proof Banner */}
        {lastProbeResult && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#1E222A] bg-[#0B0D10] px-4 py-2 font-mono text-[10.5px]">
            <div className="flex flex-wrap items-center gap-2 text-zinc-300">
              <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#6FB38E]" />
              <span className="font-semibold text-zinc-100">
                {lastProbeResult.kind === 'canary'
                  ? 'REAL CANARY TOUCH VERIFIED'
                  : 'REAL OS WATCHDOG AUTO-KILL VERIFIED'}
              </span>
              <span className="text-zinc-400">
                {lastProbeResult.result.message ||
                  (lastProbeResult.result.killed_pid || lastProbeResult.result.pid
                    ? `PID ${lastProbeResult.result.killed_pid ?? lastProbeResult.result.pid} caught & terminated live`
                    : lastProbeResult.result.file_path || lastProbeResult.result.canary_file || 'Kernel watchdog triggered')}
              </span>
            </div>
            <div className="flex items-center gap-3 text-[10px] text-zinc-500 tabular-nums">
              {lastProbeResult.result.latency_ms != null && (
                <span className="text-[#6FB38E]">
                  {Number(lastProbeResult.result.latency_ms).toFixed(1)} ms
                </span>
              )}
              {lastProbeResult.result.audit_hash && (
                <span>SHA {truncateHash(lastProbeResult.result.audit_hash, 12)}</span>
              )}
              <span>{formatTimeShort(lastProbeResult.ts)}</span>
            </div>
          </div>
        )}
      </section>

      {/* Real-Time Multi-Sensor Detections Table */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-3.5 w-3.5 text-zinc-400" />
            <h2 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
              Real-Time Multi-Sensor Detections Stream
            </h2>
            <span className="rounded border border-[#272C35] bg-[#0B0D10] px-1.5 py-0.5 font-mono text-[9.5px] text-zinc-400 tabular-nums">
              {filtered.length} / {detections.length}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="flex flex-wrap items-center gap-0.5 rounded border border-[#22262E] bg-[#0A0B0D] p-0.5">
              {SENSOR_FILTERS.map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setSensorFilter(f.id)}
                  className={`rounded px-2 py-0.5 font-mono text-[9.5px] font-medium cursor-pointer ${
                    sensorFilter === f.id
                      ? 'bg-[#1F242D] text-zinc-100'
                      : 'text-zinc-500 hover:text-zinc-300'
                  }`}
                >
                  {f.label}
                </button>
              ))}
            </div>

            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1.5 h-3.5 w-3.5 text-zinc-500" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter detections…"
                className="w-40 rounded border border-[#272C35] bg-[#0A0B0D] py-1 pl-8 pr-2.5 font-mono text-[10.5px] text-zinc-200 placeholder:text-zinc-600 focus:border-zinc-500 focus:outline-none sm:w-48"
              />
            </div>
          </div>
        </div>

        <div className="max-h-[420px] overflow-auto">
          <table className="w-full text-left font-mono text-[11px]">
            <thead className="sticky top-0 z-10 border-b border-[#1E222A] bg-[#0D0F13] text-[9.5px] text-zinc-500 uppercase">
              <tr>
                <th className="px-3.5 py-2">TIME</th>
                <th className="px-3 py-2">SENSOR</th>
                <th className="px-3 py-2">SEV</th>
                <th className="px-3 py-2">EVIDENCE &amp; REAL HOST TELEMETRY</th>
                <th className="px-3 py-2">RISK</th>
                <th className="px-3 py-2">ENFORCEMENT</th>
                <th className="px-3.5 py-2 text-right">AI SOC</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1B1F27]">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-10 text-center text-zinc-500">
                    No matching real host detections yet — all active sensors nominal.
                  </td>
                </tr>
              ) : (
                filtered.map((det) => (
                  <tr
                    key={det.id}
                    className={`transition-colors hover:bg-[#15181F] ${
                      det._isNew ? 'animate-row-flash' : ''
                    }`}
                  >
                    <td className="whitespace-nowrap px-3.5 py-2.5 text-[10.5px] text-zinc-500 tabular-nums">
                      {formatTimeShort(det.ts)}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5">
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[9.5px] font-semibold ${detectionTypeBadgeClass(
                          det.type,
                        )}`}
                      >
                        {detectionTypeLabel(det.type)}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5">
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[9.5px] font-semibold ${severityBadgeClass(
                          det.severity,
                        )}`}
                      >
                        {det.severity}
                      </span>
                    </td>
                    <td className="max-w-xl px-3 py-2.5">
                      <div className="font-sans text-[12px] font-medium text-zinc-100">
                        {det.title}
                      </div>
                      {det.summary && det.summary !== det.title && (
                        <div className="mt-0.5 truncate text-[10px] text-zinc-400">
                          {det.summary}
                        </div>
                      )}
                      <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[9.5px] text-zinc-500">
                        {det.process_name && (
                          <span className="rounded border border-[#22262E] bg-[#0B0D10] px-1.5 py-0.2 text-zinc-300">
                            {det.process_name}
                            {det.pid ? ` (PID ${det.pid})` : ''}
                          </span>
                        )}
                        {det.ip && (
                          <span className="rounded border border-[#22262E] bg-[#0B0D10] px-1.5 py-0.2 text-zinc-300">
                            IP {det.ip}
                          </span>
                        )}
                        {det.file_path && (
                          <span className="max-w-xs truncate rounded border border-[#22262E] bg-[#0B0D10] px-1.5 py-0.2 text-zinc-300">
                            {det.file_path}
                          </span>
                        )}
                        {det.mitre_hint && (
                          <span className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.2 text-zinc-400">
                            {det.mitre_hint}
                          </span>
                        )}
                        {det.audit_hash && (
                          <span className="text-zinc-600">
                            SHA {truncateHash(det.audit_hash, 10)}
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5 tabular-nums">
                      <div className="flex items-center gap-2">
                        <span className="w-6 text-right font-semibold text-zinc-200">
                          {Math.round(det.risk_score)}
                        </span>
                        <div className="h-1.5 w-12 overflow-hidden rounded-full bg-[#1C2028]">
                          <div
                            className={`h-full ${riskBarClass(det.risk_score)}`}
                            style={{ width: `${Math.min(100, Math.max(4, det.risk_score))}%` }}
                          />
                        </div>
                      </div>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2.5">
                      <span
                        className={`rounded border px-1.5 py-0.5 text-[9.5px] font-semibold uppercase ${actionBadgeClass(
                          det.action || 'DETECTED',
                        )}`}
                      >
                        {det.action || 'DETECTED'}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3.5 py-2.5 text-right">
                      <div className="inline-flex items-center justify-end gap-1.5">
                        {onAllowlistDetection &&
                          (() => {
                            const target = deriveAllowlistTargetFromDetection(det)
                            if (!target) return null
                            const busy = allowlistingId === det.id
                            return (
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => void onAllowlistDetection(det)}
                                title={`Silence false positive: add ${target.kind} "${target.value}" to persistent allowlist`}
                                className="inline-flex items-center gap-1 rounded border border-[#272C35] bg-[#14171D] px-2 py-1 text-[10px] font-semibold text-zinc-300 transition-colors hover:border-[#24382E] hover:bg-[#141A17] hover:text-[#6FB38E] disabled:opacity-50 cursor-pointer"
                              >
                                {busy ? (
                                  <Loader2 className="h-3 w-3 animate-spin" />
                                ) : (
                                  <ShieldCheck className="h-3 w-3" />
                                )}
                                <span>ALLOWLIST</span>
                              </button>
                            )
                          })()}
                        <button
                          type="button"
                          onClick={() =>
                            onInvestigate('detection', det.id, {
                              ...det,
                              ...(det.details ?? {}),
                            })
                          }
                          className="inline-flex items-center gap-1 rounded border border-[#2F3540] bg-[#181C23] px-2.5 py-1 text-[10px] font-semibold text-zinc-200 transition-colors hover:border-zinc-400 hover:bg-[#222731] hover:text-white cursor-pointer"
                        >
                          <Sparkles className="h-3 w-3" />
                          <span>INVESTIGATE</span>
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  )
}
