import { useEffect, useState } from 'react'
import {
  Bell,
  Check,
  Code2,
  Copy,
  FileCode2,
  Loader2,
  Power,
  Radio,
  Save,
  Send,
  ShieldCheck,
  Sliders,
  Sparkles,
  Terminal,
  Zap,
} from 'lucide-react'
import type {
  AiStatusResponse,
  AlertingConfig,
  AlertingConfigUpdate,
  AlertTestResult,
  AtomicBenchReport,
  BacktestReport,
  BacktestRequest,
  EdrTelemetryScorecard,
  ForensicExportMeta,
  LiveDetection,
  LiveProcess,
  NetworkEndpoint,
  PolicyCompileResult,
  RealDossier,
  RuntimePolicy,
  SubjectType,
} from '../types'
import { actionBadgeClass, copyText, formatDateTime, truncateText } from '../utils'
import { BASELINE_ENTERPRISE_MATRIX, DossierView, EnterpriseMatrixTable } from './DossierView'

const REAL_HOST_POLICY_PRESETS = [
  'Auto-kill any python or powershell process accessing files inside Tracebox-Canary',
  'Alert critical when any script interpreter opens an external network socket',
  'Flag Windows DNS cache domains with Shannon entropy above 3.8 as potential tunneling',
  'Suspend any non-system process exceeding 25 MB/s sustained disk read staging rate',
]

interface AiSocEnterpriseTabProps {
  dossier: RealDossier | null
  investigating: boolean
  detections: LiveDetection[]
  processes: LiveProcess[]
  liveEndpoints: NetworkEndpoint[]
  policies: RuntimePolicy[]
  compilingPolicy: boolean
  togglingPolicyId: string | null
  lastCompiled: PolicyCompileResult | null
  compileError: string | null
  alertingConfig: AlertingConfig | null
  savingAlerting: boolean
  testingAlerting: boolean
  lastAlertTest: AlertTestResult | null
  aiStatus?: AiStatusResponse | null
  probingLlm?: boolean
  backtestReport?: BacktestReport | null
  runningBacktest?: boolean
  atomicBench?: AtomicBenchReport | null
  runningBench?: boolean
  forensicsMeta?: ForensicExportMeta | null
  exportingForensics?: boolean
  edrTelemetry?: EdrTelemetryScorecard | null
  loadingEdrTelemetry?: boolean
  onRefreshAiStatus?: (probeLlm?: boolean) => void
  onRunSigmergeBacktest?: (req: BacktestRequest) => void
  onRunAtomicBench?: () => void
  onExportForensicsMeta?: () => void
  onDownloadForensicsZip?: () => void
  onRefreshEdrTelemetry?: () => void
  onInvestigate: (
    subjectType: SubjectType,
    subjectId: string,
    context: Record<string, unknown>,
    openDrawer?: boolean,
  ) => void
  onCompilePolicy: (prompt: string) => Promise<void>
  onTogglePolicy: (policyId: string) => Promise<void>
  onSaveAlertingConfig: (cfg: AlertingConfigUpdate) => Promise<void>
  onSendTestAlert: () => Promise<void>
}

const DEFAULT_SIGMERGE_YAML = `title: Candidate Unsigned LOLBin Download Cradle
id: sigmerge-candidate-001
status: experimental
level: high
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith:
      - '\\certutil.exe'
      - '\\mshta.exe'
    CommandLine|contains:
      - 'http://'
      - 'https://'
  condition: selection
tags:
  - attack.t1105
`

function detectWebhookChannel(url: string): string {
  const u = url.trim().toLowerCase()
  if (!u) return 'UNCONFIGURED'
  if (u.includes('discord.com/api/webhooks') || u.includes('discordapp.com/api/webhooks')) {
    return 'DISCORD WEBHOOK'
  }
  if (u.includes('ntfy.sh') || u.includes('/ntfy')) return 'NTFY.SH PUSH'
  if (u.includes('api.telegram.org')) return 'TELEGRAM BOT'
  return 'GENERIC WEBHOOK'
}

export function AiSocEnterpriseTab({
  dossier,
  investigating,
  detections,
  processes,
  liveEndpoints,
  policies,
  compilingPolicy,
  togglingPolicyId,
  lastCompiled,
  compileError,
  alertingConfig,
  savingAlerting,
  testingAlerting,
  lastAlertTest,
  aiStatus,
  probingLlm = false,
  backtestReport,
  runningBacktest = false,
  atomicBench,
  runningBench = false,
  forensicsMeta,
  exportingForensics = false,
  edrTelemetry,
  loadingEdrTelemetry = false,
  onRefreshAiStatus,
  onRunSigmergeBacktest,
  onRunAtomicBench,
  onExportForensicsMeta,
  onDownloadForensicsZip,
  onRefreshEdrTelemetry,
  onInvestigate,
  onCompilePolicy,
  onTogglePolicy,
  onSaveAlertingConfig,
  onSendTestAlert,
}: AiSocEnterpriseTabProps) {
  const [prompt, setPrompt] = useState(REAL_HOST_POLICY_PRESETS[0])
  const [previewPolicy, setPreviewPolicy] = useState<RuntimePolicy | null>(null)
  const [copiedCompiled, setCopiedCompiled] = useState<'ps1' | 'tetragon' | 'sigma' | null>(null)

  const [webhookUrl, setWebhookUrl] = useState('')
  const [alertEnabled, setAlertEnabled] = useState(false)
  const [notifyOnCritical, setNotifyOnCritical] = useState(true)
  const [deadmanEnabled, setDeadmanEnabled] = useState(true)
  const [saveFeedback, setSaveFeedback] = useState<string | null>(null)

  // v2.0 Wave 3–4 local state
  const [backtestYaml, setBacktestYaml] = useState(DEFAULT_SIGMERGE_YAML)
  const [backtestRuleType, setBacktestRuleType] = useState<'sigma' | 'yara'>('sigma')
  const [backtestAutoRefine, setBacktestAutoRefine] = useState(true)
  const [backtestArm, setBacktestArm] = useState(false)
  const [telemetryCategoryFilter, setTelemetryCategoryFilter] = useState('ALL')
  const [telemetrySearch, setTelemetrySearch] = useState('')

  useEffect(() => {
    if (!alertingConfig) return
    setWebhookUrl(alertingConfig.webhook_url || '')
    setAlertEnabled(Boolean(alertingConfig.enabled))
    setNotifyOnCritical(alertingConfig.notify_on_critical !== false)
    setDeadmanEnabled(alertingConfig.deadman_enabled !== false)
  }, [alertingConfig])

  const handleSaveAlerting = async (e: React.FormEvent) => {
    e.preventDefault()
    if (savingAlerting) return
    setSaveFeedback(null)
    await onSaveAlertingConfig({
      webhook_url: webhookUrl.trim(),
      enabled: alertEnabled,
      notify_on_critical: notifyOnCritical,
      deadman_enabled: deadmanEnabled,
    })
    setSaveFeedback('Configuration persisted & SHA-256 audited.')
    setTimeout(() => setSaveFeedback(null), 4000)
  }

  const detectedChannel = detectWebhookChannel(
    webhookUrl || alertingConfig?.webhook_url_masked || '',
  )
  const hasConfiguredTarget = Boolean(
    webhookUrl.trim() || alertingConfig?.configured || alertingConfig?.webhook_url_masked,
  )

  const handleCompile = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!prompt.trim() || compilingPolicy) return
    await onCompilePolicy(prompt.trim())
  }

  const handleCopyArtifact = async (kind: 'ps1' | 'tetragon' | 'sigma', text: string) => {
    if (!text) return
    await copyText(text)
    setCopiedCompiled(kind)
    setTimeout(() => setCopiedCompiled(null), 1600)
  }

  const activePs1 = lastCompiled?.windows_firewall_ps1 || previewPolicy?.windows_firewall_ps1 || ''
  const activeTetragon = lastCompiled?.tetragon_yaml || previewPolicy?.tetragon_yaml || ''
  const activeSigma = lastCompiled?.sigma_yaml || previewPolicy?.sigma_yaml || ''
  const activeCompiledPolicy = lastCompiled?.policy || previewPolicy

  const topRiskProcs = processes
    .filter((p) => p.risk_score > 0 || p.external_socket_count > 0)
    .slice(0, 3)

  return (
    <div className="space-y-5">
      {/* Section 1: Live AI Threat Hunter & Active Forensic Dossier */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-3">
          <div className="flex items-center gap-2.5">
            <Sparkles className="h-4 w-4 text-zinc-300" />
            <div>
              <h2 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                AI SOC Threat Hunter · Real-Host Forensic Dossier
              </h2>
              <p className="font-mono text-[10px] text-zinc-500">
                COLD-PATH INTELLIGENCE · MITRE ATT&amp;CK · OAIC NDB · WINDOWS PS1 · SYSMON 4.90 · TETRAGON eBPF · SIGMA
              </p>
            </div>
          </div>

          {investigating && (
            <span className="inline-flex items-center gap-1.5 rounded border border-[#3D311E] bg-[#1C1812] px-2.5 py-1 font-mono text-[10px] text-[#D4A24C]">
              <Loader2 className="h-3 w-3 animate-spin" />
              <span>SYNTHESIZING DOSSIER…</span>
            </span>
          )}
        </div>

        {/* Quick-Pick Real Subjects from Live Telemetry */}
        <div className="border-b border-[#1E222A] bg-[#0D0F13] px-4 py-2.5">
          <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
            <span className="mr-1 text-zinc-500">INVESTIGATE LIVE TELEMETRY:</span>
            {detections.slice(0, 3).map((d) => (
              <button
                key={d.id}
                type="button"
                onClick={() => onInvestigate('detection', d.id, { ...d, ...(d.details ?? {}) }, false)}
                className="rounded border border-[#272C35] bg-[#14171D] px-2 py-1 text-zinc-200 hover:border-zinc-400 hover:text-white cursor-pointer"
              >
                DET: {truncateText(d.title, 30)}
              </button>
            ))}
            {topRiskProcs.map((p) => (
              <button
                key={p.pid}
                type="button"
                onClick={() => onInvestigate('process', String(p.pid), { ...p }, false)}
                className="rounded border border-[#272C35] bg-[#14171D] px-2 py-1 text-zinc-300 hover:border-zinc-400 hover:text-white cursor-pointer"
              >
                PID {p.pid}: {p.name}
              </button>
            ))}
            {liveEndpoints.slice(0, 2).map((ep) => (
              <button
                key={ep.ip}
                type="button"
                onClick={() => onInvestigate('ip', ep.ip, { ...ep }, false)}
                className="rounded border border-[#272C35] bg-[#14171D] px-2 py-1 text-zinc-300 hover:border-zinc-400 hover:text-white cursor-pointer"
              >
                IP: {ep.ip}
              </button>
            ))}
          </div>
        </div>

        <div className="p-4">
          {dossier ? (
            <DossierView dossier={dossier} />
          ) : (
            <div className="space-y-4">
              <div className="rounded border border-[#22262E] bg-[#0B0D10] p-5 text-center font-mono text-xs text-zinc-400">
                Select any real detection, running Windows PID, remote endpoint, DNS entry, or Windows Event Log above (or from any workspace tab) to generate a real-evidence AI SOC Dossier.
              </div>
              <EnterpriseMatrixTable rows={BASELINE_ENTERPRISE_MATRIX} />
            </div>
          )}
        </div>
      </section>

      {/* Section 2: Natural-Language Real-Host Policy Compiler Studio */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-3">
          <div className="flex items-center gap-2.5">
            <Sliders className="h-4 w-4 text-zinc-400" />
            <div>
              <h2 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                Natural-Language Real-Host Policy Compiler Studio
              </h2>
              <p className="font-mono text-[10px] text-zinc-500">
                ENGLISH DIRECTIVE → LIVE 500MS WATCHDOG AUTO-BLOCK POLICY + WINDOWS PS1 + CILIUM TETRAGON eBPF + SIGMA YAML
              </p>
            </div>
          </div>

          <span className="inline-flex items-center gap-1.5 rounded border border-[#24382E] bg-[#141A17] px-2.5 py-1 font-mono text-[10px] text-[#6FB38E]">
            <Zap className="h-3 w-3" />
            HOT-RELOADS ON LIVE HOST
          </span>
        </div>

        <form onSubmit={handleCompile} className="space-y-3 p-4">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="mr-1 font-mono text-[10px] text-zinc-500">REAL-HOST PRESETS:</span>
            {REAL_HOST_POLICY_PRESETS.map((preset, idx) => (
              <button
                key={idx}
                type="button"
                onClick={() => setPrompt(preset)}
                className={`rounded border px-2.5 py-1 text-left text-[11px] transition-colors cursor-pointer ${
                  prompt === preset
                    ? 'border-[#3E4552] bg-[#1D2129] text-zinc-100'
                    : 'border-[#22262E] bg-[#0D0F13] text-zinc-500 hover:border-[#323741] hover:text-zinc-300'
                }`}
              >
                “{truncateText(preset, 62)}”
              </button>
            ))}
          </div>

          <div className="flex flex-col gap-2.5 md:flex-row">
            <div className="relative flex-1">
              <Terminal className="pointer-events-none absolute left-3.5 top-3.5 h-4 w-4 text-zinc-500" />
              <textarea
                rows={2}
                value={prompt}
                onChange={(e) => setPrompt(e.target.value)}
                onKeyDown={(e) => {
                  if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
                    e.preventDefault()
                    if (prompt.trim() && !compilingPolicy) {
                      void onCompilePolicy(prompt.trim())
                    }
                  }
                }}
                placeholder="Describe a live deterministic Windows host policy in plain English…"
                className="w-full rounded border border-[#2B303A] bg-[#090A0C] py-2.5 pl-10 pr-4 font-mono text-xs leading-relaxed text-zinc-100 placeholder:text-zinc-600 focus:border-zinc-400 focus:outline-none"
              />
            </div>

            <button
              type="submit"
              disabled={compilingPolicy || prompt.trim().length < 4}
              className="flex items-center justify-center gap-2 rounded bg-zinc-100 px-5 py-3 font-mono text-xs font-semibold tracking-wider text-zinc-950 transition-colors hover:bg-white disabled:opacity-50 cursor-pointer md:w-56"
            >
              {compilingPolicy ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  <span>COMPILING</span>
                </>
              ) : (
                <>
                  <Sparkles className="h-3.5 w-3.5" />
                  <span>COMPILE &amp; ARM</span>
                </>
              )}
            </button>
          </div>

          {compileError && (
            <div className="rounded border border-[#442328] bg-[#1E1416] px-3 py-2 font-mono text-xs text-[#E06464]">
              {compileError}
            </div>
          )}
        </form>

        {/* Compiled Policy Artifacts (3-Column: Windows PS1 · Tetragon eBPF · Sigma YAML) */}
        {(activePs1 || activeTetragon || activeSigma) && (
          <div className="border-t border-[#1E222A]">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2">
              <div className="flex flex-wrap items-center gap-2">
                <ShieldCheck className="h-3.5 w-3.5 text-[#6FB38E]" />
                <span className="text-[10.5px] font-semibold tracking-wider text-zinc-200 uppercase">
                  Compiled Real-Host &amp; Fleet Artifacts
                </span>
                {activeCompiledPolicy && (
                  <>
                    <span className="font-mono text-[11px] text-zinc-300">
                      {activeCompiledPolicy.name}
                    </span>
                    <span
                      className={`rounded border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold ${actionBadgeClass(
                        activeCompiledPolicy.action,
                      )}`}
                    >
                      {activeCompiledPolicy.action}
                    </span>
                  </>
                )}
              </div>
              {activeCompiledPolicy && (
                <div className="flex flex-wrap items-center gap-1.5 font-mono text-[9.5px]">
                  {renderPolicyMatchPills(activeCompiledPolicy)}
                </div>
              )}
            </div>

            <div className="grid grid-cols-1 divide-y divide-[#1E222A] xl:grid-cols-3 xl:divide-x xl:divide-y-0">
              <CompiledCodeBox
                title="WINDOWS POWERSHELL / FIREWALL"
                icon={<Terminal className="h-3.5 w-3.5 text-zinc-500" />}
                code={activePs1 || '# No Windows PS1 artifact generated'}
                copied={copiedCompiled === 'ps1'}
                onCopy={() => void handleCopyArtifact('ps1', activePs1)}
              />
              <CompiledCodeBox
                title="CILIUM TETRAGON eBPF YAML"
                icon={<FileCode2 className="h-3.5 w-3.5 text-zinc-500" />}
                code={activeTetragon || '# No Tetragon YAML generated'}
                copied={copiedCompiled === 'tetragon'}
                onCopy={() => void handleCopyArtifact('tetragon', activeTetragon)}
              />
              <CompiledCodeBox
                title="SIGMA DETECTION RULE YAML"
                icon={<Code2 className="h-3.5 w-3.5 text-zinc-500" />}
                code={activeSigma || '# No Sigma YAML generated'}
                copied={copiedCompiled === 'sigma'}
                onCopy={() => void handleCopyArtifact('sigma', activeSigma)}
              />
            </div>
          </div>
        )}
      </section>

      {/* Section 3: Active Real-Host Auto-Block Policies with Live ARMED / DISABLED Toggles */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex items-center justify-between border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
          <div className="flex items-center gap-2">
            <Zap className="h-3.5 w-3.5 text-zinc-400" />
            <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
              Active Deterministic Real-Host Policies
            </h3>
          </div>
          <span className="font-mono text-[10px] text-zinc-500 tabular-nums">
            {policies.filter((p) => p.enabled).length} ARMED / {policies.length} TOTAL
          </span>
        </div>

        <div className="divide-y divide-[#1B1F27]">
          {policies.length === 0 ? (
            <div className="p-8 text-center font-mono text-xs text-zinc-500">
              No runtime policies returned from engine yet.
            </div>
          ) : (
            policies.map((pol) => {
              const toggling = togglingPolicyId === pol.policy_id
              return (
                <div
                  key={pol.policy_id}
                  className={`flex flex-col justify-between gap-3 px-4 py-3 transition-colors hover:bg-[#15181F] md:flex-row md:items-center ${
                    !pol.enabled ? 'opacity-50' : ''
                  }`}
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`h-1.5 w-1.5 rounded-full ${
                          pol.enabled ? 'bg-[#4A9670]' : 'bg-zinc-600'
                        }`}
                      />
                      <span className="text-xs font-semibold text-zinc-100">{pol.name}</span>
                      <span className="font-mono text-[10px] text-zinc-500">{pol.policy_id}</span>
                      <span
                        className={`rounded border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold ${actionBadgeClass(
                          pol.action,
                        )}`}
                      >
                        {pol.action}
                      </span>
                    </div>

                    {pol.description && (
                      <p className="text-[11.5px] text-zinc-400">{pol.description}</p>
                    )}

                    {pol.created_from_prompt && (
                      <p className="font-mono text-[10px] text-zinc-500">
                        Directive: “{pol.created_from_prompt}”
                      </p>
                    )}

                    <div className="flex flex-wrap items-center gap-1.5 pt-0.5 font-mono text-[9.5px]">
                      {renderPolicyMatchPills(pol)}
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-2">
                    {(pol.windows_firewall_ps1 || pol.tetragon_yaml || pol.sigma_yaml) && (
                      <button
                        type="button"
                        onClick={() => setPreviewPolicy(pol)}
                        className="rounded border border-[#272C35] bg-[#14171D] px-2.5 py-1.5 font-mono text-[10px] font-medium text-zinc-300 hover:border-[#3A404D] hover:text-white cursor-pointer"
                      >
                        VIEW ARTIFACTS
                      </button>
                    )}

                    <button
                      type="button"
                      disabled={toggling}
                      onClick={() => void onTogglePolicy(pol.policy_id)}
                      className={`flex items-center gap-1.5 rounded border px-3 py-1.5 font-mono text-[10.5px] font-semibold transition-colors cursor-pointer disabled:opacity-50 ${
                        pol.enabled
                          ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E] hover:bg-[#19231E]'
                          : 'border-[#272C35] bg-[#14171D] text-zinc-500 hover:text-zinc-200'
                      }`}
                    >
                      {toggling ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Power className="h-3.5 w-3.5" />
                      )}
                      <span>{pol.enabled ? 'ARMED' : 'DISABLED'}</span>
                    </button>
                  </div>
                </div>
              )
            })
          )}
        </div>
      </section>

      {/* Section 4: Off-Host Alerting & Dead-Man's Switch Card */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-3">
          <div className="flex items-center gap-2.5">
            <Bell className="h-4 w-4 text-zinc-300" />
            <div>
              <h2 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                Off-Host Alerting &amp; Dead-Man&apos;s Switch
              </h2>
              <p className="font-mono text-[10px] text-zinc-500">
                DISCORD WEBHOOK · NTFY.SH PUSH · TELEGRAM BOT · OUT-OF-BAND TAMPER &amp; START/STOP HEARTBEAT
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 font-mono text-[10px]">
            <span className="inline-flex items-center gap-1.5 rounded border border-[#22262E] bg-[#0D0F13] px-2 py-1 text-zinc-400">
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  alertEnabled && hasConfiguredTarget
                    ? 'bg-[#4A9670]'
                    : hasConfiguredTarget
                      ? 'bg-[#C9963A]'
                      : 'bg-zinc-600'
                }`}
              />
              <span
                className={
                  alertEnabled && hasConfiguredTarget
                    ? 'font-semibold text-[#6FB38E]'
                    : hasConfiguredTarget
                      ? 'font-semibold text-[#D4A24C]'
                      : 'text-zinc-500'
                }
              >
                {alertEnabled && hasConfiguredTarget
                  ? 'ARMED'
                  : hasConfiguredTarget
                    ? 'PAUSED'
                    : 'UNCONFIGURED'}
              </span>
            </span>
            <span className="rounded border border-[#22262E] bg-[#0D0F13] px-2 py-1 text-zinc-400 tabular-nums">
              SENT {alertingConfig?.sent_count ?? 0}
            </span>
            {alertingConfig?.last_sent_ts && (
              <span className="hidden rounded border border-[#22262E] bg-[#0D0F13] px-2 py-1 text-zinc-500 tabular-nums sm:inline">
                LAST {formatDateTime(alertingConfig.last_sent_ts)}
              </span>
            )}
          </div>
        </div>

        <form onSubmit={handleSaveAlerting} className="space-y-4 p-4">
          {/* Quick Channel Template Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
              <span className="mr-1 text-zinc-500">CHANNEL TEMPLATES:</span>
              <button
                type="button"
                onClick={() => setWebhookUrl('https://ntfy.sh/tracebox-desktop-alerts')}
                className="rounded border border-[#272C35] bg-[#14171D] px-2 py-1 text-zinc-300 hover:border-[#3A404D] hover:text-zinc-100 cursor-pointer"
              >
                ntfy.sh (tracebox-desktop-alerts)
              </button>
              <button
                type="button"
                onClick={() =>
                  setWebhookUrl('https://discord.com/api/webhooks/WEBHOOK_ID/WEBHOOK_TOKEN')
                }
                className="rounded border border-[#272C35] bg-[#14171D] px-2 py-1 text-zinc-300 hover:border-[#3A404D] hover:text-zinc-100 cursor-pointer"
              >
                Discord Webhook
              </button>
              <button
                type="button"
                onClick={() =>
                  setWebhookUrl(
                    'https://api.telegram.org/botBOT_TOKEN/sendMessage?chat_id=CHAT_ID',
                  )
                }
                className="rounded border border-[#272C35] bg-[#14171D] px-2 py-1 text-zinc-300 hover:border-[#3A404D] hover:text-zinc-100 cursor-pointer"
              >
                Telegram Bot API
              </button>
            </div>

            <span className="inline-flex items-center gap-1.5 rounded border border-[#22262E] bg-[#0B0D10] px-2 py-0.5 font-mono text-[9.5px] text-zinc-400">
              <Radio className="h-3 w-3 text-zinc-500" />
              <span>
                {webhookUrl.trim()
                  ? detectedChannel
                  : alertingConfig?.channel?.toUpperCase() || detectedChannel}
              </span>
            </span>
          </div>

          {/* Webhook Endpoint Input */}
          <div className="space-y-1.5">
            <label
              htmlFor="tracebox-alert-webhook"
              className="block font-mono text-[10px] font-medium tracking-wider text-zinc-400 uppercase"
            >
              Webhook / Push Destination URL
            </label>
            <input
              id="tracebox-alert-webhook"
              type="url"
              value={webhookUrl}
              onChange={(e) => setWebhookUrl(e.target.value)}
              placeholder="https://ntfy.sh/tracebox-desktop-alerts  |  https://discord.com/api/webhooks/…  |  https://api.telegram.org/bot…"
              className="w-full rounded border border-[#2B303A] bg-[#090A0C] px-3.5 py-2 font-mono text-xs text-zinc-100 placeholder:text-zinc-600 focus:border-zinc-400 focus:outline-none"
            />
            {alertingConfig?.webhook_url_masked && !webhookUrl && (
              <div className="font-mono text-[10px] text-zinc-500">
                Active stored destination: <span className="text-zinc-300">{alertingConfig.webhook_url_masked}</span>
              </div>
            )}
          </div>

          {/* 3 Matte-Carbon Toggle Controls */}
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-3">
            <AlertToggleCard
              label="Enabled"
              description="Master switch for live off-host webhook delivery"
              checked={alertEnabled}
              onToggle={() => setAlertEnabled((v) => !v)}
            />
            <AlertToggleCard
              label="Alert on Critical"
              description="Immediate push on Canary trip, SACL 4663, MalwareBazaar & LOLBin alerts"
              checked={notifyOnCritical}
              onToggle={() => setNotifyOnCritical((v) => !v)}
            />
            <AlertToggleCard
              label="Dead-Man's Switch (Start/Stop)"
              description="Notify off-host whenever tracebox starts or is stopped/killed"
              checked={deadmanEnabled}
              onToggle={() => setDeadmanEnabled((v) => !v)}
            />
          </div>

          {/* Actions & Live Status Feedback */}
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#1E222A] pt-3">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="submit"
                disabled={savingAlerting}
                className="inline-flex items-center gap-1.5 rounded bg-zinc-100 px-4 py-2 font-mono text-[11px] font-semibold tracking-wider text-zinc-950 transition-colors hover:bg-white disabled:opacity-50 cursor-pointer"
              >
                {savingAlerting ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Save className="h-3.5 w-3.5" />
                )}
                <span>SAVE CONFIG</span>
              </button>

              <button
                type="button"
                disabled={testingAlerting || !hasConfiguredTarget}
                onClick={() => void onSendTestAlert()}
                title={
                  hasConfiguredTarget
                    ? 'Send a live verification alert to the configured off-host endpoint'
                    : 'Enter and save a webhook URL first'
                }
                className="inline-flex items-center gap-1.5 rounded border border-[#2F3540] bg-[#181C23] px-4 py-2 font-mono text-[11px] font-semibold tracking-wider text-zinc-100 transition-colors hover:border-zinc-400 hover:bg-[#222731] disabled:cursor-not-allowed disabled:opacity-45 cursor-pointer"
              >
                {testingAlerting ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Send className="h-3.5 w-3.5" />
                )}
                <span>SEND TEST ALERT</span>
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2 font-mono text-[10.5px]">
              {saveFeedback && (
                <span className="inline-flex items-center gap-1.5 rounded border border-[#24382E] bg-[#141A17] px-2.5 py-1 text-[#6FB38E]">
                  <Check className="h-3 w-3" />
                  <span>{saveFeedback}</span>
                </span>
              )}

              {lastAlertTest && (
                <span
                  className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 ${
                    lastAlertTest.ok
                      ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                      : 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      lastAlertTest.ok ? 'bg-[#4A9670]' : 'bg-[#D95353]'
                    }`}
                  />
                  <span>
                    {lastAlertTest.ok
                      ? `TEST DELIVERED${lastAlertTest.channel ? ` (${lastAlertTest.channel})` : ''}${lastAlertTest.status_code ? ` · HTTP ${lastAlertTest.status_code}` : ''}`
                      : `TEST FAILED: ${lastAlertTest.error || lastAlertTest.message || 'Check webhook URL'}`}
                  </span>
                </span>
              )}

              {!lastAlertTest && alertingConfig?.last_error && (
                <span className="rounded border border-[#442328] bg-[#1E1416] px-2.5 py-1 text-[#E06464]">
                  LAST ERROR: {truncateText(alertingConfig.last_error, 64)}
                </span>
              )}
            </div>
          </div>
        </form>
      </section>

      {/* ========================================================================
          v2.0 Wave 3: Inline ML, Local LLM Bridge & Zero-FP SIGMERGE Backtester
         ====================================================================== */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <section className="obsidian-panel rounded-md overflow-hidden xl:col-span-5 flex flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
            <div className="flex items-center gap-2">
              <Zap className="h-4 w-4 text-[#6FB38E]" />
              <div>
                <h2 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                  Inline ML &amp; Local LLM Bridge (Wave 3)
                </h2>
                <p className="font-mono text-[9.5px] text-zinc-500">
                  ZERO-IDLE-FOOTPRINT CHAR N-GRAM + PROVENANCE MLP · ON-DEMAND LOCAL LLM PROBE
                </p>
              </div>
            </div>
            {onRefreshAiStatus && (
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => onRefreshAiStatus(false)}
                  className="rounded border border-[#2B303A] bg-[#181C23] px-2 py-1 font-mono text-[9.5px] text-zinc-300 hover:bg-[#222731] cursor-pointer"
                >
                  SYNC
                </button>
                <button
                  type="button"
                  disabled={probingLlm}
                  onClick={() => onRefreshAiStatus(true)}
                  className="inline-flex items-center gap-1 rounded border border-[#24382E] bg-[#141A17] px-2 py-1 font-mono text-[9.5px] font-semibold text-[#6FB38E] hover:bg-[#19231E] disabled:opacity-50 cursor-pointer"
                >
                  {probingLlm && <Loader2 className="h-2.5 w-2.5 animate-spin" />}
                  <span>PROBE LOCAL LLM</span>
                </button>
              </div>
            )}
          </div>

          <div className="space-y-2.5 p-3.5 font-mono text-[10px]">
            <div className="grid grid-cols-2 gap-2">
              <div className="rounded border border-[#1E222A] bg-[#0B0D10] p-2">
                <div className="text-[9px] text-zinc-500">INLINE CLASSIFIER</div>
                <div className="mt-0.5 font-semibold text-zinc-100">
                  {aiStatus?.inline_classifier.cmdline_model || 'CmdlineHazardNet-v2'}
                </div>
                <div className="text-[9px] text-zinc-400 tabular-nums">
                  {aiStatus?.classifications_total ?? 0} scored · {(aiStatus?.avg_latency_ms ?? 0).toFixed(2)} ms ·{' '}
                  {(aiStatus?.footprint_mb ?? 0).toFixed(2)} MB
                </div>
              </div>
              <div className="rounded border border-[#1E222A] bg-[#0B0D10] p-2">
                <div className="text-[9px] text-zinc-500">PROVENANCE MLP</div>
                <div className="mt-0.5 font-semibold text-zinc-100">
                  {aiStatus?.provenance_mlp.architecture || '16->32->1'}
                </div>
                <div className="text-[9px] text-zinc-400 tabular-nums">
                  {aiStatus?.provenance_mlp.vectors_scored ?? 0} vectors ·{' '}
                  {aiStatus?.provenance_mlp.anomalies_detected ?? 0} anomalies
                </div>
              </div>
            </div>

            <div className="rounded border border-[#1E222A] bg-[#0B0D10] p-2.5 space-y-1">
              <div className="flex items-center justify-between">
                <span className="text-zinc-500">LOCAL LLM BRIDGE</span>
                <span
                  className={`rounded border px-1.5 py-0.2 text-[9px] font-semibold ${
                    aiStatus?.llm_bridge.discovered
                      ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                      : 'border-[#272C35] bg-[#14171D] text-zinc-400'
                  }`}
                >
                  {aiStatus?.llm_bridge.discovered
                    ? `${aiStatus.llm_bridge.discovered_provider || 'LOCAL'} READY`
                    : `${(aiStatus?.llm_bridge.mode || 'DORMANT').toUpperCase()} · ${aiStatus?.llm_bridge.idle_ram_mb ?? 0} MB IDLE`}
                </span>
              </div>
              {aiStatus?.llm_bridge.endpoint && (
                <div className="text-[9.5px] text-zinc-300">
                  Endpoint: {aiStatus.llm_bridge.endpoint} · Model: {aiStatus.llm_bridge.active_model || 'auto'}
                </div>
              )}
              <div className="text-[9px] text-zinc-500">
                SIGMERGE Archive: {aiStatus?.sigmerge.archived_telemetry_events ?? 0} events (24h) · Armed Rules:{' '}
                {aiStatus?.sigmerge.armed_rules ?? 0}
              </div>
            </div>
          </div>
        </section>

        {/* Zero-FP SIGMERGE 24h Backtester */}
        <section className="obsidian-panel rounded-md overflow-hidden xl:col-span-7 flex flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
            <div className="flex items-center gap-2">
              <FileCode2 className="h-4 w-4 text-zinc-400" />
              <div>
                <h2 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                  Zero-FP SIGMERGE 24h Historical Backtester
                </h2>
                <p className="font-mono text-[9.5px] text-zinc-500">
                  REPLAY CANDIDATE SIGMA / YARA-X RULES AGAINST ARCHIVED TELEMETRY BEFORE ARMING
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2 font-mono text-[9.5px]">
              <select
                value={backtestRuleType}
                onChange={(e) => setBacktestRuleType(e.target.value as 'sigma' | 'yara')}
                className="rounded border border-[#272C35] bg-[#0A0B0D] px-2 py-1 text-zinc-200"
              >
                <option value="sigma">SIGMA YAML</option>
                <option value="yara">YARA-X</option>
              </select>
              <label className="inline-flex items-center gap-1 text-zinc-400 cursor-pointer">
                <input
                  type="checkbox"
                  checked={backtestAutoRefine}
                  onChange={(e) => setBacktestAutoRefine(e.target.checked)}
                />
                <span>Auto-Refine</span>
              </label>
              <label className="inline-flex items-center gap-1 text-zinc-400 cursor-pointer">
                <input
                  type="checkbox"
                  checked={backtestArm}
                  onChange={(e) => setBacktestArm(e.target.checked)}
                />
                <span>Arm if Zero-FP</span>
              </label>
            </div>
          </div>

          <div className="space-y-2.5 p-3.5 font-mono text-[10.5px]">
            <textarea
              rows={5}
              value={backtestYaml}
              onChange={(e) => setBacktestYaml(e.target.value)}
              spellCheck={false}
              className="w-full rounded border border-[#272C35] bg-[#0A0B0D] p-2.5 font-mono text-[10.5px] text-zinc-200 focus:border-zinc-500 focus:outline-none"
            />
            <div className="flex flex-wrap items-center justify-between gap-2">
              {onRunSigmergeBacktest && (
                <button
                  type="button"
                  disabled={runningBacktest || !backtestYaml.trim()}
                  onClick={() =>
                    onRunSigmergeBacktest({
                      yaml_content: backtestRuleType === 'sigma' ? backtestYaml : undefined,
                      rule_content: backtestRuleType === 'yara' ? backtestYaml : undefined,
                      rule_type: backtestRuleType,
                      auto_refine: backtestAutoRefine,
                      arm: backtestArm,
                      window_hours: 24,
                    })
                  }
                  className="inline-flex items-center gap-1.5 rounded bg-zinc-100 px-3 py-1.5 text-[10.5px] font-semibold text-zinc-950 hover:bg-white disabled:opacity-45 cursor-pointer"
                >
                  {runningBacktest ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Sparkles className="h-3.5 w-3.5" />}
                  <span>RUN 24H ZERO-FP BACKTEST</span>
                </button>
              )}

              {backtestReport && (
                <div className="flex flex-wrap items-center gap-2 text-[10px]">
                  <span
                    className={`rounded border px-2 py-0.5 font-semibold ${
                      backtestReport.zero_fp
                        ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                        : 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                    }`}
                  >
                    {backtestReport.zero_fp ? 'ZERO-FP PASS' : `${backtestReport.fp_count} FP DETECTED`}
                  </span>
                  <span className="text-zinc-400 tabular-nums">
                    {backtestReport.tested_events} tested · {backtestReport.iterations_used} refine passes ·{' '}
                    {backtestReport.elapsed_ms.toFixed(1)} ms
                    {backtestReport.armed ? ' · ARMED' : ''}
                  </span>
                </div>
              )}
            </div>
          </div>
        </section>
      </div>

      {/* ========================================================================
          v2.0 Wave 4: Atomic MITRE Bench, Signed Forensics ZIP & 59-Cat EDR Matrix
         ====================================================================== */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* Atomic MITRE Benchmark */}
        <section className="obsidian-panel rounded-md overflow-hidden xl:col-span-6">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 text-[#6FB38E]" />
              <div>
                <h2 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                  Atomic MITRE ATT&amp;CK Benchmark (F20)
                </h2>
                <p className="font-mono text-[9.5px] text-zinc-500">
                  SANDBOXED SYNTHETIC SUITE · ZERO HOST MUTATIONS · MTTD &amp; ZERO-FP CHECK
                </p>
              </div>
            </div>
            {onRunAtomicBench && (
              <button
                type="button"
                disabled={runningBench}
                onClick={onRunAtomicBench}
                className="inline-flex items-center gap-1.5 rounded bg-zinc-100 px-3 py-1 font-mono text-[10px] font-semibold text-zinc-950 hover:bg-white disabled:opacity-45 cursor-pointer"
              >
                {runningBench ? <Loader2 className="h-3 w-3 animate-spin" /> : <Zap className="h-3 w-3" />}
                <span>RUN ATOMIC BENCHMARK</span>
              </button>
            )}
          </div>

          <div className="p-3.5 font-mono text-[10px]">
            {!atomicBench ? (
              <div className="rounded border border-[#1E222A] bg-[#0B0D10] p-4 text-center text-zinc-500">
                Click RUN ATOMIC BENCHMARK to evaluate isolated synthetic detections across 11 MITRE ATT&amp;CK techniques.
              </div>
            ) : (
              <div className="space-y-2.5">
                <div className="grid grid-cols-4 gap-2">
                  <div className="rounded border border-[#1E222A] bg-[#0B0D10] p-2">
                    <div className="text-[9px] text-zinc-500">DETECTION RATE</div>
                    <div className="text-[14px] font-semibold text-[#6FB38E] tabular-nums">
                      {atomicBench.detection_pct.toFixed(1)}% ({atomicBench.detected_count}/
                      {atomicBench.total_techniques})
                    </div>
                  </div>
                  <div className="rounded border border-[#1E222A] bg-[#0B0D10] p-2">
                    <div className="text-[9px] text-zinc-500">AVG MTTD</div>
                    <div className="text-[14px] font-semibold text-zinc-100 tabular-nums">
                      {atomicBench.avg_mttd_ms.toFixed(2)} ms
                    </div>
                  </div>
                  <div className="rounded border border-[#1E222A] bg-[#0B0D10] p-2">
                    <div className="text-[9px] text-zinc-500">FALSE POSITIVES</div>
                    <div
                      className={`text-[14px] font-semibold tabular-nums ${
                        atomicBench.false_positives === 0 ? 'text-[#6FB38E]' : 'text-[#E06464]'
                      }`}
                    >
                      {atomicBench.false_positives}
                    </div>
                  </div>
                  <div className="rounded border border-[#1E222A] bg-[#0B0D10] p-2">
                    <div className="text-[9px] text-zinc-500">ISOLATION</div>
                    <div className="text-[13px] font-semibold text-[#6FB38E]">
                      {atomicBench.sandbox_isolated ? 'SANDBOXED' : 'LIVE'}
                    </div>
                  </div>
                </div>

                <div className="max-h-48 overflow-auto rounded border border-[#1E222A] bg-[#0B0D10]">
                  <table className="w-full text-left text-[9.5px]">
                    <thead className="border-b border-[#1E222A] bg-[#111317] text-zinc-500 uppercase">
                      <tr>
                        <th className="px-2.5 py-1.5">TECHNIQUE</th>
                        <th className="px-2 py-1.5">TACTIC</th>
                        <th className="px-2 py-1.5">MTTD</th>
                        <th className="px-2.5 py-1.5 text-right">STATUS</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#181B22]">
                      {atomicBench.techniques.map((t) => (
                        <tr key={t.technique_id} className="hover:bg-[#13161B]">
                          <td className="px-2.5 py-1 text-zinc-200">
                            {t.technique_id} · {t.name}
                          </td>
                          <td className="px-2 py-1 text-zinc-400">{t.tactic}</td>
                          <td className="px-2 py-1 text-zinc-300 tabular-nums">{t.mttd_ms.toFixed(2)} ms</td>
                          <td className="px-2.5 py-1 text-right">
                            <span className={t.detected ? 'text-[#6FB38E]' : 'text-[#E06464]'}>
                              {t.detected ? 'DETECTED' : 'MISSED'}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        </section>

        {/* Signed Forensics Archive Export (F21) */}
        <section className="obsidian-panel rounded-md overflow-hidden xl:col-span-6">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
            <div className="flex items-center gap-2">
              <Code2 className="h-4 w-4 text-zinc-400" />
              <div>
                <h2 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                  Signed R5-Sanitized Forensics Archive (F21)
                </h2>
                <p className="font-mono text-[9.5px] text-zinc-500">
                  MANIFEST SHA-256 SIGNATURE · STANDALONE OFFLINE TIMELINE.HTML · ZERO HOST LEAKS
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2">
              {onExportForensicsMeta && (
                <button
                  type="button"
                  disabled={exportingForensics}
                  onClick={onExportForensicsMeta}
                  className="rounded border border-[#2B303A] bg-[#181C23] px-2.5 py-1 font-mono text-[9.5px] text-zinc-300 hover:bg-[#222731] disabled:opacity-50 cursor-pointer"
                >
                  VERIFY MANIFEST
                </button>
              )}
              {onDownloadForensicsZip && (
                <button
                  type="button"
                  disabled={exportingForensics}
                  onClick={onDownloadForensicsZip}
                  className="inline-flex items-center gap-1.5 rounded bg-zinc-100 px-3 py-1 font-mono text-[10px] font-semibold text-zinc-950 hover:bg-white disabled:opacity-45 cursor-pointer"
                >
                  {exportingForensics ? <Loader2 className="h-3 w-3 animate-spin" /> : <Sparkles className="h-3 w-3" />}
                  <span>EXPORT SIGNED .ZIP</span>
                </button>
              )}
            </div>
          </div>

          <div className="p-3.5 font-mono text-[10px]">
            {!forensicsMeta ? (
              <div className="rounded border border-[#1E222A] bg-[#0B0D10] p-4 text-center text-zinc-500">
                Export an offline SHA-256-signed forensic archive with manifest.json, SIGNATURE.sha256, detections, provenance stories, and standalone timeline.html.
              </div>
            ) : (
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#1E222A] bg-[#0B0D10] px-3 py-2">
                  <span className="text-zinc-200">Bundle: {forensicsMeta.bundle_id}</span>
                  <span className="text-[#6FB38E]">
                    {forensicsMeta.entry_count} entries · {(forensicsMeta.total_bytes / 1024).toFixed(1)} KB ·{' '}
                    {forensicsMeta.r5_sanitized ? 'R5 SANITIZED' : 'UNSANITIZED'}
                  </span>
                </div>
                <div className="rounded border border-[#1E222A] bg-[#0B0D10] px-3 py-1.5 text-[9.5px] text-zinc-400">
                  SIGNATURE.sha256: <span className="text-zinc-200">{forensicsMeta.signature_sha256}</span>
                </div>
                <div className="max-h-36 overflow-auto rounded border border-[#1E222A] bg-[#0B0D10] p-2 space-y-1">
                  {forensicsMeta.entries.map((entry) => (
                    <div key={entry.path} className="flex items-center justify-between gap-2 text-[9.5px]">
                      <span className="text-zinc-300">{entry.path}</span>
                      <span className="text-zinc-500 tabular-nums">
                        {entry.sha256.slice(0, 14)}… ({entry.size_bytes} B)
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </section>
      </div>

      {/* EDR-Telemetry.com 59-Category Scorecard (F23) */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
          <div className="flex items-center gap-2">
            <Sliders className="h-4 w-4 text-[#6FB38E]" />
            <div>
              <h2 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                Windows EDR-Telemetry.com Live Scorecard (F23)
              </h2>
              <p className="font-mono text-[9.5px] text-zinc-500">
                DYNAMIC SENSOR COVERAGE AUDIT VS SYSMON, WAZUH &amp; OSQUERY BASELINES
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 font-mono text-[10px]">
            {edrTelemetry && (
              <span className="rounded border border-[#24382E] bg-[#141A17] px-2 py-0.5 font-semibold text-[#6FB38E] tabular-nums">
                WEIGHTED SCORE: {edrTelemetry.weighted_score_pct.toFixed(1)}% ({edrTelemetry.yes_count} YES ·{' '}
                {edrTelemetry.partial_count} PARTIAL · {edrTelemetry.no_count} NO)
              </span>
            )}
            {onRefreshEdrTelemetry && (
              <button
                type="button"
                disabled={loadingEdrTelemetry}
                onClick={onRefreshEdrTelemetry}
                className="rounded border border-[#2B303A] bg-[#181C23] px-2.5 py-1 text-[9.5px] text-zinc-300 hover:bg-[#222731] disabled:opacity-50 cursor-pointer"
              >
                {loadingEdrTelemetry ? 'AUDITING…' : 'REFRESH MATRIX'}
              </button>
            )}
          </div>
        </div>

        <div className="space-y-3 p-3.5 font-mono text-[10px]">
          {edrTelemetry && edrTelemetry.comparison_baseline.length > 0 && (
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <div className="rounded border border-[#24382E] bg-[#141A17] p-2">
                <div className="text-[9px] text-[#6FB38E]">TRACEBOX v2.0 (LIVE)</div>
                <div className="text-[15px] font-bold text-zinc-100 tabular-nums">
                  {edrTelemetry.weighted_score_pct.toFixed(1)}%
                </div>
              </div>
              {edrTelemetry.comparison_baseline.map((b) => (
                <div key={b.name} className="rounded border border-[#1E222A] bg-[#0B0D10] p-2">
                  <div className="text-[9px] text-zinc-500">{b.name.toUpperCase()}</div>
                  <div className="text-[15px] font-semibold text-zinc-300 tabular-nums">
                    {b.weighted_score_pct.toFixed(1)}%
                  </div>
                </div>
              ))}
            </div>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1">
              {[
                'ALL',
                ...Array.from(
                  new Set(
                    (edrTelemetry?.entries ?? [])
                      .map((e) => e.category.trim())
                      .filter((c) => c.length > 0),
                  ),
                ),
              ].map((cat) => (
                <button
                  key={cat}
                  type="button"
                  onClick={() => setTelemetryCategoryFilter(cat)}
                  className={`rounded border px-2 py-0.5 text-[9.5px] cursor-pointer ${
                    telemetryCategoryFilter === cat
                      ? 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                      : 'border-[#272C35] bg-[#14171D] text-zinc-400 hover:text-zinc-200'
                  }`}
                >
                  {cat}
                </button>
              ))}
            </div>
            <input
              type="text"
              value={telemetrySearch}
              onChange={(e) => setTelemetrySearch(e.target.value)}
              placeholder="Filter subcategory or sensor…"
              className="w-56 rounded border border-[#272C35] bg-[#0A0B0D] px-2.5 py-1 text-[10.5px] text-zinc-200 placeholder:text-zinc-600 focus:border-zinc-500 focus:outline-none"
            />
          </div>

          <div className="max-h-72 overflow-auto rounded border border-[#1E222A] bg-[#0B0D10]">
            <table className="w-full text-left text-[10px]">
              <thead className="sticky top-0 border-b border-[#1E222A] bg-[#111317] text-[9px] text-zinc-500 uppercase">
                <tr>
                  <th className="px-3 py-1.5">CATEGORY</th>
                  <th className="px-3 py-1.5">SUBCATEGORY</th>
                  <th className="px-3 py-1.5">SENSOR</th>
                  <th className="px-3 py-1.5 text-right">STATUS</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#181B22]">
                {(edrTelemetry?.entries ?? [])
                  .filter((e) => {
                    if (
                      telemetryCategoryFilter !== 'ALL' &&
                      e.category !== telemetryCategoryFilter
                    ) {
                      return false
                    }
                    const q = telemetrySearch.trim().toLowerCase()
                    if (!q) return true
                    return `${e.category} ${e.subcategory} ${e.source_sensor} ${e.detail}`
                      .toLowerCase()
                      .includes(q)
                  })
                  .map((e) => (
                    <tr key={e.id} className="hover:bg-[#13161B]">
                      <td className="px-3 py-1 text-zinc-400">{e.category}</td>
                      <td className="px-3 py-1 text-zinc-200" title={e.detail}>
                        {e.subcategory}
                      </td>
                      <td className="px-3 py-1 text-zinc-400">{e.source_sensor}</td>
                      <td className="px-3 py-1 text-right">
                        <span
                          className={`rounded border px-1.5 py-0.2 text-[9px] font-semibold ${
                            e.status === 'Yes'
                              ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                              : e.status === 'No'
                                ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                                : 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                          }`}
                        >
                          {e.status}
                        </span>
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>
  )
}

function AlertToggleCard({
  label,
  description,
  checked,
  onToggle,
}: {
  label: string
  description: string
  checked: boolean
  onToggle: () => void
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      onClick={onToggle}
      className={`flex items-start justify-between gap-3 rounded border p-3 text-left transition-colors cursor-pointer ${
        checked
          ? 'border-[#24382E] bg-[#121815]'
          : 'border-[#22262E] bg-[#0C0E12] hover:border-[#2F3540]'
      }`}
    >
      <div className="min-w-0 space-y-0.5">
        <div className="flex items-center gap-1.5 font-mono text-[11px] font-semibold text-zinc-100">
          <span
            className={`h-1.5 w-1.5 shrink-0 rounded-full ${
              checked ? 'bg-[#4A9670]' : 'bg-zinc-600'
            }`}
          />
          <span>{label}</span>
        </div>
        <p className="text-[11px] leading-snug text-zinc-500">{description}</p>
      </div>
      <span
        className={`mt-0.5 shrink-0 rounded border px-1.5 py-0.5 font-mono text-[9px] font-semibold ${
          checked
            ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
            : 'border-[#272C35] bg-[#14171D] text-zinc-500'
        }`}
      >
        {checked ? 'ON' : 'OFF'}
      </span>
    </button>
  )
}

function CompiledCodeBox({
  title,
  icon,
  code,
  copied,
  onCopy,
}: {
  title: string
  icon: React.ReactNode
  code: string
  copied: boolean
  onCopy: () => void
}) {
  return (
    <div className="flex flex-col bg-[#090A0C]">
      <div className="flex items-center justify-between border-b border-[#1E222A] bg-[#111317] px-3.5 py-2">
        <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold text-zinc-300">
          {icon}
          <span>{title}</span>
        </div>
        <button
          type="button"
          onClick={onCopy}
          className="flex items-center gap-1 rounded border border-[#272C35] bg-[#14171D] px-2 py-0.5 font-mono text-[9.5px] text-zinc-300 hover:text-white cursor-pointer"
        >
          {copied ? (
            <>
              <Check className="h-3 w-3 text-[#6FB38E]" />
              <span className="text-[#6FB38E]">COPIED</span>
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" />
              <span>COPY</span>
            </>
          )}
        </button>
      </div>
      <pre className="max-h-[260px] flex-1 overflow-auto p-3.5 font-mono text-[10.5px] leading-relaxed text-zinc-300">
        {code}
      </pre>
    </div>
  )
}

function renderPolicyMatchPills(policy: RuntimePolicy) {
  const m = policy.match || {}
  const pills: Array<{ label: string; critical?: boolean }> = []

  const procList = [
    ...(Array.isArray(m.process_names) ? m.process_names : []),
    ...(Array.isArray(m.blocked_processes) ? m.blocked_processes : []),
  ]
  if (procList.length > 0) {
    pills.push({ label: `PROCS: ${Array.from(new Set(procList)).join(', ')}`, critical: true })
  }
  if (Array.isArray(m.cmdline_contains) && m.cmdline_contains.length > 0) {
    pills.push({ label: `CMDLINE: ${m.cmdline_contains.join(', ')}`, critical: true })
  }
  if (Array.isArray(m.watched_paths) && m.watched_paths.length > 0) {
    pills.push({ label: `PATHS: ${m.watched_paths.join(', ')}`, critical: true })
  }
  if (m.max_disk_read_mbps != null) {
    pills.push({ label: `DISK READ >${m.max_disk_read_mbps} MB/s` })
  }
  if (m.max_dns_entropy != null) {
    pills.push({ label: `DNS ENTROPY >=${m.max_dns_entropy}` })
  }
  if (Array.isArray(m.exposed_ports) && m.exposed_ports.length > 0) {
    pills.push({ label: `PORTS: ${m.exposed_ports.join(', ')}` })
  }
  if (m.script_external_socket) {
    pills.push({ label: 'SCRIPT EXT SOCKET' })
  }
  if (Array.isArray(m.remote_ips) && m.remote_ips.length > 0) {
    pills.push({ label: `IPS: ${m.remote_ips.join(', ')}`, critical: true })
  }

  return pills.map((p, idx) => (
    <span
      key={idx}
      className={`rounded border px-1.5 py-0.5 ${
        p.critical
          ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
          : 'border-[#272C35] bg-[#15181E] text-zinc-300'
      }`}
    >
      {p.label}
    </span>
  ))
}
