import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { AlertCircle, CheckCircle2, Info, X } from 'lucide-react'
import {
  traceboxApi,
  desktopApi,
  getWebSocketUrls,
  mullvadApi,
  normalizeDetection,
  normalizeFrontierStatus,
  normalizeKernelPosture,
  normalizeMetrics,
  normalizeTimeseriesPoint,
} from './api'
import { AiSocEnterpriseTab } from './components/AiSocEnterpriseTab'
import { CanaryAndLogsTab } from './components/CanaryAndLogsTab'
import { DossierDrawer } from './components/DossierDrawer'
import { LiveDetectionsPanel } from './components/LiveDetectionsPanel'
import { LiveMetricsCharts } from './components/LiveMetricsCharts'
import { LiveTopologyGraph } from './components/LiveTopologyGraph'
import { MullvadVpnTab } from './components/MullvadVpnTab'
import { NetworkLanTab } from './components/NetworkLanTab'
import { RuntimeEdrTab } from './components/RuntimeEdrTab'
import { ThreatHuntTab } from './components/ThreatHuntTab'
import { TopTelemetryBar } from './components/TopTelemetryBar'
import type {
  ActiveTab,
  AiStatusResponse,
  AlertingConfig,
  AlertingConfigUpdate,
  AlertTestResult,
  AllowlistConfig,
  AllowlistMutationRequest,
  AntiEvasionOverview,
  AtomicBenchReport,
  AuditEntry,
  AuditVerifyResult,
  BacktestReport,
  BacktestRequest,
  ByovdStatusResponse,
  CredentialVaultConfigUpdate,
  CredentialVaultStatus,
  DeceptionStatus,
  DesktopStatus,
  EdrTelemetryScorecard,
  EnforceWdacResponse,
  EtwSpineStatus,
  FirewallRuleResult,
  ForensicExportMeta,
  FrontierStatus,
  HostInfo,
  KernelPosture,
  LiveDetection,
  LiveMetrics,
  LiveNetworkResponse,
  LiveProcess,
  MemoryOverview,
  MemoryScanResult,
  MullvadDnsUpdate,
  MullvadLocationRequest,
  MullvadRelayListResponse,
  MullvadSettingsUpdate,
  MullvadSplitTunnelRequest,
  MullvadStatus,
  MullvadThreatDefenseUpdate,
  PersistenceResponse,
  PolicyCompileResult,
  ProbeResult,
  ProcessIntegrityVerdict,
  Profile99Status,
  ProvenanceGraphResponse,
  RealDossier,
  RuntimePolicy,
  SecuritySaclEvent,
  SensorStatusSnapshot,
  GpuBenchmarkResult,
  GpuComputeStatus,
  SigmaStatus,
  SplitProxyStatus,
  SplitProxyUpdateRequest,
  SubjectType,
  SurveillanceStatus,
  SysmonEvent,
  ThreatHuntSubView,
  TimeseriesPoint,
  TopologyGraph,
  WfpStatusSnapshot,
  WindowsEventLog,
  WireDpiSnapshot,
  WireStatusV2,
  WsEnvelope,
  YaraXScanResult,
  YaraXStatus,
} from './types'
import { deriveAllowlistTargetFromDetection } from './utils'

const INITIAL_HOST: HostInfo = {
  hostname: 'LOCAL-HOST',
  os: 'Windows 11',
  local_ip: '127.0.0.1',
  subnet: '192.168.0.0/16',
  tailscale_ip: null,
  asn: null,
  city: null,
  is_admin: false,
  netpulse_connected: false,
  netpulse_capture_mode: null,
}

const INITIAL_METRICS: LiveMetrics = {
  net_tx_bps: 0,
  net_rx_bps: 0,
  disk_read_bps: 0,
  disk_write_bps: 0,
  total_processes: 0,
  networked_processes: 0,
  active_sockets: 0,
  external_endpoints_live: 0,
  external_endpoints_vault: 0,
  lan_devices: 0,
  dns_cache_count: 0,
  dns_high_entropy_count: 0,
  exposed_ports_count: 0,
  canary_files_armed: 4,
  canary_trips: 0,
  active_detections: 0,
  enforced_actions: 0,
  avg_enforcer_ms: 0.4,
  audit_chain_valid: true,
  audit_chain_length: 0,
}

const INITIAL_KERNEL_POSTURE: KernelPosture = {
  sysmon_active: false,
  sysmon_events_count: 0,
  sacl_4663_active: false,
  sec_tail_active: false,
  netpulse_raw_packet: false,
  crowdsec_active: false,
  crowdsec_bouncer_active: false,
  rdp_hardened: false,
  alerting_configured: false,
  unsigned_process_count: 0,
}

const INITIAL_FRONTIER_STATUS: FrontierStatus = {
  yarax_rules: 0,
  yarax_matches: 0,
  sigma_rules: 0,
  sigma_hits: 0,
  memory_rwx_alerts: 0,
  provenance_tainted_chains: 0,
  persistence_entries: 0,
  persistence_drift: 0,
  hardening_score_pct: 0,
}

interface ToastMessage {
  id: string
  tone: 'nominal' | 'warn' | 'critical' | 'neutral'
  title: string
  detail?: string
}

export function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('command')
  const [host, setHost] = useState<HostInfo>(INITIAL_HOST)
  const [metrics, setMetrics] = useState<LiveMetrics>(INITIAL_METRICS)
  const [kernelPosture, setKernelPosture] = useState<KernelPosture>(INITIAL_KERNEL_POSTURE)
  const [frontierStatus, setFrontierStatus] = useState<FrontierStatus>(INITIAL_FRONTIER_STATUS)
  const [timeseries, setTimeseries] = useState<TimeseriesPoint[]>([])

  // v3.0 Threat Hunt & Frontier Workspace State
  const [threatHuntSubView, setThreatHuntSubView] = useState<ThreatHuntSubView>('provenance')
  const [provenance, setProvenance] = useState<ProvenanceGraphResponse | null>(null)
  const [loadingProvenance, setLoadingProvenance] = useState(false)
  const [memoryOverview, setMemoryOverview] = useState<MemoryOverview | null>(null)
  const [loadingMemory, setLoadingMemory] = useState(false)
  const [scanningMemPid, setScanningMemPid] = useState<number | null>(null)
  const [lastMemScan, setLastMemScan] = useState<MemoryScanResult | null>(null)
  const [yaraxStatus, setYaraXStatus] = useState<YaraXStatus | null>(null)
  const [loadingYaraX, setLoadingYaraX] = useState(false)
  const [runningYaraX, setRunningYaraX] = useState(false)
  const [lastYaraXScan, setLastYaraXScan] = useState<YaraXScanResult | null>(null)
  const [sigmaStatus, setSigmaStatus] = useState<SigmaStatus | null>(null)
  const [loadingSigma, setLoadingSigma] = useState(false)
  const [togglingSigmaId, setTogglingSigmaId] = useState<string | null>(null)
  const [addingSigma, setAddingSigma] = useState(false)
  const [persistence, setPersistence] = useState<PersistenceResponse | null>(null)
  const [loadingPersistence, setLoadingPersistence] = useState(false)
  const [rescanningPersistence, setRescanningPersistence] = useState(false)
  const [lockingBaseline, setLockingBaseline] = useState(false)

  const [topology, setTopology] = useState<TopologyGraph | null>(null)
  const [loadingTopology, setLoadingTopology] = useState(false)

  const [detections, setDetections] = useState<LiveDetection[]>([])
  const [runningProbe, setRunningProbe] = useState<'canary' | 'exec' | null>(null)
  const [lastProbeResult, setLastProbeResult] = useState<{
    kind: 'canary' | 'exec'
    result: ProbeResult
    ts: string
  } | null>(null)

  const [processes, setProcesses] = useState<LiveProcess[]>([])
  const [processTotal, setProcessTotal] = useState(0)
  const [loadingProcesses, setLoadingProcesses] = useState(false)
  const [busyPid, setBusyPid] = useState<number | null>(null)

  const [networkData, setNetworkData] = useState<LiveNetworkResponse | null>(null)
  const [loadingNetwork, setLoadingNetwork] = useState(false)
  const [firewallResult, setFirewallResult] = useState<FirewallRuleResult | null>(null)

  const [deception, setDeception] = useState<DeceptionStatus | null>(null)
  const [addingDir, setAddingDir] = useState(false)
  const [eventLogs, setEventLogs] = useState<WindowsEventLog[]>([])
  const [loadingLogs, setLoadingLogs] = useState(false)
  const [logSource, setLogSource] = useState('all')

  const [sysmonEvents, setSysmonEvents] = useState<SysmonEvent[]>([])
  const [sysmonActive, setSysmonActive] = useState(false)
  const [loadingSysmon, setLoadingSysmon] = useState(false)
  const [sysmonFilter, setSysmonFilter] = useState('all')

  const [saclEvents, setSaclEvents] = useState<SecuritySaclEvent[]>([])
  const [saclActive, setSaclActive] = useState(false)
  const [loadingSacl, setLoadingSacl] = useState(false)

  const [alertingConfig, setAlertingConfig] = useState<AlertingConfig | null>(null)
  const [savingAlerting, setSavingAlerting] = useState(false)
  const [testingAlerting, setTestingAlerting] = useState(false)
  const [lastAlertTest, setLastAlertTest] = useState<AlertTestResult | null>(null)

  const [activeDossier, setActiveDossier] = useState<RealDossier | null>(null)
  const [investigating, setInvestigating] = useState(false)
  const [dossierError, setDossierError] = useState<string | null>(null)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [drawerSubjectLabel, setDrawerSubjectLabel] = useState('')

  const [policies, setPolicies] = useState<RuntimePolicy[]>([])
  const [compilingPolicy, setCompilingPolicy] = useState(false)
  const [togglingPolicyId, setTogglingPolicyId] = useState<string | null>(null)
  const [lastCompiled, setLastCompiled] = useState<PolicyCompileResult | null>(null)
  const [compileError, setCompileError] = useState<string | null>(null)

  const [auditResult, setAuditResult] = useState<AuditVerifyResult | null>(null)
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([])
  const [verifyingAudit, setVerifyingAudit] = useState(false)

  // v4.0 Native Rust Mullvad VPN & Desktop Tray State
  const [mullvadStatus, setMullvadStatus] = useState<MullvadStatus | null>(null)
  const [loadingMullvad, setLoadingMullvad] = useState(false)
  const [mullvadError, setMullvadError] = useState<string | null>(null)
  const [mullvadBusyAction, setMullvadBusyAction] = useState<string | null>(null)
  const [mullvadRelays, setMullvadRelays] = useState<MullvadRelayListResponse | null>(null)
  const [loadingRelays, setLoadingRelays] = useState(false)
  const [desktopStatus, setDesktopStatus] = useState<DesktopStatus | null>(null)
  const [desktopBusyAction, setDesktopBusyAction] = useState<string | null>(null)

  // v1.0: Credential-Vault Guard, Smart Allowlist, Native Win11 Toast & Wire DPI
  const [credentialGuard, setCredentialGuard] = useState<CredentialVaultStatus | null>(null)
  const [updatingCredentialGuard, setUpdatingCredentialGuard] = useState(false)
  const [allowlist, setAllowlist] = useState<AllowlistConfig | null>(null)
  const [mutatingAllowlist, setMutatingAllowlist] = useState(false)
  const [togglingToast, setTogglingToast] = useState(false)
  const [testingToast, setTestingToast] = useState(false)
  const [allowlistingId, setAllowlistingId] = useState<string | null>(null)
  const [wireDpi, setWireDpi] = useState<WireDpiSnapshot | null>(null)
  const [loadingWireDpi, setLoadingWireDpi] = useState(false)
  const [focusWireDpiTick, setFocusWireDpiTick] = useState(0)

  // v2.0 Wave 1–4 State
  const [wfpStatus, setWfpStatus] = useState<WfpStatusSnapshot | null>(null)
  const [etwStatus, setEtwStatus] = useState<EtwSpineStatus | null>(null)
  const [processIntegrity, setProcessIntegrity] = useState<ProcessIntegrityVerdict[]>([])
  const [loadingIntegrity, setLoadingIntegrity] = useState(false)
  const [profile99, setProfile99] = useState<Profile99Status | null>(null)
  const [armingProfile99, setArmingProfile99] = useState(false)
  const [wireStatusV2, setWireStatusV2] = useState<WireStatusV2 | null>(null)
  const [antiEvasion, setAntiEvasion] = useState<AntiEvasionOverview | null>(null)
  const [byovdStatus, setByovdStatus] = useState<ByovdStatusResponse | null>(null)
  const [enforcingWdac, setEnforcingWdac] = useState(false)
  const [wdacResult, setWdacResult] = useState<EnforceWdacResponse | null>(null)
  const [surveillanceStatus, setSurveillanceStatus] = useState<SurveillanceStatus | null>(null)
  const [aiStatus, setAiStatus] = useState<AiStatusResponse | null>(null)
  const [probingLlm, setProbingLlm] = useState(false)
  const [backtestReport, setBacktestReport] = useState<BacktestReport | null>(null)
  const [runningBacktest, setRunningBacktest] = useState(false)
  const [splitProxy, setSplitProxy] = useState<SplitProxyStatus | null>(null)
  const [updatingSplitProxy, setUpdatingSplitProxy] = useState(false)
  const [splitProxyPac, setSplitProxyPac] = useState<string | null>(null)
  const [sensorStatus, setSensorStatus] = useState<SensorStatusSnapshot | null>(null)
  const [atomicBench, setAtomicBench] = useState<AtomicBenchReport | null>(null)
  const [runningBench, setRunningBench] = useState(false)
  const [forensicsMeta, setForensicsMeta] = useState<ForensicExportMeta | null>(null)
  const [exportingForensics, setExportingForensics] = useState(false)
  const [edrTelemetry, setEdrTelemetry] = useState<EdrTelemetryScorecard | null>(null)
  const [loadingEdrTelemetry, setLoadingEdrTelemetry] = useState(false)
  const [gpuStatus, setGpuStatus] = useState<GpuComputeStatus | null>(null)
  const [gpuBenchmark, setGpuBenchmark] = useState<GpuBenchmarkResult | null>(null)
  const [runningGpuBench, setRunningGpuBench] = useState(false)

  const [wsStatus, setWsStatus] = useState<'connected' | 'connecting' | 'disconnected'>('connecting')
  const [engineOffline, setEngineOffline] = useState(false)
  const [toasts, setToasts] = useState<ToastMessage[]>([])

  const activeTabRef = useRef<ActiveTab>(activeTab)
  activeTabRef.current = activeTab

  const pushToast = useCallback(
    (tone: ToastMessage['tone'], title: string, detail?: string) => {
      const id = `${Date.now()}_${Math.random().toString(36).slice(2, 6)}`
      setToasts((prev) => [...prev.slice(-3), { id, tone, title, detail }])
      setTimeout(() => {
        setToasts((prev) => prev.filter((t) => t.id !== id))
      }, 5000)
    },
    [],
  )

  const refreshOverview = useCallback(async () => {
    try {
      const ov = await traceboxApi.getOverview()
      setHost(ov.host)
      setMetrics(ov.metrics)
      setKernelPosture(ov.kernel_posture)
      setFrontierStatus(ov.frontier_status)
      if (ov.timeseries.length > 0) {
        setTimeseries(ov.timeseries.slice(-60))
      }
      setEngineOffline(false)
    } catch {
      setEngineOffline(true)
    }
  }, [])

  const refreshTopology = useCallback(async () => {
    setLoadingTopology(true)
    try {
      const g = await traceboxApi.getTopology()
      setTopology(g)
    } catch {
      // keep existing graph cleanly
    } finally {
      setLoadingTopology(false)
    }
  }, [])

  const refreshDetections = useCallback(async () => {
    try {
      const list = await traceboxApi.getDetections(100)
      setDetections(list)
    } catch {
      // ignore transient error
    }
  }, [])

  const refreshProcesses = useCallback(async () => {
    setLoadingProcesses(true)
    try {
      const res = await traceboxApi.getProcesses()
      setProcesses(res.processes)
      setProcessTotal(res.total)
    } catch {
      // ignore
    } finally {
      setLoadingProcesses(false)
    }
  }, [])

  const refreshNetwork = useCallback(async () => {
    setLoadingNetwork(true)
    try {
      const data = await traceboxApi.getNetwork()
      setNetworkData(data)
    } catch {
      // ignore
    } finally {
      setLoadingNetwork(false)
    }
  }, [])

  const refreshDeception = useCallback(async () => {
    try {
      const status = await traceboxApi.getDeception()
      setDeception(status)
    } catch {
      // ignore
    }
  }, [])

  const refreshEventLogs = useCallback(
    async (srcOverride?: string) => {
      setLoadingLogs(true)
      try {
        const logs = await traceboxApi.getEventLogs(srcOverride ?? logSource, 100)
        setEventLogs(logs)
      } catch {
        // ignore
      } finally {
        setLoadingLogs(false)
      }
    },
    [logSource],
  )

  const refreshSysmon = useCallback(
    async (eventIdOverride?: string) => {
      setLoadingSysmon(true)
      try {
        const res = await traceboxApi.getSysmonEvents(eventIdOverride ?? sysmonFilter, 80)
        setSysmonEvents(res.events)
        setSysmonActive(res.active)
      } catch {
        // ignore
      } finally {
        setLoadingSysmon(false)
      }
    },
    [sysmonFilter],
  )

  const refreshSacl = useCallback(async () => {
    setLoadingSacl(true)
    try {
      const res = await traceboxApi.getSecuritySaclEvents(60)
      setSaclEvents(res.events)
      setSaclActive(res.active)
    } catch {
      // ignore
    } finally {
      setLoadingSacl(false)
    }
  }, [])

  const refreshAlertingConfig = useCallback(async () => {
    try {
      const cfg = await traceboxApi.getAlertingConfig()
      setAlertingConfig(cfg)
    } catch {
      // ignore
    }
  }, [])

  const refreshPolicies = useCallback(async () => {
    try {
      const list = await traceboxApi.getPolicies()
      setPolicies(list)
    } catch {
      // ignore
    }
  }, [])

  // v3.0 Frontier Engine Loaders
  const refreshProvenance = useCallback(async () => {
    setLoadingProvenance(true)
    try {
      const g = await traceboxApi.getProvenanceGraph(8)
      setProvenance(g)
    } catch {
      // ignore if engine upgrading
    } finally {
      setLoadingProvenance(false)
    }
  }, [])

  const refreshMemory = useCallback(async () => {
    setLoadingMemory(true)
    try {
      const ov = await traceboxApi.getMemoryOverview()
      setMemoryOverview(ov)
    } catch {
      // ignore
    } finally {
      setLoadingMemory(false)
    }
  }, [])

  const refreshYaraX = useCallback(async () => {
    setLoadingYaraX(true)
    try {
      const st = await traceboxApi.getYaraXStatus()
      setYaraXStatus(st)
    } catch {
      // ignore
    } finally {
      setLoadingYaraX(false)
    }
  }, [])

  const refreshSigma = useCallback(async () => {
    setLoadingSigma(true)
    try {
      const st = await traceboxApi.getSigmaStatus()
      setSigmaStatus(st)
    } catch {
      // ignore
    } finally {
      setLoadingSigma(false)
    }
  }, [])

  const refreshPersistence = useCallback(async () => {
    setLoadingPersistence(true)
    try {
      const p = await traceboxApi.getPersistence()
      setPersistence(p)
    } catch {
      // ignore
    } finally {
      setLoadingPersistence(false)
    }
  }, [])

  const handleVerifyAudit = useCallback(async () => {
    setVerifyingAudit(true)
    try {
      const [verifyRes, entriesRes] = await Promise.all([
        traceboxApi.verifyAuditChain(),
        traceboxApi.getAuditEntries(20),
      ])
      setAuditResult(verifyRes)
      setAuditEntries(entriesRes)
    } catch {
      // ignore
    } finally {
      setVerifyingAudit(false)
    }
  }, [])

  // v4.0 Native Rust Mullvad & Desktop Tray Loaders
  const refreshMullvadStatus = useCallback(async (silent = true) => {
    if (!silent) setLoadingMullvad(true)
    try {
      const st = await mullvadApi.getStatus()
      setMullvadStatus(st)
      setMullvadError(null)
    } catch (err) {
      if (!silent) {
        setMullvadError(
          err instanceof Error
            ? err.message
            : 'Native Rust Mullvad API unavailable (start tracebox.exe on 127.0.0.1:5178)',
        )
      }
    } finally {
      if (!silent) setLoadingMullvad(false)
    }
  }, [])

  const refreshMullvadRelays = useCallback(async (forceRefresh = false) => {
    setLoadingRelays(true)
    try {
      const data = await mullvadApi.getRelays(forceRefresh)
      setMullvadRelays(data)
    } catch {
      // keep existing relay cache cleanly
    } finally {
      setLoadingRelays(false)
    }
  }, [])

  const refreshDesktopStatus = useCallback(async () => {
    try {
      const st = await desktopApi.getStatus()
      setDesktopStatus(st)
    } catch {
      // desktopApi.getStatus already handles dev fallback cleanly
    }
  }, [])

  // v1.0 Loaders (Credential Guard, Smart Allowlist, Native Wire DPI)
  const refreshCredentialGuard = useCallback(async () => {
    try {
      const st = await traceboxApi.getCredentialGuard()
      setCredentialGuard(st)
    } catch {
      // ignore if endpoint unavailable during startup
    }
  }, [])

  const refreshAllowlist = useCallback(async () => {
    try {
      const cfg = await traceboxApi.getAllowlist()
      setAllowlist(cfg)
    } catch {
      // ignore if endpoint unavailable during startup
    }
  }, [])

  const refreshWireDpi = useCallback(async (silent = true) => {
    if (!silent) setLoadingWireDpi(true)
    try {
      const snap = await traceboxApi.getWireDpi()
      setWireDpi(snap)
    } catch {
      // ignore if endpoint unavailable during startup
    } finally {
      if (!silent) setLoadingWireDpi(false)
    }
  }, [])

  // v2.0 Wave 1–4 Loaders
  const refreshWfpStatus = useCallback(async () => {
    try {
      const st = await traceboxApi.getWfpStatus()
      setWfpStatus(st)
    } catch {
      // ignore
    }
  }, [])

  const refreshEtwStatus = useCallback(async () => {
    try {
      const st = await traceboxApi.getEtwStatus()
      setEtwStatus(st)
    } catch {
      // ignore
    }
  }, [])

  const refreshProcessIntegrity = useCallback(async () => {
    setLoadingIntegrity(true)
    try {
      const list = await traceboxApi.getProcessIntegrity()
      setProcessIntegrity(list)
    } catch {
      // ignore
    } finally {
      setLoadingIntegrity(false)
    }
  }, [])

  const refreshProfile99 = useCallback(async () => {
    try {
      const st = await traceboxApi.getProfile99Status()
      setProfile99(st)
    } catch {
      // ignore
    }
  }, [])

  const refreshWireStatusV2 = useCallback(async () => {
    try {
      const st = await traceboxApi.getWireStatusV2()
      setWireStatusV2(st)
    } catch {
      // ignore
    }
  }, [])

  const refreshAntiEvasion = useCallback(async () => {
    try {
      const ov = await traceboxApi.getAntiEvasionOverview()
      setAntiEvasion(ov)
    } catch {
      // ignore
    }
  }, [])

  const refreshByovdStatus = useCallback(async () => {
    try {
      const st = await traceboxApi.getByovdStatus()
      setByovdStatus(st)
    } catch {
      // ignore
    }
  }, [])

  const refreshSurveillanceStatus = useCallback(async () => {
    try {
      const st = await traceboxApi.getSurveillanceStatus()
      setSurveillanceStatus(st)
    } catch {
      // ignore
    }
  }, [])

  const refreshAiStatus = useCallback(async (probeLlm = false) => {
    if (probeLlm) setProbingLlm(true)
    try {
      const st = await traceboxApi.getAiStatus(probeLlm)
      setAiStatus(st)
    } catch {
      // ignore
    } finally {
      if (probeLlm) setProbingLlm(false)
    }
  }, [])

  const refreshSplitProxy = useCallback(async () => {
    try {
      const st = await mullvadApi.getSplitProxy()
      setSplitProxy(st)
    } catch {
      // ignore
    }
  }, [])

  const refreshSensorStatus = useCallback(async () => {
    try {
      const st = await traceboxApi.getSensorStatus()
      setSensorStatus(st)
    } catch {
      // ignore
    }
  }, [])

  const refreshGpuStatus = useCallback(async () => {
    try {
      const st = await traceboxApi.getGpuStatus()
      setGpuStatus(st)
    } catch {
      // ignore
    }
  }, [])

  const handleToggleGpu = useCallback(
    async (enabled: boolean) => {
      try {
        const st = await traceboxApi.toggleGpuCompute(enabled)
        setGpuStatus(st)
        pushToast(
          'nominal',
          enabled ? 'GPU Compute Offload Enabled' : 'GPU Compute Offload Paused',
          `${st.adapter_name} (${st.backend})`,
        )
      } catch (err) {
        pushToast('critical', 'GPU Toggle Failed', err instanceof Error ? err.message : String(err))
      }
    },
    [pushToast],
  )

  const handleRunGpuBenchmark = useCallback(async () => {
    setRunningGpuBench(true)
    try {
      const res = await traceboxApi.runGpuBenchmark(8)
      setGpuBenchmark(res)
      void refreshGpuStatus()
      pushToast(
        'nominal',
        `GPU Benchmark Complete (${res.speedup_ratio.toFixed(1)}x vs CPU)`,
        `${res.adapter_name}: ${res.payload_mb} MiB in ${res.gpu_elapsed_ms.toFixed(2)} ms (${res.gpu_throughput_gbps.toFixed(2)} GB/s)`,
      )
    } catch (err) {
      pushToast('critical', 'GPU Benchmark Failed', err instanceof Error ? err.message : String(err))
    } finally {
      setRunningGpuBench(false)
    }
  }, [pushToast, refreshGpuStatus])

  const refreshEdrTelemetry = useCallback(async () => {
    setLoadingEdrTelemetry(true)
    try {
      const st = await traceboxApi.getEdrTelemetryMatrix()
      setEdrTelemetry(st)
    } catch {
      // ignore
    } finally {
      setLoadingEdrTelemetry(false)
    }
  }, [])

  // Initial Data Load
  useEffect(() => {
    void Promise.allSettled([
      refreshOverview(),
      refreshTopology(),
      refreshDetections(),
      refreshPolicies(),
      refreshNetwork(),
      refreshDeception(),
      refreshSysmon(),
      refreshSacl(),
      refreshAlertingConfig(),
      handleVerifyAudit(),
      refreshProvenance(),
      refreshSigma(),
      refreshMullvadStatus(true),
      refreshDesktopStatus(),
      refreshCredentialGuard(),
      refreshAllowlist(),
      refreshWireDpi(true),
      refreshWfpStatus(),
      refreshEtwStatus(),
      refreshSensorStatus(),
      refreshGpuStatus(),
      refreshByovdStatus(),
      refreshSurveillanceStatus(),
    ])
  }, [
    refreshOverview,
    refreshTopology,
    refreshDetections,
    refreshPolicies,
    refreshNetwork,
    refreshDeception,
    refreshSysmon,
    refreshSacl,
    refreshAlertingConfig,
    handleVerifyAudit,
    refreshProvenance,
    refreshSigma,
    refreshMullvadStatus,
    refreshDesktopStatus,
    refreshCredentialGuard,
    refreshAllowlist,
    refreshWireDpi,
    refreshWfpStatus,
    refreshEtwStatus,
    refreshSensorStatus,
    refreshGpuStatus,
    refreshByovdStatus,
    refreshSurveillanceStatus,
  ])

  // Poll Mullvad VPN status every 5s
  useEffect(() => {
    const timer = window.setInterval(() => {
      void refreshMullvadStatus(true)
    }, 5000)
    return () => window.clearInterval(timer)
  }, [refreshMullvadStatus])

  // Poll v1.0 Credential Guard & Native Wire DPI every 6s
  useEffect(() => {
    const timer = window.setInterval(() => {
      void refreshCredentialGuard()
      void refreshWireDpi(true)
    }, 6000)
    return () => window.clearInterval(timer)
  }, [refreshCredentialGuard, refreshWireDpi])

  // Poll v6.0 Smart Allowlist every 10s
  useEffect(() => {
    const timer = window.setInterval(() => {
      void refreshAllowlist()
    }, 10000)
    return () => window.clearInterval(timer)
  }, [refreshAllowlist])

  // Poll Native Rust Desktop Daemon & Supervisor status every 10s
  useEffect(() => {
    const timer = window.setInterval(() => {
      void refreshDesktopStatus()
    }, 10000)
    return () => window.clearInterval(timer)
  }, [refreshDesktopStatus])

  // Keep kernel defense posture & overview refreshed gently every 15s
  useEffect(() => {
    const timer = window.setInterval(() => {
      void refreshOverview()
    }, 15000)
    return () => window.clearInterval(timer)
  }, [refreshOverview])

  // Load workspace-specific live datasets when switching tabs
  useEffect(() => {
    if (activeTab === 'edr') {
      void refreshProcesses()
      void refreshProcessIntegrity()
      const t = window.setInterval(() => {
        void refreshProcesses()
        void refreshProcessIntegrity()
      }, 4000)
      return () => window.clearInterval(t)
    }
    if (activeTab === 'network') {
      void refreshNetwork()
      void refreshWireDpi(false)
      void refreshWfpStatus()
      void refreshWireStatusV2()
      const t = window.setInterval(() => {
        void refreshNetwork()
        void refreshWireDpi(true)
        void refreshWfpStatus()
        void refreshWireStatusV2()
      }, 6000)
      return () => window.clearInterval(t)
    }
    if (activeTab === 'deception') {
      void refreshDeception()
      void refreshCredentialGuard()
      void refreshAllowlist()
      void refreshEventLogs()
      void refreshSysmon()
      void refreshSacl()
      void refreshProfile99()
      void refreshEtwStatus()
      void refreshSurveillanceStatus()
      const t = window.setInterval(() => {
        void refreshDeception()
        void refreshCredentialGuard()
        void refreshAllowlist()
        void refreshSysmon()
        void refreshSacl()
        void refreshProfile99()
        void refreshEtwStatus()
        void refreshSurveillanceStatus()
      }, 6000)
      return () => window.clearInterval(t)
    }
    if (activeTab === 'hunt') {
      void refreshProvenance()
      void refreshMemory()
      void refreshAntiEvasion()
      void refreshYaraX()
      void refreshSigma()
      void refreshSensorStatus()
      void refreshPersistence()
      void refreshByovdStatus()
      if (processes.length === 0) void refreshProcesses()
      const t = window.setInterval(() => {
        void refreshProvenance()
        void refreshMemory()
        void refreshAntiEvasion()
        void refreshYaraX()
        void refreshSigma()
        void refreshSensorStatus()
        void refreshByovdStatus()
      }, 12000)
      return () => window.clearInterval(t)
    }
    if (activeTab === 'mullvad') {
      void refreshMullvadStatus(false)
      void refreshDesktopStatus()
      void refreshSplitProxy()
      if (!mullvadRelays) {
        void refreshMullvadRelays(false)
      }
      return undefined
    }
    if (activeTab === 'aisoc') {
      void refreshPolicies()
      void refreshAlertingConfig()
      void refreshAiStatus(false)
      void refreshEdrTelemetry()
      if (processes.length === 0) void refreshProcesses()
    }
    if (activeTab === 'command') {
      void refreshTopology()
      const t = window.setInterval(() => void refreshTopology(), 6000)
      return () => window.clearInterval(t)
    }
    return undefined
  }, [
    activeTab,
    processes.length,
    mullvadRelays,
    refreshProcesses,
    refreshProcessIntegrity,
    refreshNetwork,
    refreshWfpStatus,
    refreshWireStatusV2,
    refreshDeception,
    refreshEventLogs,
    refreshSysmon,
    refreshSacl,
    refreshProfile99,
    refreshEtwStatus,
    refreshSurveillanceStatus,
    refreshPolicies,
    refreshAlertingConfig,
    refreshAiStatus,
    refreshEdrTelemetry,
    refreshTopology,
    refreshProvenance,
    refreshMemory,
    refreshAntiEvasion,
    refreshYaraX,
    refreshSigma,
    refreshSensorStatus,
    refreshPersistence,
    refreshByovdStatus,
    refreshMullvadStatus,
    refreshMullvadRelays,
    refreshDesktopStatus,
    refreshSplitProxy,
    refreshCredentialGuard,
    refreshAllowlist,
    refreshWireDpi,
  ])

  // Refresh event logs whenever source filter changes
  useEffect(() => {
    if (activeTab === 'deception') {
      void refreshEventLogs(logSource)
    }
  }, [logSource, activeTab, refreshEventLogs])

  // Refresh Sysmon stream whenever Event ID filter changes
  useEffect(() => {
    if (activeTab === 'deception') {
      void refreshSysmon(sysmonFilter)
    }
  }, [sysmonFilter, activeTab, refreshSysmon])

  // Live WebSocket Stream (/ws/live)
  useEffect(() => {
    let closed = false
    let ws: WebSocket | null = null
    let reconnectTimer: number | null = null
    let attempt = 0
    const urls = getWebSocketUrls()

    const connect = () => {
      if (closed) return
      const targetUrl = urls[attempt % urls.length]
      setWsStatus('connecting')

      try {
        ws = new WebSocket(targetUrl)
      } catch {
        setWsStatus('disconnected')
        attempt += 1
        reconnectTimer = window.setTimeout(connect, 2500)
        return
      }

      ws.onopen = () => {
        if (closed) return
        setWsStatus('connected')
        setEngineOffline(false)
        attempt = 0
      }

      ws.onmessage = (msg) => {
        try {
          const envelope = JSON.parse(msg.data) as WsEnvelope
          const payload = (envelope.payload ?? {}) as Record<string, unknown>

          if (envelope.type === 'metrics_tick') {
            if (payload.metrics && typeof payload.metrics === 'object') {
              setMetrics(normalizeMetrics(payload.metrics as Record<string, unknown>))
            }
            if (payload.kernel_posture && typeof payload.kernel_posture === 'object') {
              setKernelPosture(
                normalizeKernelPosture(payload.kernel_posture as Record<string, unknown>),
              )
            }
            if (payload.frontier_status && typeof payload.frontier_status === 'object') {
              setFrontierStatus(
                normalizeFrontierStatus(payload.frontier_status as Record<string, unknown>),
              )
            }
            if (payload.point && typeof payload.point === 'object') {
              const pt = normalizeTimeseriesPoint(payload.point as Record<string, unknown>)
              setTimeseries((prev) => [...prev.slice(-59), pt])
            }
          } else if (envelope.type === 'live_detection') {
            const det = normalizeDetection(payload)
            det._isNew = true
            setDetections((prev) => {
              const deduped = prev.filter((item) => item.id !== det.id)
              return [det, ...deduped].slice(0, 120)
            })
            if (det.type.toLowerCase().includes('canary')) {
              void refreshDeception()
              void refreshTopology()
            }
            if (
              det.type.toLowerCase().includes('vault') ||
              det.type.toLowerCase().includes('infostealer')
            ) {
              void refreshCredentialGuard()
            }
            void handleVerifyAudit()
          } else if (envelope.type === 'enforcement_executed') {
            void refreshOverview()
            void refreshDetections()
            void refreshTopology()
            void handleVerifyAudit()
            if (activeTabRef.current === 'edr') {
              void refreshProcesses()
            }
          } else if (envelope.type === 'policy_updated') {
            void refreshPolicies()
            void handleVerifyAudit()
          } else if (envelope.type === 'wfp_drop') {
            void refreshWfpStatus()
          } else if (envelope.type === 'credential_vault_alert') {
            void refreshCredentialGuard()
            void refreshProfile99()
          }
        } catch {
          // ignore malformed frames
        }
      }

      ws.onerror = () => {
        ws?.close()
      }

      ws.onclose = () => {
        if (closed) return
        setWsStatus('disconnected')
        attempt += 1
        const delay = Math.min(6000, 1000 + attempt * 800)
        reconnectTimer = window.setTimeout(connect, delay)
      }
    }

    connect()

    return () => {
      closed = true
      if (reconnectTimer != null) window.clearTimeout(reconnectTimer)
      ws?.close()
    }
  }, [
    refreshDeception,
    refreshTopology,
    refreshOverview,
    refreshDetections,
    refreshProcesses,
    refreshPolicies,
    refreshCredentialGuard,
    handleVerifyAudit,
  ])

  // Fallback polling when WS is disconnected
  useEffect(() => {
    if (wsStatus === 'connected') return
    const timer = window.setInterval(() => {
      void refreshOverview()
      void refreshDetections()
    }, 5000)
    return () => window.clearInterval(timer)
  }, [wsStatus, refreshOverview, refreshDetections])

  // Real Host Actions
  const handleInvestigate = useCallback(
    async (
      subjectType: SubjectType,
      subjectId: string,
      context: Record<string, unknown>,
      openDrawer = true,
    ) => {
      setInvestigating(true)
      setDossierError(null)
      setDrawerSubjectLabel(`${subjectType.toUpperCase()} · ${subjectId}`)
      if (openDrawer) {
        setDrawerOpen(true)
      }
      try {
        const result = await traceboxApi.investigateSubject({
          subject_type: subjectType,
          subject_id: subjectId,
          context,
        })
        setActiveDossier(result)
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Unable to generate live dossier'
        setDossierError(msg)
        pushToast('critical', 'AI Investigation Error', msg)
      } finally {
        setInvestigating(false)
      }
    },
    [pushToast],
  )

  const handleSuspendPid = useCallback(
    async (pid: number) => {
      setBusyPid(pid)
      try {
        const res = await traceboxApi.suspendProcess(pid)
        pushToast(
          'warn',
          `PID ${pid} Suspended Live`,
          `${res.process_name ?? 'Process'} frozen via Windows OS API (${(res.latency_ms ?? 0).toFixed(1)} ms).`,
        )
        await Promise.allSettled([refreshProcesses(), refreshTopology(), handleVerifyAudit()])
      } catch (err) {
        pushToast(
          'critical',
          `Suspend PID ${pid} Refused`,
          err instanceof Error ? err.message : 'Process control failed',
        )
      } finally {
        setBusyPid(null)
      }
    },
    [pushToast, refreshProcesses, refreshTopology, handleVerifyAudit],
  )

  const handleResumePid = useCallback(
    async (pid: number) => {
      setBusyPid(pid)
      try {
        const res = await traceboxApi.resumeProcess(pid)
        pushToast(
          'nominal',
          `PID ${pid} Resumed`,
          `${res.process_name ?? 'Process'} resumed and logged to SHA-256 ledger.`,
        )
        await Promise.allSettled([refreshProcesses(), refreshTopology(), handleVerifyAudit()])
      } catch (err) {
        pushToast(
          'critical',
          `Resume PID ${pid} Failed`,
          err instanceof Error ? err.message : 'Process control failed',
        )
      } finally {
        setBusyPid(null)
      }
    },
    [pushToast, refreshProcesses, refreshTopology, handleVerifyAudit],
  )

  const handleKillPid = useCallback(
    async (pid: number) => {
      setBusyPid(pid)
      try {
        const res = await traceboxApi.killProcess(pid)
        pushToast(
          'critical',
          `PID ${pid} Terminated Live`,
          `${res.process_name ?? 'Process'} killed in ${(res.kill_latency_ms ?? res.latency_ms ?? 0).toFixed(1)} ms · SHA-256 audited.`,
        )
        await Promise.allSettled([
          refreshProcesses(),
          refreshTopology(),
          refreshDetections(),
          refreshOverview(),
          handleVerifyAudit(),
        ])
      } catch (err) {
        pushToast(
          'critical',
          `Kill PID ${pid} Refused`,
          err instanceof Error ? err.message : 'Protected OS process or permission error',
        )
      } finally {
        setBusyPid(null)
      }
    },
    [
      pushToast,
      refreshProcesses,
      refreshTopology,
      refreshDetections,
      refreshOverview,
      handleVerifyAudit,
    ],
  )

  const handleRunCanaryProbe = useCallback(async () => {
    setRunningProbe('canary')
    try {
      const res = await traceboxApi.runCanaryTouchProbe()
      setLastProbeResult({ kind: 'canary', result: res, ts: new Date().toISOString() })
      pushToast(
        'warn',
        'Real Canary Vault Touch Triggered',
        res.message || 'Windows ReadDirectoryChangesW fired on Tracebox-Canary.',
      )
      await Promise.allSettled([
        refreshOverview(),
        refreshDetections(),
        refreshDeception(),
        refreshTopology(),
        handleVerifyAudit(),
      ])
    } catch (err) {
      pushToast(
        'critical',
        'Canary Probe Failed',
        err instanceof Error ? err.message : 'Unable to reach Live Runtime Engine (:5178)',
      )
    } finally {
      setRunningProbe(null)
    }
  }, [
    pushToast,
    refreshOverview,
    refreshDetections,
    refreshDeception,
    refreshTopology,
    handleVerifyAudit,
  ])

  const handleRunExecProbe = useCallback(async () => {
    setRunningProbe('exec')
    try {
      const res = await traceboxApi.runUnauthorizedExecProbe()
      setLastProbeResult({ kind: 'exec', result: res, ts: new Date().toISOString() })
      pushToast(
        'critical',
        'Live 500ms OS Watchdog Auto-Kill Verified',
        res.message ||
          `Real probe PID ${res.killed_pid ?? res.pid ?? ''} terminated & recorded in SHA-256 ledger.`,
      )
      await Promise.allSettled([
        refreshOverview(),
        refreshDetections(),
        refreshDeception(),
        refreshTopology(),
        handleVerifyAudit(),
      ])
    } catch (err) {
      pushToast(
        'critical',
        'OS Auto-Kill Probe Failed',
        err instanceof Error ? err.message : 'Unable to reach Live Runtime Engine (:5178)',
      )
    } finally {
      setRunningProbe(null)
    }
  }, [
    pushToast,
    refreshOverview,
    refreshDetections,
    refreshDeception,
    refreshTopology,
    handleVerifyAudit,
  ])

  const handleFirewallBlockIp = useCallback(
    async (ip: string) => {
      try {
        const res = await traceboxApi.requestFirewallRule(ip, 'block')
        setFirewallResult(res)
        if (activeTabRef.current !== 'network') {
          setActiveTab('network')
        }
        pushToast(
          res.applied || res.status === 'applied' ? 'nominal' : 'warn',
          `Firewall Rule Ready: ${ip}`,
          res.applied || res.status === 'applied'
            ? 'Windows Defender Firewall outbound block applied directly.'
            : 'Exact elevated PowerShell command generated & ready to copy.',
        )
        void handleVerifyAudit()
      } catch (err) {
        pushToast(
          'critical',
          `Firewall Rule Refused (${ip})`,
          err instanceof Error ? err.message : 'Unable to generate firewall rule',
        )
      }
    },
    [pushToast, handleVerifyAudit],
  )

  const handleAddWatchDir = useCallback(
    async (path: string) => {
      setAddingDir(true)
      try {
        await traceboxApi.addWatchDir(path)
        pushToast('nominal', 'Live Watchdog Directory Added', path)
        await Promise.allSettled([refreshDeception(), handleVerifyAudit()])
      } catch (err) {
        pushToast(
          'critical',
          'Add Watch Directory Failed',
          err instanceof Error ? err.message : 'Ensure the local folder path exists.',
        )
      } finally {
        setAddingDir(false)
      }
    },
    [pushToast, refreshDeception, handleVerifyAudit],
  )

  const handleCompilePolicy = useCallback(
    async (promptText: string) => {
      setCompilingPolicy(true)
      setCompileError(null)
      try {
        const compiled = await traceboxApi.compilePolicy(promptText)
        setLastCompiled(compiled)
        await Promise.allSettled([refreshPolicies(), handleVerifyAudit()])
        pushToast(
          'nominal',
          'Real-Host Runtime Policy Compiled & Armed',
          `${compiled.policy.name} + Windows PS1, Tetragon eBPF & Sigma YAML ready.`,
        )
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Policy compilation failed'
        setCompileError(msg)
        pushToast('critical', 'Policy Compilation Error', msg)
      } finally {
        setCompilingPolicy(false)
      }
    },
    [pushToast, refreshPolicies, handleVerifyAudit],
  )

  const handleTogglePolicy = useCallback(
    async (policyId: string) => {
      setTogglingPolicyId(policyId)
      try {
        const updated = await traceboxApi.togglePolicy(policyId)
        setPolicies((prev) =>
          prev.map((p) => (p.policy_id === policyId ? { ...p, enabled: updated.enabled } : p)),
        )
        void handleVerifyAudit()
        pushToast(
          'neutral',
          `Policy ${updated.enabled ? 'Armed' : 'Disabled'}`,
          `${updated.name} (${updated.policy_id}) updated live.`,
        )
      } catch (err) {
        pushToast(
          'critical',
          'Policy Toggle Failed',
          err instanceof Error ? err.message : 'Unable to toggle policy',
        )
      } finally {
        setTogglingPolicyId(null)
      }
    },
    [pushToast, handleVerifyAudit],
  )

  const handleSaveAlertingConfig = useCallback(
    async (cfg: AlertingConfigUpdate) => {
      setSavingAlerting(true)
      try {
        const updated = await traceboxApi.updateAlertingConfig(cfg)
        setAlertingConfig(updated)
        await Promise.allSettled([refreshOverview(), handleVerifyAudit()])
        pushToast(
          'nominal',
          'Off-Host Alerting Config Saved',
          updated.enabled
            ? 'Out-of-band webhook & Dead-Man’s Switch armed.'
            : 'Configuration saved (delivery currently paused).',
        )
      } catch (err) {
        pushToast(
          'critical',
          'Alerting Config Save Failed',
          err instanceof Error ? err.message : 'Unable to persist alerting config',
        )
      } finally {
        setSavingAlerting(false)
      }
    },
    [pushToast, refreshOverview, handleVerifyAudit],
  )

  const handleSendTestAlert = useCallback(async () => {
    setTestingAlerting(true)
    try {
      const res = await traceboxApi.sendTestAlert()
      setLastAlertTest(res)
      await refreshAlertingConfig()
      if (res.ok) {
        pushToast(
          'nominal',
          'Off-Host Test Alert Delivered',
          res.message || `Dispatched via ${res.channel || 'webhook'}.`,
        )
      } else {
        pushToast(
          'critical',
          'Test Alert Dispatch Failed',
          res.error || res.message || 'Check webhook URL and network connectivity.',
        )
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Test alert request failed'
      setLastAlertTest({ ok: false, error: msg })
      pushToast('critical', 'Test Alert Request Failed', msg)
    } finally {
      setTestingAlerting(false)
    }
  }, [pushToast, refreshAlertingConfig])

  const handleOpenThreatHunt = useCallback((subView: ThreatHuntSubView) => {
    setThreatHuntSubView(subView)
    setActiveTab('hunt')
  }, [])

  const handleScanMemoryPid = useCallback(
    async (pid: number): Promise<MemoryScanResult | null> => {
      setScanningMemPid(pid)
      try {
        const res = await traceboxApi.scanProcessMemory(pid)
        setLastMemScan(res)
        if (res.error) {
          pushToast('warn', `Memory Scan PID ${pid}`, res.error)
        } else if (res.reflective_pe_detected || (res.unbacked_rwx_regions > 0 && !res.is_jit_process)) {
          pushToast(
            'critical',
            `Memory Injection Signal · PID ${pid}`,
            `${res.process_name}: ${res.unbacked_rwx_regions} unbacked RWX, Reflective PE: ${res.reflective_pe_detected ? 'YES' : 'NO'} (${res.scan_ms.toFixed(1)} ms)`,
          )
        } else {
          pushToast(
            'nominal',
            `VirtualQueryEx Scan Clean · PID ${pid}`,
            `${res.process_name}: ${res.total_regions} regions inspected in ${res.scan_ms.toFixed(1)} ms.`,
          )
        }
        void refreshMemory()
        void refreshOverview()
        return res
      } catch (err) {
        pushToast(
          'critical',
          `Memory Scan Failed (PID ${pid})`,
          err instanceof Error ? err.message : 'Unable to scan virtual memory',
        )
        return null
      } finally {
        setScanningMemPid((prev) => (prev === pid ? null : prev))
      }
    },
    [pushToast, refreshMemory, refreshOverview],
  )

  const handleRunYaraXScan = useCallback(
    async (
      targetType: 'file' | 'pid' | 'directory',
      target: string | number,
    ): Promise<YaraXScanResult | null> => {
      setRunningYaraX(true)
      try {
        const res = await traceboxApi.runYaraXScan(targetType, target)
        setLastYaraXScan(res)
        if (res.matches.length > 0) {
          pushToast(
            'critical',
            `YARA-X Match (${res.matches.length} hits)`,
            `${res.matches[0].rule} detected on ${res.target} (${res.scan_ms.toFixed(1)} ms).`,
          )
        } else {
          pushToast(
            'nominal',
            `YARA-X Scan Clean (${res.scanned_files} files)`,
            `${res.target} scanned in ${res.scan_ms.toFixed(1)} ms with 0 matches.`,
          )
        }
        void refreshYaraX()
        void refreshOverview()
        return res
      } catch (err) {
        pushToast(
          'critical',
          'YARA-X Scan Failed',
          err instanceof Error ? err.message : 'Unable to run Rust YARA-X scan',
        )
        return null
      } finally {
        setRunningYaraX(false)
      }
    },
    [pushToast, refreshYaraX, refreshOverview],
  )

  const handleScanYaraXPid = useCallback(
    async (pid: number): Promise<YaraXScanResult | null> => {
      return handleRunYaraXScan('pid', pid)
    },
    [handleRunYaraXScan],
  )

  const handleToggleSigmaRule = useCallback(
    async (ruleId: string) => {
      setTogglingSigmaId(ruleId)
      try {
        const updated = await traceboxApi.toggleSigmaRule(ruleId)
        setSigmaStatus((prev) => {
          if (!prev) return prev
          return {
            ...prev,
            rules: prev.rules.map((r) =>
              r.id === ruleId ? { ...r, enabled: updated.enabled } : r,
            ),
          }
        })
        pushToast(
          'neutral',
          `Sigma Rule ${updated.enabled ? 'Armed' : 'Disabled'}`,
          `${updated.title || ruleId} updated live.`,
        )
        void refreshSigma()
        void refreshOverview()
      } catch (err) {
        pushToast(
          'critical',
          'Sigma Rule Toggle Failed',
          err instanceof Error ? err.message : 'Unable to toggle Sigma rule',
        )
      } finally {
        setTogglingSigmaId(null)
      }
    },
    [pushToast, refreshSigma, refreshOverview],
  )

  const handleAddSigmaRule = useCallback(
    async (yamlContent: string): Promise<boolean> => {
      setAddingSigma(true)
      try {
        const res = await traceboxApi.addSigmaRule(yamlContent)
        pushToast(
          'nominal',
          'Live Sigma Rule Compiled & Armed',
          `${res.rule.title} (${res.rule.id}) active immediately.`,
        )
        await Promise.allSettled([refreshSigma(), refreshOverview()])
        return true
      } catch (err) {
        pushToast(
          'critical',
          'Sigma YAML Compile Error',
          err instanceof Error ? err.message : 'Invalid Sigma YAML rule',
        )
        return false
      } finally {
        setAddingSigma(false)
      }
    },
    [pushToast, refreshSigma, refreshOverview],
  )

  const handleRescanPersistence = useCallback(async () => {
    setRescanningPersistence(true)
    try {
      const fresh = await traceboxApi.rescanPersistence()
      setPersistence(fresh)
      pushToast(
        fresh.drift_count > 0 ? 'warn' : 'nominal',
        'Windows ASEP & Hardening Rescan Complete',
        `${fresh.total_entries} ASEPs · ${fresh.drift_count} drift · Hardening ${fresh.hardening.score_pct}%.`,
      )
      void refreshOverview()
    } catch (err) {
      pushToast(
        'critical',
        'ASEP Rescan Failed',
        err instanceof Error ? err.message : 'Unable to run persistence scan',
      )
    } finally {
      setRescanningPersistence(false)
    }
  }, [pushToast, refreshOverview])

  const handleLockBaseline = useCallback(async () => {
    setLockingBaseline(true)
    try {
      const res = await traceboxApi.lockPersistenceBaseline()
      pushToast(
        'nominal',
        'Persistence ASEP Baseline Locked',
        res.message ||
          `Current ASEP state locked (${res.locked_entries ?? persistence?.total_entries ?? 0} entries) & SHA-256 audited.`,
      )
      await Promise.allSettled([refreshPersistence(), refreshOverview(), handleVerifyAudit()])
    } catch (err) {
      pushToast(
        'critical',
        'Baseline Lock Failed',
        err instanceof Error ? err.message : 'Unable to lock persistence baseline',
      )
    } finally {
      setLockingBaseline(false)
    }
  }, [pushToast, persistence?.total_entries, refreshPersistence, refreshOverview, handleVerifyAudit])

  // v4.0 Mullvad VPN & Native Rust Desktop Handlers
  const handleMullvadConnect = useCallback(async () => {
    setMullvadBusyAction('connect')
    try {
      const res = await mullvadApi.connect()
      setMullvadStatus(res.status)
      setMullvadError(null)
      pushToast(
        res.ok ? 'nominal' : 'warn',
        res.ok ? 'Mullvad WireGuard Connecting' : 'Mullvad Connect Notice',
        res.message,
      )
    } catch (err) {
      pushToast(
        'critical',
        'Mullvad Connect Failed',
        err instanceof Error ? err.message : 'Unable to reach native Mullvad API',
      )
    } finally {
      setMullvadBusyAction(null)
    }
  }, [pushToast])

  const handleMullvadDisconnect = useCallback(async () => {
    setMullvadBusyAction('disconnect')
    try {
      const res = await mullvadApi.disconnect()
      setMullvadStatus(res.status)
      setMullvadError(null)
      pushToast(
        res.ok ? 'warn' : 'critical',
        res.ok ? 'Mullvad Tunnel Disconnected' : 'Mullvad Disconnect Notice',
        res.message,
      )
    } catch (err) {
      pushToast(
        'critical',
        'Mullvad Disconnect Failed',
        err instanceof Error ? err.message : 'Unable to disconnect Mullvad tunnel',
      )
    } finally {
      setMullvadBusyAction(null)
    }
  }, [pushToast])

  const handleMullvadReconnect = useCallback(async () => {
    setMullvadBusyAction('reconnect')
    try {
      const res = await mullvadApi.reconnect()
      setMullvadStatus(res.status)
      setMullvadError(null)
      pushToast(
        res.ok ? 'nominal' : 'warn',
        res.ok ? 'Mullvad Tunnel Reconnected' : 'Mullvad Reconnect Notice',
        res.message,
      )
    } catch (err) {
      pushToast(
        'critical',
        'Mullvad Reconnect Failed',
        err instanceof Error ? err.message : 'Unable to reconnect Mullvad tunnel',
      )
    } finally {
      setMullvadBusyAction(null)
    }
  }, [pushToast])

  const handleMullvadRotateKey = useCallback(async () => {
    setMullvadBusyAction('rotate-key')
    try {
      const res = await mullvadApi.rotateKey()
      setMullvadStatus(res.status)
      setMullvadError(null)
      pushToast(
        res.ok ? 'nominal' : 'warn',
        res.ok ? 'WireGuard Keypair Rotated' : 'Key Rotation Notice',
        res.message,
      )
    } catch (err) {
      pushToast(
        'critical',
        'WireGuard Key Rotation Failed',
        err instanceof Error ? err.message : 'Unable to rotate WireGuard keypair',
      )
    } finally {
      setMullvadBusyAction(null)
    }
  }, [pushToast])

  const handleMullvadSetLocation = useCallback(
    async (req: MullvadLocationRequest) => {
      setMullvadBusyAction('location')
      try {
        const res = await mullvadApi.setLocation(req)
        setMullvadStatus(res.status)
        setMullvadError(null)
        const targetLabel = req.hostname
          ? req.hostname
          : req.city
            ? `${req.country.toUpperCase()}-${req.city.toUpperCase()}`
            : req.country.toUpperCase()
        pushToast(
          res.ok ? 'nominal' : 'warn',
          `Mullvad Exit → ${targetLabel}`,
          res.message,
        )
      } catch (err) {
        pushToast(
          'critical',
          'Relay Location Switch Failed',
          err instanceof Error ? err.message : 'Unable to update Mullvad relay location',
        )
      } finally {
        setMullvadBusyAction(null)
      }
    },
    [pushToast],
  )

  const handleMullvadUpdateSettings = useCallback(
    async (req: MullvadSettingsUpdate) => {
      const keys = Object.keys(req)
      setMullvadBusyAction(`settings:${keys[0] ?? 'all'}`)
      try {
        const res = await mullvadApi.updateSettings(req)
        setMullvadStatus(res.status)
        setMullvadError(null)
        pushToast(
          res.ok ? 'nominal' : 'warn',
          'Mullvad Shield Setting Updated',
          res.message,
        )
      } catch (err) {
        pushToast(
          'critical',
          'Mullvad Setting Update Failed',
          err instanceof Error ? err.message : 'Unable to apply Mullvad setting',
        )
      } finally {
        setMullvadBusyAction(null)
      }
    },
    [pushToast],
  )

  const handleMullvadUpdateDns = useCallback(
    async (req: MullvadDnsUpdate) => {
      setMullvadBusyAction('dns')
      try {
        const res = await mullvadApi.updateDns(req)
        setMullvadStatus(res.status)
        setMullvadError(null)
        pushToast(
          res.ok ? 'nominal' : 'warn',
          'Mullvad DNS Content Filter Updated',
          res.message,
        )
      } catch (err) {
        pushToast(
          'critical',
          'DNS Filter Update Failed',
          err instanceof Error ? err.message : 'Unable to update Mullvad DNS blockers',
        )
      } finally {
        setMullvadBusyAction(null)
      }
    },
    [pushToast],
  )

  const handleMullvadSplitTunnel = useCallback(
    async (req: MullvadSplitTunnelRequest) => {
      setMullvadBusyAction('split-tunnel')
      try {
        const res = await mullvadApi.splitTunnel(req)
        setMullvadStatus(res.status)
        setMullvadError(null)
        pushToast(
          res.ok ? 'nominal' : 'warn',
          `Split-Tunnel ${req.action.toUpperCase()} Applied`,
          res.message,
        )
      } catch (err) {
        pushToast(
          'critical',
          'Split-Tunnel Update Failed',
          err instanceof Error ? err.message : 'Unable to modify Mullvad split-tunnel rules',
        )
      } finally {
        setMullvadBusyAction(null)
      }
    },
    [pushToast],
  )

  const handleMullvadUpdateThreatDefense = useCallback(
    async (req: MullvadThreatDefenseUpdate) => {
      setMullvadBusyAction('threat-defense')
      try {
        const res = await mullvadApi.updateThreatDefense(req)
        setMullvadStatus(res.status)
        setMullvadError(null)
        pushToast(
          req.armed ? 'nominal' : 'neutral',
          req.armed ? 'Autonomous Threat→Mullvad Bridge Armed' : 'Autonomous Defense Policy Saved',
          res.message,
        )
      } catch (err) {
        pushToast(
          'critical',
          'Threat-Defense Bridge Update Failed',
          err instanceof Error ? err.message : 'Unable to update threat-defense bridge policy',
        )
      } finally {
        setMullvadBusyAction(null)
      }
    },
    [pushToast],
  )

  const handleDesktopToggleAutostart = useCallback(
    async (enabled: boolean) => {
      setDesktopBusyAction('autostart')
      try {
        const updated = await desktopApi.setAutostart(enabled)
        setDesktopStatus(updated)
        pushToast(
          enabled ? 'nominal' : 'neutral',
          enabled ? 'Windows Login Autostart Enabled' : 'Windows Login Autostart Disabled',
          enabled
            ? 'Registered HKCU\\...\\Run\\Tracebox (--minimized to Hidden Icons).'
            : 'Removed HKCU\\...\\Run\\Tracebox registry entry.',
        )
      } catch (err) {
        pushToast(
          'critical',
          'Autostart Registry Update Failed',
          err instanceof Error ? err.message : 'Requires native Rust host (tracebox.exe)',
        )
      } finally {
        setDesktopBusyAction(null)
      }
    },
    [pushToast],
  )

  const handleDesktopHideToTray = useCallback(async () => {
    setDesktopBusyAction('hide')
    try {
      await desktopApi.hideToTray()
      pushToast(
        'neutral',
        'Minimized to Hidden Icons Tray',
        'tracebox remains armed in the Windows System Tray.',
      )
      void refreshDesktopStatus()
    } catch (err) {
      pushToast(
        'critical',
        'Hide to Tray Unavailable',
        err instanceof Error ? err.message : 'Requires native Rust WebView2 host',
      )
    } finally {
      setDesktopBusyAction(null)
    }
  }, [pushToast, refreshDesktopStatus])

  const handleDesktopRestartEngine = useCallback(async () => {
    setDesktopBusyAction('restart-engine')
    try {
      const updated = await desktopApi.restartEngine()
      setDesktopStatus(updated)
      pushToast(
        'warn',
        'In-Process v2.0 Sensor Engine (:5178) Refreshed',
        `Managed Rust supervisor relaunched worker (restarts: ${updated.engine_supervisor.restarts}).`,
      )
      setTimeout(() => {
        void refreshOverview()
        void refreshDesktopStatus()
      }, 2500)
    } catch (err) {
      pushToast(
        'critical',
        'Engine Restart Failed',
        err instanceof Error ? err.message : 'Requires native Rust supervisor host',
      )
    } finally {
      setDesktopBusyAction(null)
    }
  }, [pushToast, refreshOverview, refreshDesktopStatus])

  // v1.0 Handlers: Credential-Vault Guard, Smart Allowlist, Native Win11 Toast & Wire DPI
  const handleOpenWireDpi = useCallback(() => {
    setFocusWireDpiTick((n) => n + 1)
    setActiveTab('network')
  }, [])

  const handleUpdateCredentialGuard = useCallback(
    async (upd: CredentialVaultConfigUpdate) => {
      setUpdatingCredentialGuard(true)
      try {
        const updated = await traceboxApi.updateCredentialGuard(upd)
        setCredentialGuard(updated)
        const msgParts: string[] = []
        if (upd.enabled !== undefined) {
          msgParts.push(updated.enabled ? 'Credential-Vault Guard ARMED' : 'Credential-Vault Guard PAUSED')
        }
        if (upd.auto_suspend_unauthorized !== undefined) {
          msgParts.push(
            updated.auto_suspend_unauthorized
              ? 'Auto-Suspend Unauthorized PIDs ENABLED'
              : 'Auto-Suspend Unauthorized PIDs OFF',
          )
        }
        pushToast(
          updated.enabled ? 'nominal' : 'warn',
          msgParts[0] || 'Credential-Vault Guard Updated',
          `${updated.discovered_vaults} vaults discovered · ${updated.watched_vaults} watched · ${updated.sacl_armed_vaults} SACL 4663 armed.`,
        )
        void handleVerifyAudit()
      } catch (err) {
        pushToast(
          'critical',
          'Credential Guard Update Failed',
          err instanceof Error ? err.message : 'Unable to update credential guard config',
        )
      } finally {
        setUpdatingCredentialGuard(false)
      }
    },
    [pushToast, handleVerifyAudit],
  )

  const handleAddAllowlist = useCallback(
    async (req: AllowlistMutationRequest) => {
      setMutatingAllowlist(true)
      try {
        const updated = await traceboxApi.addAllowlistEntry(req)
        setAllowlist(updated)
        pushToast(
          'nominal',
          `Added to ${req.kind.toUpperCase()} Allowlist`,
          `"${req.value}" persisted — matching false positives will be suppressed.`,
        )
        void refreshDetections()
        void handleVerifyAudit()
      } catch (err) {
        pushToast(
          'critical',
          'Allowlist Add Failed',
          err instanceof Error ? err.message : 'Unable to add allowlist entry',
        )
      } finally {
        setMutatingAllowlist(false)
      }
    },
    [pushToast, refreshDetections, handleVerifyAudit],
  )

  const handleRemoveAllowlist = useCallback(
    async (req: AllowlistMutationRequest) => {
      setMutatingAllowlist(true)
      try {
        const updated = await traceboxApi.removeAllowlistEntry(req)
        setAllowlist(updated)
        pushToast(
          'neutral',
          `Removed from ${req.kind.toUpperCase()} Allowlist`,
          `"${req.value}" removed from persistent suppression rules.`,
        )
        void handleVerifyAudit()
      } catch (err) {
        pushToast(
          'critical',
          'Allowlist Remove Failed',
          err instanceof Error ? err.message : 'Unable to remove allowlist entry',
        )
      } finally {
        setMutatingAllowlist(false)
      }
    },
    [pushToast, handleVerifyAudit],
  )

  const handleToggleToast = useCallback(
    async (enabled: boolean) => {
      setTogglingToast(true)
      try {
        const res = await traceboxApi.setToastEnabled(enabled)
        setAllowlist((prev) => (prev ? { ...prev, toast_enabled: res.toast_enabled } : prev))
        pushToast(
          res.toast_enabled ? 'nominal' : 'neutral',
          res.toast_enabled
            ? 'Windows 11 Native Toasts Armed'
            : 'Windows 11 Native Toasts Paused',
          res.toast_enabled
            ? 'Critical detections will pop cleanly above Hidden Icons via WinRT ToastNotificationManager.'
            : 'Desktop WinRT toast notifications paused (in-console telemetry remains live).',
        )
      } catch (err) {
        pushToast(
          'critical',
          'Toast Config Update Failed',
          err instanceof Error ? err.message : 'Unable to update toast notification setting',
        )
      } finally {
        setTogglingToast(false)
      }
    },
    [pushToast],
  )

  const handleTestToast = useCallback(async () => {
    setTestingToast(true)
    try {
      const res = await traceboxApi.sendTestToast()
      pushToast(
        res.ok ? 'nominal' : 'warn',
        res.ok ? 'Windows 11 Test Toast Sent' : 'Test Toast Notice',
        res.message,
      )
    } catch (err) {
      pushToast(
        'critical',
        'Test Toast Failed',
        err instanceof Error ? err.message : 'Unable to send Windows 11 test toast',
      )
    } finally {
      setTestingToast(false)
    }
  }, [pushToast])

  const handleAllowlistDetection = useCallback(
    async (det: LiveDetection) => {
      const target = deriveAllowlistTargetFromDetection(det)
      if (!target) {
        pushToast(
          'warn',
          'Detection Not Suppressible',
          'Critical canary, credential-vault, and MalwareBazaar detections cannot be allowlisted.',
        )
        return
      }
      setAllowlistingId(det.id)
      try {
        const updated = await traceboxApi.addAllowlistEntry({
          kind: target.kind,
          value: target.value,
          note: target.note,
        })
        setAllowlist(updated)
        setDetections((prev) => prev.filter((item) => item.id !== det.id))
        pushToast(
          'nominal',
          `Silenced False Positive (${target.kind.toUpperCase()})`,
          `Added "${target.value}" to persistent allowlist.`,
        )
        void refreshDetections()
        void handleVerifyAudit()
      } catch (err) {
        pushToast(
          'critical',
          'Allowlist Action Failed',
          err instanceof Error ? err.message : 'Unable to add detection artifact to allowlist',
        )
      } finally {
        setAllowlistingId((prev) => (prev === det.id ? null : prev))
      }
    },
    [pushToast, refreshDetections, handleVerifyAudit],
  )

  const handleArmProfile99 = useCallback(async () => {
    setArmingProfile99(true)
    try {
      const st = await traceboxApi.armProfile99()
      setProfile99(st)
      pushToast(
        'nominal',
        'Profile 99 Honey Browser Armed',
        `Synthetic decoy vault armed (${st.files.length} decoy artifact(s)).`,
      )
      void refreshCredentialGuard()
      void handleVerifyAudit()
    } catch (err) {
      pushToast(
        'critical',
        'Profile 99 Arm Failed',
        err instanceof Error ? err.message : 'Unable to arm Profile 99 honey vault',
      )
    } finally {
      setArmingProfile99(false)
    }
  }, [pushToast, refreshCredentialGuard, handleVerifyAudit])

  const handleEnforceWdac = useCallback(
    async (dryRun: boolean) => {
      setEnforcingWdac(true)
      try {
        const res = await traceboxApi.enforceWdac({
          confirm: !dryRun,
          dry_run: dryRun,
        })
        setWdacResult(res)
        pushToast(
          res.enforced ? 'nominal' : 'neutral',
          dryRun ? 'WDAC Policy Dry-Run Ready' : 'WDAC Enforcement Updated',
          res.message || res.wdac_posture_status,
        )
        void refreshByovdStatus()
      } catch (err) {
        pushToast(
          'critical',
          'WDAC Action Failed',
          err instanceof Error ? err.message : 'Unable to evaluate WDAC posture',
        )
      } finally {
        setEnforcingWdac(false)
      }
    },
    [pushToast, refreshByovdStatus],
  )

  const handleRunSigmergeBacktest = useCallback(
    async (req: BacktestRequest) => {
      setRunningBacktest(true)
      try {
        const report = await traceboxApi.runSigmergeBacktest(req)
        setBacktestReport(report)
        pushToast(
          report.zero_fp ? 'nominal' : 'warn',
          report.armed ? 'SIGMERGE Rule Armed (Zero-FP)' : 'SIGMERGE Backtest Complete',
          `${report.tested_events} archived events tested · ${report.fp_count} false positives · ${report.elapsed_ms.toFixed(1)} ms`,
        )
        void refreshAiStatus(false)
        void refreshSigma()
      } catch (err) {
        pushToast(
          'critical',
          'SIGMERGE Backtest Failed',
          err instanceof Error ? err.message : 'Unable to backtest candidate rule',
        )
      } finally {
        setRunningBacktest(false)
      }
    },
    [pushToast, refreshAiStatus, refreshSigma],
  )

  const handleUpdateSplitProxy = useCallback(
    async (req: SplitProxyUpdateRequest) => {
      setUpdatingSplitProxy(true)
      try {
        const st = await mullvadApi.updateSplitProxy(req)
        setSplitProxy(st)
        pushToast(
          'nominal',
          st.enabled ? 'Split-Proxy Armed' : 'Split-Proxy Updated',
          `${st.domains.length} domain(s) · SOCKS5 ${st.socks5_addr}`,
        )
      } catch (err) {
        pushToast(
          'critical',
          'Split-Proxy Update Failed',
          err instanceof Error ? err.message : 'Unable to update Split-Proxy configuration',
        )
      } finally {
        setUpdatingSplitProxy(false)
      }
    },
    [pushToast],
  )

  const handleLoadSplitProxyPac = useCallback(async () => {
    try {
      const pac = await mullvadApi.getSplitProxyPac()
      setSplitProxyPac(pac)
      pushToast('neutral', 'PAC Script Loaded', 'Split-proxy proxy.pac retrieved from Rust engine.')
    } catch (err) {
      pushToast(
        'critical',
        'PAC Fetch Failed',
        err instanceof Error ? err.message : 'Unable to fetch proxy.pac',
      )
    }
  }, [pushToast])

  const handleRunAtomicBench = useCallback(async () => {
    setRunningBench(true)
    try {
      const rep = await traceboxApi.runAtomicBench()
      setAtomicBench(rep)
      pushToast(
        rep.passed ? 'nominal' : 'warn',
        'Atomic MITRE Benchmark Complete',
        `${rep.detected_count}/${rep.total_techniques} detected (${rep.detection_pct.toFixed(1)}%) · avg MTTD ${rep.avg_mttd_ms.toFixed(2)} ms · ${rep.false_positives} FP`,
      )
      void refreshSensorStatus()
    } catch (err) {
      pushToast(
        'critical',
        'Atomic Benchmark Failed',
        err instanceof Error ? err.message : 'Unable to execute sandboxed benchmark',
      )
    } finally {
      setRunningBench(false)
    }
  }, [pushToast, refreshSensorStatus])

  const handleExportForensicsMeta = useCallback(async () => {
    setExportingForensics(true)
    try {
      const meta = await traceboxApi.getForensicsExportMeta()
      setForensicsMeta(meta)
      pushToast(
        'nominal',
        'Forensics Manifest Verified',
        `${meta.entry_count} R5-sanitized entries · SHA-256 ${meta.manifest_sha256.slice(0, 12)}...`,
      )
    } catch (err) {
      pushToast(
        'critical',
        'Forensics Metadata Failed',
        err instanceof Error ? err.message : 'Unable to prepare forensic manifest',
      )
    } finally {
      setExportingForensics(false)
    }
  }, [pushToast])

  const handleDownloadForensicsZip = useCallback(async () => {
    setExportingForensics(true)
    try {
      const [meta, zipRes] = await Promise.all([
        traceboxApi.getForensicsExportMeta(),
        traceboxApi.downloadForensicsZip(),
      ])
      setForensicsMeta(meta)
      const url = URL.createObjectURL(zipRes.blob)
      const a = document.createElement('a')
      a.href = url
      a.download = zipRes.filename
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
      pushToast('nominal', 'Signed Forensics ZIP Exported', zipRes.filename)
    } catch (err) {
      pushToast(
        'critical',
        'Forensics Export Failed',
        err instanceof Error ? err.message : 'Unable to download forensic archive',
      )
    } finally {
      setExportingForensics(false)
    }
  }, [pushToast])

  const netpulseBaselineKbps = useMemo(() => {
    const hist = networkData?.analytics.throughput_history ?? []
    if (hist.length === 0) return null
    const vals = hist
      .map((s) => {
        if (s.tx_kbps != null || s.rx_kbps != null) {
          return (s.tx_kbps ?? 0) + (s.rx_kbps ?? 0)
        }
        return ((s.bytes_sent ?? 0) + (s.bytes_recv ?? 0)) / 1024
      })
      .filter((v) => Number.isFinite(v) && v >= 0)
    if (vals.length === 0) return null
    return vals.reduce((a, b) => a + b, 0) / vals.length
  }, [networkData])

  const armedPolicyCount = useMemo(
    () => policies.filter((p) => p.enabled).length,
    [policies],
  )

  return (
    <div className="tracebox-grid-bg min-h-screen text-zinc-100 flex flex-col">
      {/* Unified Top Navigation & Real Telemetry Bar */}
      <TopTelemetryBar
        activeTab={activeTab}
        onTabChange={setActiveTab}
        onOpenThreatHunt={handleOpenThreatHunt}
        onOpenWireDpi={handleOpenWireDpi}
        host={host}
        metrics={metrics}
        kernelPosture={kernelPosture}
        frontierStatus={frontierStatus}
        mullvadStatus={mullvadStatus}
        desktopStatus={desktopStatus}
        credentialGuard={credentialGuard}
        wireDpi={wireDpi}
        wfpStatus={wfpStatus}
        etwStatus={etwStatus}
        sensorStatus={sensorStatus}
        byovdStatus={byovdStatus}
        surveillanceStatus={surveillanceStatus}
        gpuStatus={gpuStatus}
        wsStatus={wsStatus}
        armedPolicyCount={armedPolicyCount}
        auditResult={auditResult}
        auditEntries={auditEntries}
        verifyingAudit={verifyingAudit}
        onVerifyAudit={handleVerifyAudit}
      />

      {/* Engine Offline Notice */}
      {engineOffline && (
        <div className="border-b border-[#3D311E] bg-[#1A1610] px-4 py-2 text-center font-mono text-[11px] text-[#D4A24C]">
          Connecting to tracebox v2.0 Pure-Rust Engine at 127.0.0.1:5178 — start engine to stream real Windows, Sysmon, Credential Guard, Wire DPI, YARA-X, Sigma &amp; Provenance telemetry.
        </div>
      )}

      {/* Main 7-Workspace Area */}
      <main className="mx-auto w-full max-w-[1780px] flex-1 space-y-4 px-4 py-4 lg:px-6">
        {activeTab === 'command' && (
          <>
            <LiveMetricsCharts
              timeseries={timeseries}
              netpulseBaselineKbps={netpulseBaselineKbps}
            />
            <LiveTopologyGraph
              graph={topology}
              loading={loadingTopology}
              busyPid={busyPid}
              onRefresh={refreshTopology}
              onInvestigate={(t, id, ctx) => void handleInvestigate(t, id, ctx, true)}
              onSuspendPid={handleSuspendPid}
              onKillPid={handleKillPid}
              onFirewallBlockIp={handleFirewallBlockIp}
            />
            <LiveDetectionsPanel
              detections={detections}
              runningProbe={runningProbe}
              lastProbeResult={lastProbeResult}
              allowlistingId={allowlistingId}
              onRunCanaryProbe={handleRunCanaryProbe}
              onRunExecProbe={handleRunExecProbe}
              onAllowlistDetection={handleAllowlistDetection}
              onInvestigate={(t, id, ctx) => void handleInvestigate(t, id, ctx, true)}
            />
          </>
        )}

        {activeTab === 'edr' && (
          <RuntimeEdrTab
            processes={processes}
            total={processTotal}
            loading={loadingProcesses}
            busyPid={busyPid}
            processIntegrity={processIntegrity}
            loadingIntegrity={loadingIntegrity}
            gpuStatus={gpuStatus}
            gpuBenchmark={gpuBenchmark}
            runningGpuBench={runningGpuBench}
            onToggleGpu={handleToggleGpu}
            onRunGpuBenchmark={handleRunGpuBenchmark}
            onRefresh={refreshProcesses}
            onRefreshIntegrity={refreshProcessIntegrity}
            onSuspendPid={handleSuspendPid}
            onResumePid={handleResumePid}
            onKillPid={handleKillPid}
            onScanMemoryPid={handleScanMemoryPid}
            onScanYaraXPid={handleScanYaraXPid}
            onInvestigate={(t, id, ctx) => void handleInvestigate(t, id, ctx, true)}
          />
        )}

        {activeTab === 'network' && (
          <NetworkLanTab
            data={networkData}
            loading={loadingNetwork}
            wireDpi={wireDpi}
            loadingWireDpi={loadingWireDpi}
            focusWireDpiTick={focusWireDpiTick}
            firewallResult={firewallResult}
            wfpStatus={wfpStatus}
            wireStatusV2={wireStatusV2}
            onClearFirewallResult={() => setFirewallResult(null)}
            onRefresh={refreshNetwork}
            onRefreshWireDpi={() => refreshWireDpi(false)}
            onRefreshWfp={refreshWfpStatus}
            onRefreshWireV2={refreshWireStatusV2}
            onFirewallBlockIp={handleFirewallBlockIp}
            onInvestigate={(t, id, ctx) => void handleInvestigate(t, id, ctx, true)}
          />
        )}

        {activeTab === 'deception' && (
          <CanaryAndLogsTab
            deception={deception}
            eventLogs={eventLogs}
            loadingLogs={loadingLogs}
            logSource={logSource}
            sysmonEvents={sysmonEvents}
            sysmonActive={sysmonActive}
            loadingSysmon={loadingSysmon}
            sysmonFilter={sysmonFilter}
            saclEvents={saclEvents}
            saclActive={saclActive}
            loadingSacl={loadingSacl}
            runningProbe={runningProbe}
            addingDir={addingDir}
            credentialGuard={credentialGuard}
            updatingCredentialGuard={updatingCredentialGuard}
            allowlist={allowlist}
            mutatingAllowlist={mutatingAllowlist}
            togglingToast={togglingToast}
            testingToast={testingToast}
            profile99={profile99}
            armingProfile99={armingProfile99}
            etwStatus={etwStatus}
            surveillanceStatus={surveillanceStatus}
            onRefreshProfile99={refreshProfile99}
            onArmProfile99={handleArmProfile99}
            onRefreshSurveillance={refreshSurveillanceStatus}
            onRefreshCredentialGuard={refreshCredentialGuard}
            onUpdateCredentialGuard={handleUpdateCredentialGuard}
            onRefreshAllowlist={refreshAllowlist}
            onAddAllowlist={handleAddAllowlist}
            onRemoveAllowlist={handleRemoveAllowlist}
            onToggleToast={handleToggleToast}
            onTestToast={handleTestToast}
            onChangeLogSource={setLogSource}
            onChangeSysmonFilter={setSysmonFilter}
            onRefreshDeception={refreshDeception}
            onRefreshLogs={() => refreshEventLogs()}
            onRefreshSysmon={() => refreshSysmon()}
            onRefreshSacl={refreshSacl}
            onAddWatchDir={handleAddWatchDir}
            onRunCanaryProbe={handleRunCanaryProbe}
            onInvestigate={(t, id, ctx) => void handleInvestigate(t, id, ctx, true)}
          />
        )}

        {activeTab === 'hunt' && (
          <ThreatHuntTab
            subView={threatHuntSubView}
            onChangeSubView={setThreatHuntSubView}
            processes={processes}
            provenance={provenance}
            loadingProvenance={loadingProvenance}
            memoryOverview={memoryOverview}
            loadingMemory={loadingMemory}
            scanningMemPid={scanningMemPid}
            lastMemScan={lastMemScan}
            yaraxStatus={yaraxStatus}
            loadingYaraX={loadingYaraX}
            runningYaraX={runningYaraX}
            lastYaraXScan={lastYaraXScan}
            sigmaStatus={sigmaStatus}
            loadingSigma={loadingSigma}
            togglingSigmaId={togglingSigmaId}
            addingSigma={addingSigma}
            persistence={persistence}
            loadingPersistence={loadingPersistence}
            rescanningPersistence={rescanningPersistence}
            lockingBaseline={lockingBaseline}
            antiEvasion={antiEvasion}
            byovdStatus={byovdStatus}
            enforcingWdac={enforcingWdac}
            wdacResult={wdacResult}
            sensorStatus={sensorStatus}
            onRefreshAntiEvasion={refreshAntiEvasion}
            onRefreshByovd={refreshByovdStatus}
            onEnforceWdac={handleEnforceWdac}
            onRefreshSensor={refreshSensorStatus}
            onRefreshProvenance={refreshProvenance}
            onRefreshMemory={refreshMemory}
            onScanMemoryPid={handleScanMemoryPid}
            onRefreshYaraX={refreshYaraX}
            onRunYaraXScan={handleRunYaraXScan}
            onRefreshSigma={refreshSigma}
            onToggleSigmaRule={handleToggleSigmaRule}
            onAddSigmaRule={handleAddSigmaRule}
            onRefreshPersistence={refreshPersistence}
            onRescanPersistence={handleRescanPersistence}
            onLockBaseline={handleLockBaseline}
            onInvestigate={(t, id, ctx) => void handleInvestigate(t, id, ctx, true)}
          />
        )}

        {activeTab === 'mullvad' && (
          <MullvadVpnTab
            status={mullvadStatus}
            loadingStatus={loadingMullvad}
            statusError={mullvadError}
            busyAction={mullvadBusyAction}
            relays={mullvadRelays}
            loadingRelays={loadingRelays}
            desktopStatus={desktopStatus}
            desktopBusyAction={desktopBusyAction}
            splitProxy={splitProxy}
            updatingSplitProxy={updatingSplitProxy}
            splitProxyPac={splitProxyPac}
            onRefreshSplitProxy={refreshSplitProxy}
            onUpdateSplitProxy={handleUpdateSplitProxy}
            onLoadSplitProxyPac={handleLoadSplitProxyPac}
            onRefreshStatus={() => refreshMullvadStatus(false)}
            onRefreshRelays={(force = true) => refreshMullvadRelays(force)}
            onConnect={handleMullvadConnect}
            onDisconnect={handleMullvadDisconnect}
            onReconnect={handleMullvadReconnect}
            onRotateKey={handleMullvadRotateKey}
            onSetLocation={handleMullvadSetLocation}
            onUpdateSettings={handleMullvadUpdateSettings}
            onUpdateDns={handleMullvadUpdateDns}
            onSplitTunnel={handleMullvadSplitTunnel}
            onUpdateThreatDefense={handleMullvadUpdateThreatDefense}
            onToggleAutostart={handleDesktopToggleAutostart}
            onHideToTray={handleDesktopHideToTray}
            onRestartEngine={handleDesktopRestartEngine}
          />
        )}

        {activeTab === 'aisoc' && (
          <AiSocEnterpriseTab
            dossier={activeDossier}
            investigating={investigating}
            detections={detections}
            processes={processes}
            liveEndpoints={networkData?.live_endpoints ?? []}
            policies={policies}
            compilingPolicy={compilingPolicy}
            togglingPolicyId={togglingPolicyId}
            lastCompiled={lastCompiled}
            compileError={compileError}
            alertingConfig={alertingConfig}
            savingAlerting={savingAlerting}
            testingAlerting={testingAlerting}
            lastAlertTest={lastAlertTest}
            aiStatus={aiStatus}
            probingLlm={probingLlm}
            backtestReport={backtestReport}
            runningBacktest={runningBacktest}
            atomicBench={atomicBench}
            runningBench={runningBench}
            forensicsMeta={forensicsMeta}
            exportingForensics={exportingForensics}
            edrTelemetry={edrTelemetry}
            loadingEdrTelemetry={loadingEdrTelemetry}
            onRefreshAiStatus={(probe = false) => void refreshAiStatus(probe)}
            onRunSigmergeBacktest={(req) => void handleRunSigmergeBacktest(req)}
            onRunAtomicBench={() => void handleRunAtomicBench()}
            onExportForensicsMeta={() => void handleExportForensicsMeta()}
            onDownloadForensicsZip={() => void handleDownloadForensicsZip()}
            onRefreshEdrTelemetry={() => void refreshEdrTelemetry()}
            onInvestigate={(t, id, ctx, drawer = false) =>
              void handleInvestigate(t, id, ctx, drawer)
            }
            onCompilePolicy={handleCompilePolicy}
            onTogglePolicy={handleTogglePolicy}
            onSaveAlertingConfig={handleSaveAlertingConfig}
            onSendTestAlert={handleSendTestAlert}
          />
        )}
      </main>

      {/* Institutional Footer */}
      <footer className="border-t border-[#1D2027] bg-[#0B0C0F] px-4 py-2 font-mono text-[10px] text-zinc-500 lg:px-6">
        <div className="mx-auto flex max-w-[1780px] flex-wrap items-center justify-between gap-2">
          <span>
            TRACEBOX v2.0 · 100% PURE RUST · {host.hostname} ({host.local_ip})
          </span>
          <span>
            HOST {desktopStatus?.runtime === 'pure-rust' || desktopStatus?.runtime === 'pure-rust' || desktopStatus?.runtime === 'rust-native' ? 'PURE RUST' : 'WEB DEV'} · IN-PROCESS AXUM 127.0.0.1:5178 · WIRE DPI {wireDpi?.capture_mode === 'RawPacketActive' ? 'RAW JA4' : 'FALLBACK'} · MULLVAD {mullvadStatus?.connected ? (mullvadStatus.hostname || 'CONNECTED').toUpperCase() : 'OFF'} · SHA-256 LEDGER
          </span>
        </div>
      </footer>

      {/* Slide-Over Live AI Dossier Drawer */}
      <DossierDrawer
        open={drawerOpen}
        loading={investigating}
        subjectLabel={drawerSubjectLabel}
        dossier={activeDossier}
        error={dossierError}
        onClose={() => setDrawerOpen(false)}
        onOpenFullTab={() => {
          setDrawerOpen(false)
          setActiveTab('aisoc')
        }}
      />

      {/* Matte-Carbon Toast Stack */}
      {toasts.length > 0 && (
        <div className="fixed bottom-4 right-4 z-50 flex w-80 flex-col gap-2 sm:w-96">
          {toasts.map((t) => (
            <div
              key={t.id}
              className={`obsidian-panel-elevated flex items-start gap-2.5 rounded-md border-l-2 p-3 ${
                t.tone === 'nominal'
                  ? 'border-l-[#4A9670]'
                  : t.tone === 'critical'
                    ? 'border-l-[#D95353]'
                    : t.tone === 'warn'
                      ? 'border-l-[#C9963A]'
                      : 'border-l-zinc-400'
              }`}
            >
              <span className="mt-0.5 shrink-0">
                {t.tone === 'nominal' ? (
                  <CheckCircle2 className="h-4 w-4 text-[#6FB38E]" />
                ) : t.tone === 'critical' || t.tone === 'warn' ? (
                  <AlertCircle
                    className={`h-4 w-4 ${
                      t.tone === 'critical' ? 'text-[#E06464]' : 'text-[#D4A24C]'
                    }`}
                  />
                ) : (
                  <Info className="h-4 w-4 text-zinc-300" />
                )}
              </span>
              <div className="min-w-0 flex-1">
                <div className="text-xs font-semibold text-zinc-100">{t.title}</div>
                {t.detail && (
                  <div className="mt-0.5 text-[11px] leading-snug text-zinc-400">{t.detail}</div>
                )}
              </div>
              <button
                type="button"
                onClick={() => setToasts((prev) => prev.filter((item) => item.id !== t.id))}
                className="text-zinc-500 hover:text-zinc-300 cursor-pointer"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

export default App
