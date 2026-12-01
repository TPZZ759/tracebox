import { useMemo, useState } from 'react'
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Code2,
  Copy,
  Cpu,
  FileCode2,
  FileSearch,
  Fingerprint,
  FolderSearch,
  GitBranch,
  Globe,
  HardDrive,
  Layers,
  Loader2,
  Lock,
  Plus,
  Power,
  Radar,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  X,
  XCircle,
} from 'lucide-react'
import type {
  AntiEvasionOverview,
  ByovdStatusResponse,
  EnforceWdacResponse,
  LiveProcess,
  MemoryOverview,
  MemoryRegionFinding,
  MemoryScanResult,
  PersistenceResponse,
  ProvenanceEdge,
  ProvenanceGraphResponse,
  ProvenanceNode,
  ProvenanceTaintedChain,
  SensorStatusSnapshot,
  SigmaStatus,
  SubjectType,
  ThreatHuntSubView,
  YaraXScanResult,
  YaraXStatus,
} from '../types'
import {
  copyText,
  formatDateTime,
  formatDetailValue,
  formatTimeShort,
  riskBarClass,
  riskColorHex,
  severityBadgeClass,
  truncateText,
} from '../utils'

interface ThreatHuntTabProps {
  subView: ThreatHuntSubView
  onChangeSubView: (view: ThreatHuntSubView) => void
  processes: LiveProcess[]
  provenance: ProvenanceGraphResponse | null
  loadingProvenance: boolean
  memoryOverview: MemoryOverview | null
  loadingMemory: boolean
  scanningMemPid: number | null
  lastMemScan: MemoryScanResult | null
  yaraxStatus: YaraXStatus | null
  loadingYaraX: boolean
  runningYaraX: boolean
  lastYaraXScan: YaraXScanResult | null
  sigmaStatus: SigmaStatus | null
  loadingSigma: boolean
  togglingSigmaId: string | null
  addingSigma: boolean
  persistence: PersistenceResponse | null
  loadingPersistence: boolean
  rescanningPersistence: boolean
  lockingBaseline: boolean
  onRefreshProvenance: () => Promise<void>
  onRefreshMemory: () => Promise<void>
  onScanMemoryPid: (pid: number) => Promise<MemoryScanResult | null>
  onRefreshYaraX: () => Promise<void>
  onRunYaraXScan: (
    targetType: 'file' | 'pid' | 'directory',
    target: string | number,
  ) => Promise<YaraXScanResult | null>
  onRefreshSigma: () => Promise<void>
  onToggleSigmaRule: (ruleId: string) => Promise<void>
  onAddSigmaRule: (yamlContent: string) => Promise<boolean>
  onRefreshPersistence: () => Promise<void>
  onRescanPersistence: () => Promise<void>
  onLockBaseline: () => Promise<void>
  antiEvasion?: AntiEvasionOverview | null
  byovdStatus?: ByovdStatusResponse | null
  enforcingWdac?: boolean
  wdacResult?: EnforceWdacResponse | null
  sensorStatus?: SensorStatusSnapshot | null
  onRefreshAntiEvasion?: () => Promise<void>
  onRefreshByovd?: () => Promise<void>
  onEnforceWdac?: (dryRun: boolean) => Promise<void>
  onRefreshSensor?: () => Promise<void>
  onInvestigate: (
    subjectType: SubjectType,
    subjectId: string,
    context: Record<string, unknown>,
  ) => void
}

const DEFAULT_SIGMA_YAML = `title: Custom Suspicious PowerShell Staging Execution
id: tracebox-custom-ps-staging-001
status: experimental
level: high
description: Detects PowerShell invoking encoded staging or web download cradles targeting local archives.
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith:
      - '\\powershell.exe'
      - '\\pwsh.exe'
    CommandLine|contains:
      - 'DownloadString'
      - 'Invoke-WebRequest'
      - 'FromBase64String'
  condition: selection
tags:
  - attack.execution
  - attack.t1059.001
`

function taintBadgeClass(taint: string): string {
  const t = taint.toUpperCase()
  if (
    t.includes('CANARY') ||
    t.includes('RWX') ||
    t.includes('REFLECTIVE') ||
    t.includes('MALWARE') ||
    t.includes('INJECTION')
  ) {
    return 'border-[#442328] bg-[#1E1416] text-[#E06464]'
  }
  if (
    t.includes('LOLBIN') ||
    t.includes('UNSIGNED') ||
    t.includes('EGRESS') ||
    t.includes('ENTROPY') ||
    t.includes('STAGING') ||
    t.includes('SENSITIVE')
  ) {
    return 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
  }
  return 'border-[#272C35] bg-[#14171D] text-zinc-300'
}

function taintChipColorHex(taint: string): { bg: string; border: string; text: string } {
  const t = taint.toUpperCase()
  if (
    t.includes('CANARY') ||
    t.includes('RWX') ||
    t.includes('REFLECTIVE') ||
    t.includes('INJECTION')
  ) {
    return { bg: '#1E1416', border: '#552930', text: '#E06464' }
  }
  if (
    t.includes('LOLBIN') ||
    t.includes('UNSIGNED') ||
    t.includes('EGRESS') ||
    t.includes('ENTROPY') ||
    t.includes('STAGING')
  ) {
    return { bg: '#1C1812', border: '#4A3A22', text: '#D4A24C' }
  }
  return { bg: '#14171D', border: '#2A303B', text: '#9EA6B3' }
}

function accentForProvenanceNode(node: ProvenanceNode): string {
  const taints = node.taints.map((t) => t.toUpperCase())
  if (
    node.risk_score >= 75 ||
    taints.some((t) => t.includes('CANARY') || t.includes('RWX') || t.includes('REFLECTIVE'))
  ) {
    return '#D95353'
  }
  if (node.risk_score >= 40 || taints.length > 0) {
    return '#C9963A'
  }
  if (node.type === 'canary' || node.signature_status === 'VALID_SIGNED') {
    return '#4A9670'
  }
  return '#6E7785'
}

function colorForProvenanceEdge(edge: ProvenanceEdge, fromAccent: string, toAccent: string): string {
  const rel = edge.relation.toUpperCase()
  const sev = (edge.severity ?? '').toLowerCase()
  if (
    rel.includes('CANARY') ||
    sev === 'critical' ||
    sev === 'high' ||
    fromAccent === '#D95353' ||
    toAccent === '#D95353'
  ) {
    return '#D95353'
  }
  if (
    rel.includes('WROTE') ||
    rel.includes('DNS') ||
    edge.rarity_score >= 0.75 ||
    sev === 'medium' ||
    fromAccent === '#C9963A' ||
    toAccent === '#C9963A'
  ) {
    return '#C9963A'
  }
  if (rel.includes('CONNECT')) {
    return '#7B8596'
  }
  return '#545D6B'
}

export function ThreatHuntTab(props: ThreatHuntTabProps) {
  const {
    subView,
    onChangeSubView,
    processes,
    provenance,
    loadingProvenance,
    memoryOverview,
    loadingMemory,
    scanningMemPid,
    lastMemScan,
    yaraxStatus,
    loadingYaraX,
    runningYaraX,
    lastYaraXScan,
    sigmaStatus,
    loadingSigma,
    togglingSigmaId,
    addingSigma,
    persistence,
    loadingPersistence,
    rescanningPersistence,
    lockingBaseline,
    onRefreshProvenance,
    onRefreshMemory,
    onScanMemoryPid,
    onRefreshYaraX,
    onRunYaraXScan,
    onRefreshSigma,
    onToggleSigmaRule,
    onAddSigmaRule,
    onRefreshPersistence,
    onRescanPersistence,
    onLockBaseline,
    antiEvasion,
    byovdStatus,
    enforcingWdac,
    wdacResult,
    sensorStatus,
    onRefreshAntiEvasion,
    onRefreshByovd,
    onEnforceWdac,
    onRefreshSensor,
    onInvestigate,
  } = props

  const taintedChainCount = provenance?.tainted_chains.length ?? 0
  const memYaraHits =
    (memoryOverview?.rwx_violations ?? 0) +
    (memoryOverview?.reflective_pe_hits ?? 0) +
    (yaraxStatus?.total_matches ?? 0)
  const sigmaHits = sigmaStatus?.total_hits ?? 0
  const sigmaRules = sigmaStatus?.rules_loaded ?? 0
  const hardeningPct = persistence?.hardening.score_pct ?? 0
  const driftCount = persistence?.drift_count ?? 0

  return (
    <div className="space-y-4">
      {/* Unified Frontier Threat Hunt Header & 4 Sub-View Switcher */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
          <div className="flex items-center gap-2.5">
            <Radar className="h-4 w-4 text-zinc-400" />
            <div>
              <h2 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                Threat Hunt &amp; Causal Provenance · Frontier v3.0 Defense Suite
              </h2>
              <p className="font-mono text-[10px] text-zinc-500">
                TEMPORAL PROVENANCE DAG · WIN32 VIRTUALQUERYEX · RUST YARA-X · COMMUNITY SIGMA YAML · WINDOWS ASEP &amp; HARDENING
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-1 rounded-md border border-[#22262E] bg-[#0A0B0D] p-0.5">
            <SubViewButton
              active={subView === 'provenance'}
              onClick={() => onChangeSubView('provenance')}
              icon={<GitBranch className="h-3.5 w-3.5" />}
              label="Provenance & Taint Graph"
              badge={
                taintedChainCount > 0
                  ? `${taintedChainCount} CHAIN`
                  : provenance
                    ? `${provenance.stats.total_nodes}N`
                    : undefined
              }
              tone={taintedChainCount > 0 ? 'critical' : 'neutral'}
            />
            <SubViewButton
              active={subView === 'memory'}
              onClick={() => onChangeSubView('memory')}
              icon={<Cpu className="h-3.5 w-3.5" />}
              label="Memory & YARA-X"
              badge={
                memYaraHits > 0
                  ? `${memYaraHits} HIT`
                  : yaraxStatus
                    ? `${yaraxStatus.rules_loaded}R`
                    : undefined
              }
              tone={memYaraHits > 0 ? 'critical' : 'nominal'}
            />
            <SubViewButton
              active={subView === 'sigma'}
              onClick={() => onChangeSubView('sigma')}
              icon={<FileCode2 className="h-3.5 w-3.5" />}
              label="Community Sigma"
              badge={sigmaHits > 0 ? `${sigmaHits} HIT` : sigmaRules > 0 ? `${sigmaRules}R` : undefined}
              tone={sigmaHits > 0 ? 'warn' : 'nominal'}
            />
            <SubViewButton
              active={subView === 'persistence'}
              onClick={() => onChangeSubView('persistence')}
              icon={<ShieldCheck className="h-3.5 w-3.5" />}
              label="Persistence & Hardening"
              badge={
                driftCount > 0
                  ? `${driftCount} DRIFT`
                  : persistence
                    ? `${hardeningPct}%`
                    : undefined
              }
              tone={
                driftCount > 0
                  ? 'warn'
                  : persistence && hardeningPct >= 70
                    ? 'nominal'
                    : persistence
                      ? 'warn'
                      : 'neutral'
              }
            />
          </div>
        </div>
      </section>

      {subView === 'provenance' && (
        <ProvenanceSubView
          graph={provenance}
          loading={loadingProvenance}
          onRefresh={onRefreshProvenance}
          onJumpMemoryScan={(pid) => {
            onChangeSubView('memory')
            void onScanMemoryPid(pid)
          }}
          onInvestigate={onInvestigate}
        />
      )}

      {subView === 'memory' && (
        <MemoryAndYaraSubView
          processes={processes}
          memoryOverview={memoryOverview}
          loadingMemory={loadingMemory}
          scanningMemPid={scanningMemPid}
          lastMemScan={lastMemScan}
          yaraxStatus={yaraxStatus}
          loadingYaraX={loadingYaraX}
          runningYaraX={runningYaraX}
          lastYaraXScan={lastYaraXScan}
          antiEvasion={antiEvasion}
          onRefreshAntiEvasion={onRefreshAntiEvasion}
          onRefreshMemory={onRefreshMemory}
          onScanMemoryPid={onScanMemoryPid}
          onRefreshYaraX={onRefreshYaraX}
          onRunYaraXScan={onRunYaraXScan}
          onInvestigate={onInvestigate}
        />
      )}

      {subView === 'sigma' && (
        <SigmaSubView
          sigmaStatus={sigmaStatus}
          loading={loadingSigma}
          togglingRuleId={togglingSigmaId}
          addingRule={addingSigma}
          sensorStatus={sensorStatus}
          onRefreshSensor={onRefreshSensor}
          onRefresh={onRefreshSigma}
          onToggleRule={onToggleSigmaRule}
          onAddRule={onAddSigmaRule}
          onInvestigate={onInvestigate}
        />
      )}

      {subView === 'persistence' && (
        <PersistenceAndHardeningSubView
          persistence={persistence}
          loading={loadingPersistence}
          rescanning={rescanningPersistence}
          lockingBaseline={lockingBaseline}
          byovdStatus={byovdStatus}
          enforcingWdac={enforcingWdac}
          wdacResult={wdacResult}
          onRefreshByovd={onRefreshByovd}
          onEnforceWdac={onEnforceWdac}
          onRefresh={onRefreshPersistence}
          onRescan={onRescanPersistence}
          onLockBaseline={onLockBaseline}
          onInvestigate={onInvestigate}
        />
      )}
    </div>
  )
}

/* ============================================================================
 * SUB-VIEW A: Causal Provenance & Taint Graph (SVG DAG + Tainted Kill-Chains)
 * ========================================================================== */

interface PositionedDagNode {
  node: ProvenanceNode
  col: number
  x: number
  y: number
  accent: string
}

const DAG_NODE_W = 214
const DAG_NODE_H = 72

function ProvenanceSubView({
  graph,
  loading,
  onRefresh,
  onJumpMemoryScan,
  onInvestigate,
}: {
  graph: ProvenanceGraphResponse | null
  loading: boolean
  onRefresh: () => Promise<void>
  onJumpMemoryScan: (pid: number) => void
  onInvestigate: (
    subjectType: SubjectType,
    subjectId: string,
    context: Record<string, unknown>,
  ) => void
}) {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null)
  const [focusedChainId, setFocusedChainId] = useState<string | null>(null)
  const [showAllNodes, setShowAllNodes] = useState(false)

  const focusedChain = useMemo(
    () => graph?.tainted_chains.find((c) => c.chain_id === focusedChainId) ?? null,
    [graph, focusedChainId],
  )

  const focusedNodeSet = useMemo(() => {
    if (!focusedChain) return null
    return new Set(focusedChain.node_ids)
  }, [focusedChain])

  const layout = useMemo(() => {
    const allNodes = graph?.nodes ?? []
    const allEdges = graph?.edges ?? []

    let visibleNodes = allNodes
    if (focusedNodeSet && focusedNodeSet.size > 0) {
      // Zoom cleanly into the focused kill-chain (plus direct causal edges inside it)
      visibleNodes = allNodes.filter((n) => focusedNodeSet.has(n.id))
      if (visibleNodes.length === 0) visibleNodes = allNodes
    } else if (!showAllNodes) {
      // Default widescreen view: prioritize nodes in top tainted multi-hop chains + highest-risk connected nodes (<= 14 nodes)
      const priorityIds = new Set<string>()
      for (const ch of (graph?.tainted_chains ?? []).slice(0, 4)) {
        for (const nid of ch.node_ids) {
          if (priorityIds.size < 14) priorityIds.add(nid)
        }
      }
      const ranked = [...allNodes].sort(
        (a, b) => b.risk_score - a.risk_score || b.taints.length - a.taints.length,
      )
      for (const n of ranked) {
        if (priorityIds.size >= 14) break
        priorityIds.add(n.id)
      }
      visibleNodes = allNodes.filter((n) => priorityIds.has(n.id))
      if (visibleNodes.length === 0) visibleNodes = allNodes
    }

    const cappedNodes = visibleNodes.slice(0, showAllNodes ? 32 : 16)
    const nodeMap = new Map<string, ProvenanceNode>()
    for (const n of cappedNodes) nodeMap.set(n.id, n)

    const validEdges = allEdges.filter((e) => nodeMap.has(e.source) && nodeMap.has(e.target) && e.source !== e.target)

    // Topological longest-path layer assignment (cycle-safe)
    const outAdj = new Map<string, string[]>()
    const inDeg = new Map<string, number>()
    for (const n of cappedNodes) {
      outAdj.set(n.id, [])
      inDeg.set(n.id, 0)
    }
    for (const e of validEdges) {
      outAdj.get(e.source)?.push(e.target)
      inDeg.set(e.target, (inDeg.get(e.target) ?? 0) + 1)
    }

    const depth = new Map<string, number>()
    const queue: string[] = []
    for (const n of cappedNodes) {
      if ((inDeg.get(n.id) ?? 0) === 0) {
        depth.set(n.id, 0)
        queue.push(n.id)
      }
    }

    let safety = 0
    while (queue.length > 0 && safety < 1000) {
      safety += 1
      const cur = queue.shift()!
      const curD = depth.get(cur) ?? 0
      for (const nxt of outAdj.get(cur) ?? []) {
        const nextD = Math.min(4, curD + 1)
        if (nextD > (depth.get(nxt) ?? -1)) {
          depth.set(nxt, nextD)
        }
        const rem = (inDeg.get(nxt) ?? 1) - 1
        inDeg.set(nxt, rem)
        if (rem <= 0) queue.push(nxt)
      }
    }

    // Fallback depth for any node inside a cycle or isolated artifact
    for (const n of cappedNodes) {
      if (!depth.has(n.id)) {
        const t = n.type.toLowerCase()
        if (t === 'endpoint' || t === 'ip' || t === 'network' || t === 'dns' || t === 'domain') {
          depth.set(n.id, 2)
        } else if (t === 'canary' || t === 'file') {
          depth.set(n.id, 1)
        } else {
          depth.set(n.id, 0)
        }
      }
    }

    // Push pure leaf non-process artifacts at least to col 1 when parents exist
    const maxObservedDepth = Math.max(1, ...Array.from(depth.values()))
    const buckets = new Map<number, ProvenanceNode[]>()
    for (const n of cappedNodes) {
      let col = depth.get(n.id) ?? 0
      const t = n.type.toLowerCase()
      if ((t === 'endpoint' || t === 'ip' || t === 'network' || t === 'dns' || t === 'domain') && col === 0) {
        col = Math.min(3, maxObservedDepth)
      }
      const list = buckets.get(col) ?? []
      list.push(n)
      buckets.set(col, list)
    }

    const sortedCols = Array.from(buckets.keys()).sort((a, b) => a - b)
    // Remap sparse columns densely 0..K-1 across full widescreen canvas
    const colCount = Math.max(2, sortedCols.length)
    const width = Math.max(1220, colCount * 290)
    const padX = 28
    const usableW = width - padX * 2 - DAG_NODE_W
    const colXs = new Map<number, number>()
    sortedCols.forEach((rawCol, idx) => {
      const frac = sortedCols.length <= 1 ? 0 : idx / (sortedCols.length - 1)
      colXs.set(rawCol, padX + frac * usableW)
    })

    // Sort nodes within each column by risk desc so critical chains stay aligned near top
    let maxRows = 2
    for (const col of sortedCols) {
      const list = buckets.get(col) ?? []
      list.sort((a, b) => b.risk_score - a.risk_score || b.taints.length - a.taints.length)
      if (list.length > maxRows) maxRows = list.length
    }

    const topPad = 42
    const bottomPad = 24
    const rowStep = 86
    const height = Math.max(260, topPad + bottomPad + maxRows * rowStep)

    const positioned: PositionedDagNode[] = []
    const byId = new Map<string, PositionedDagNode>()

    for (const col of sortedCols) {
      const list = buckets.get(col) ?? []
      const availH = height - topPad - bottomPad
      const naturalStep = list.length > 1 ? Math.min(rowStep, availH / list.length) : rowStep
      const colBlockH = list.length * naturalStep
      const startY =
        list.length <= 2
          ? topPad + 24
          : topPad + Math.max(0, Math.min(90, (availH - colBlockH) / 2))
      const x = colXs.get(col) ?? padX
      list.forEach((node, idx) => {
        const y = startY + idx * naturalStep
        const pn: PositionedDagNode = {
          node,
          col,
          x,
          y,
          accent: accentForProvenanceNode(node),
        }
        positioned.push(pn)
        byId.set(node.id, pn)
      })
    }

    return { positioned, byId, validEdges, sortedCols, colXs, width, height }
  }, [graph, showAllNodes, focusedNodeSet])

  const inspectedNode = useMemo(() => {
    if (!graph || graph.nodes.length === 0) return null
    if (selectedNodeId) {
      const found = graph.nodes.find((n) => n.id === selectedNodeId)
      if (found) return found
    }
    const highestRisk = [...graph.nodes].sort(
      (a, b) => b.risk_score - a.risk_score || b.taints.length - a.taints.length,
    )[0]
    return highestRisk ?? graph.nodes[0]
  }, [graph, selectedNodeId])

  const triggerNodeInvestigate = (node: ProvenanceNode) => {
    const t = node.type.toLowerCase()
    if (t === 'process') {
      onInvestigate('process', String(node.pid ?? node.label), {
        provenance_node: node,
        taints: node.taints,
        risk_score: node.risk_score,
        rarity_score: node.rarity_score,
        signature_status: node.signature_status,
        signer: node.signer,
        ...(node.details ?? {}),
      })
    } else if (t === 'endpoint' || t === 'ip' || t === 'network') {
      onInvestigate('ip', node.label, {
        ip: node.label,
        provenance_node: node,
        taints: node.taints,
        risk_score: node.risk_score,
        ...(node.details ?? {}),
      })
    } else {
      onInvestigate('detection', node.id, {
        title: `Provenance Node · ${node.label}`,
        node_type: node.type,
        taints: node.taints,
        risk_score: node.risk_score,
        rarity_score: node.rarity_score,
        ...(node.details ?? {}),
      })
    }
  }

  const triggerChainInvestigate = (chain: ProvenanceTaintedChain) => {
    onInvestigate('detection', chain.chain_id, {
      title: `Multi-Hop Tainted Chain · ${chain.root_process}`,
      summary: chain.summary,
      root_process: chain.root_process,
      hop_count: chain.hop_count,
      rarity_score: chain.rarity_score,
      risk_score: chain.risk_score,
      taints: chain.taints,
      mitre_techniques: chain.mitre_techniques,
      node_ids: chain.node_ids,
    })
  }

  const stats = graph?.stats ?? {
    total_nodes: 0,
    total_edges: 0,
    tainted_nodes: 0,
    multi_hop_chains: 0,
  }

  return (
    <div className="space-y-4">
      {/* KPI Strip */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="grid grid-cols-2 divide-y divide-[#1D2027] bg-[#0B0C0F] sm:grid-cols-4 sm:divide-x sm:divide-y-0">
          <MiniStatCell
            label="PROVENANCE NODES"
            value={String(stats.total_nodes)}
            sub="CAUSAL ENTITIES TRACKED"
            dot="nominal"
          />
          <MiniStatCell
            label="CAUSAL EDGES"
            value={String(stats.total_edges)}
            sub="SPAWN · CANARY · FILE · DNS · NET"
            dot="neutral"
          />
          <MiniStatCell
            label="TAINTED NODES"
            value={String(stats.tainted_nodes)}
            sub="FORWARD TAINT PROPAGATION"
            dot={stats.tainted_nodes > 0 ? 'warn' : 'nominal'}
          />
          <MiniStatCell
            label="TAINTED KILL-CHAINS"
            value={String(stats.multi_hop_chains)}
            sub="NODOZE RARITY SCORED"
            dot={stats.multi_hop_chains > 0 ? 'critical' : 'nominal'}
          />
        </div>
        {(graph?.graph_memory_bytes != null ||
          graph?.folded_motif_count != null ||
          graph?.wl_baseline_size != null) && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#1E222A] bg-[#0B0D10] px-4 py-1.5 font-mono text-[9.5px] text-zinc-400">
            <span>
              RETENTION WINDOW: {graph?.retention_window_hours ?? 24}h · MOTIF-FOLDED:{' '}
              {graph?.folded_motif_count ?? 0} · WL BASELINE: {graph?.wl_baseline_size ?? 0}
            </span>
            <span className="tabular-nums">
              GRAPH RAM: {((graph?.graph_memory_bytes ?? 0) / 1024).toFixed(1)} KB · ATTACK STORIES:{' '}
              {graph?.attack_stories?.length ?? 0}
            </span>
          </div>
        )}
      </section>

      {/* Temporal Provenance DAG SVG Canvas */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <GitBranch className="h-3.5 w-3.5 text-zinc-400" />
            <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
              Temporal Causal Provenance DAG · NoDoze Rarity &amp; Forward Taint Tracking
            </h3>
            <span className="rounded border border-[#272C35] bg-[#0B0D10] px-1.5 py-0.5 font-mono text-[9.5px] text-zinc-400 tabular-nums">
              {layout.positioned.length} SHOWN · {layout.validEdges.length} EDGES
            </span>
            {focusedChain && (
              <span className="inline-flex items-center gap-1 rounded border border-[#442328] bg-[#1E1416] px-2 py-0.5 font-mono text-[9.5px] text-[#E06464]">
                <span>CHAIN FOCUS: {focusedChain.root_process}</span>
                <button
                  type="button"
                  onClick={() => setFocusedChainId(null)}
                  className="hover:text-white cursor-pointer"
                  title="Clear chain highlight"
                >
                  <X className="h-3 w-3" />
                </button>
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2 font-mono text-[10px]">
            <button
              type="button"
              onClick={() => {
                setFocusedChainId(null)
                setShowAllNodes((v) => !v)
              }}
              className={`rounded border px-2 py-1 text-[10px] transition-colors cursor-pointer ${
                !showAllNodes && !focusedChain
                  ? 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                  : 'border-[#272C35] bg-[#14171D] text-zinc-400 hover:text-zinc-200'
              }`}
            >
              {showAllNodes ? `ALL NODES (${Math.min(32, graph?.nodes.length ?? 0)})` : 'TOP KILL-CHAINS'}
            </button>
            <button
              type="button"
              disabled={loading}
              onClick={onRefresh}
              className="flex items-center gap-1.5 rounded border border-[#2B303A] bg-[#181C23] px-2.5 py-1 text-[10px] text-zinc-300 hover:bg-[#222731] hover:text-zinc-100 disabled:opacity-50 cursor-pointer"
            >
              <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} />
              <span>SYNC GRAPH</span>
            </button>
          </div>
        </div>

        <div className="relative max-h-[480px] overflow-auto bg-[#0B0D10] px-4 py-3">
          {layout.positioned.length === 0 ? (
            <div className="flex h-[260px] flex-col items-center justify-center gap-2 font-mono text-xs text-zinc-500">
              <GitBranch className="h-5 w-5 text-zinc-600" />
              <span>
                {loading
                  ? 'Building real-time causal provenance DAG from Sysmon, SACL & Process telemetry…'
                  : 'Waiting for causal provenance events from /api/tracebox/v3/provenance/graph…'}
              </span>
            </div>
          ) : (
            <svg
              viewBox={`0 0 ${layout.width} ${layout.height}`}
              width="100%"
              style={{ minWidth: '960px', height: `${Math.min(Math.max(layout.height, 260), 1600)}px` }}
              className="mx-auto block select-none"
              role="img"
              aria-label="Causal Temporal Provenance DAG with taint propagation"
            >
              <defs>
                <marker id="dag-arrow-slate" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
                  <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#646E7E" />
                </marker>
                <marker id="dag-arrow-ochre" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
                  <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#C9963A" />
                </marker>
                <marker id="dag-arrow-crimson" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
                  <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#D95353" />
                </marker>
              </defs>

              {/* Layer Headers */}
              {layout.sortedCols.map((col, idx) => (
                <text
                  key={col}
                  x={(layout.colXs.get(col) ?? 24) + 2}
                  y={20}
                  fill="#626A78"
                  fontSize="9"
                  fontFamily="JetBrains Mono, monospace"
                  fontWeight="600"
                  letterSpacing="0.9"
                >
                  {idx === 0
                    ? 'HOP 0 · ORIGIN / PARENT'
                    : idx === layout.sortedCols.length - 1
                      ? `HOP ${idx} · ARTIFACTS / EGRESS`
                      : `HOP ${idx} · PROPAGATED LINEAGE`}
                </text>
              ))}

              {/* Causal Directional Edges */}
              {layout.validEdges.map((edge) => {
                const from = layout.byId.get(edge.source)
                const to = layout.byId.get(edge.target)
                if (!from || !to) return null

                const sameOrBackward = to.x <= from.x
                const x1 = sameOrBackward ? from.x + DAG_NODE_W / 2 : from.x + DAG_NODE_W
                const y1 = sameOrBackward ? from.y + DAG_NODE_H : from.y + DAG_NODE_H / 2
                const x2 = sameOrBackward ? to.x + DAG_NODE_W / 2 : to.x
                const y2 = sameOrBackward ? to.y : to.y + DAG_NODE_H / 2

                const pathD = sameOrBackward
                  ? `M ${x1} ${y1} C ${x1} ${y1 + 28}, ${x2} ${y2 - 28}, ${x2} ${y2 - 3}`
                  : (() => {
                      const dx = Math.max(36, Math.abs(x2 - x1) * 0.45)
                      return `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2 - 4} ${y2}`
                    })()

                const inFocusedChain =
                  !focusedNodeSet ||
                  (focusedNodeSet.has(edge.source) && focusedNodeSet.has(edge.target))
                const relatedToSelection =
                  !selectedNodeId ||
                  edge.source === selectedNodeId ||
                  edge.target === selectedNodeId
                const highlighted = inFocusedChain && relatedToSelection

                const color = colorForProvenanceEdge(edge, from.accent, to.accent)
                const markerId =
                  color === '#D95353'
                    ? 'url(#dag-arrow-crimson)'
                    : color === '#C9963A'
                      ? 'url(#dag-arrow-ochre)'
                      : 'url(#dag-arrow-slate)'

                const midX = (x1 + x2) / 2
                const midY = (y1 + y2) / 2
                const edgeLabel = `${edge.relation}${edge.rarity_score > 0 ? ` · ${edge.rarity_score.toFixed(2)}` : ''}`

                return (
                  <g key={edge.id} opacity={highlighted ? 1 : 0.18}>
                    <path
                      d={pathD}
                      fill="none"
                      stroke={color}
                      strokeOpacity="0.24"
                      strokeWidth="1.5"
                    />
                    <path
                      d={pathD}
                      fill="none"
                      stroke={color}
                      strokeOpacity="0.88"
                      strokeWidth={color === '#D95353' ? '1.5' : '1.25'}
                      markerEnd={markerId}
                      className={color === '#D95353' ? 'svg-flow-dash-fast' : 'svg-flow-dash'}
                    />
                    {highlighted && (
                      <g transform={`translate(${midX}, ${midY})`}>
                        <rect
                          x={-Math.min(62, edgeLabel.length * 3 + 7)}
                          y={-7.5}
                          width={Math.min(124, edgeLabel.length * 6 + 14)}
                          height={15}
                          rx={3}
                          fill="#111317"
                          stroke={color === '#D95353' ? '#442328' : '#252A33'}
                          strokeWidth="0.8"
                        />
                        <text
                          textAnchor="middle"
                          y={2.5}
                          fill={color === '#D95353' ? '#E06464' : color === '#C9963A' ? '#D4A24C' : '#9AA2B1'}
                          fontSize="7.4"
                          fontFamily="JetBrains Mono, monospace"
                          fontWeight="600"
                        >
                          {truncateText(edgeLabel, 19)}
                        </text>
                      </g>
                    )}
                  </g>
                )
              })}

              {/* Flat Architectural DAG Nodes */}
              {layout.positioned.map(({ node, x, y, accent }) => {
                const isSelected = inspectedNode?.id === node.id
                const dimmed = focusedNodeSet != null && !focusedNodeSet.has(node.id)
                const visibleTaints = node.taints.slice(0, 2)

                return (
                  <g
                    key={node.id}
                    transform={`translate(${x}, ${y})`}
                    opacity={dimmed ? 0.25 : 1}
                    onClick={() => setSelectedNodeId(node.id)}
                    className="cursor-pointer"
                  >
                    <rect
                      x={0}
                      y={0}
                      width={DAG_NODE_W}
                      height={DAG_NODE_H}
                      rx={5}
                      fill={isSelected ? '#191D24' : '#13161B'}
                      stroke={isSelected ? '#D4D8DF' : accent === '#D95353' ? '#442328' : '#262B35'}
                      strokeWidth={isSelected ? '1.4' : '1'}
                    />
                    <rect
                      x={0.5}
                      y={0.5}
                      width={3}
                      height={DAG_NODE_H - 1}
                      rx={1.5}
                      fill={accent}
                    />

                    {/* Type + PID header */}
                    <text
                      x={10}
                      y={15}
                      fill="#7A8291"
                      fontSize="7.8"
                      fontFamily="JetBrains Mono, monospace"
                      fontWeight="600"
                      letterSpacing="0.5"
                    >
                      {truncateText(
                        `${node.type.toUpperCase()}${node.pid != null ? ` · PID ${node.pid}` : ''}`,
                        22,
                      )}
                    </text>

                    {/* Risk & Rarity badge top-right */}
                    <g transform={`translate(${DAG_NODE_W - 60}, 6)`}>
                      <rect
                        x={0}
                        y={0}
                        width={52}
                        height={13}
                        rx={2.5}
                        fill="#0B0D10"
                        stroke="#252A33"
                        strokeWidth="0.8"
                      />
                      <text
                        x={26}
                        y={9.5}
                        textAnchor="middle"
                        fill={riskColorHex(node.risk_score)}
                        fontSize="7.8"
                        fontFamily="JetBrains Mono, monospace"
                        fontWeight="700"
                      >
                        {`R${Math.round(node.risk_score)}${node.rarity_score != null ? ` · ${node.rarity_score.toFixed(1)}` : ''}`}
                      </text>
                    </g>

                    {/* Main Label */}
                    <text
                      x={10}
                      y={34}
                      fill="#ECEEF2"
                      fontSize="11"
                      fontFamily="Inter, sans-serif"
                      fontWeight="600"
                    >
                      {truncateText(node.label, 25)}
                    </text>

                    {/* Propagated Taint Micro-Chips or Sublabel */}
                    {visibleTaints.length > 0 ? (
                      <g transform="translate(10, 44)">
                        {visibleTaints.map((taint, tIdx) => {
                          const chip = taintChipColorHex(taint)
                          const chipW = 94
                          const offsetX = tIdx * 98
                          return (
                            <g key={taint} transform={`translate(${offsetX}, 0)`}>
                              <rect
                                x={0}
                                y={0}
                                width={chipW}
                                height={16}
                                rx={2.5}
                                fill={chip.bg}
                                stroke={chip.border}
                                strokeWidth="0.8"
                              />
                              <text
                                x={chipW / 2}
                                y={10.8}
                                textAnchor="middle"
                                fill={chip.text}
                                fontSize="7.2"
                                fontFamily="JetBrains Mono, monospace"
                                fontWeight="600"
                              >
                                {truncateText(taint.toUpperCase(), 14)}
                              </text>
                            </g>
                          )
                        })}
                      </g>
                    ) : (
                      <text
                        x={10}
                        y={54}
                        fill="#7E8796"
                        fontSize="8.4"
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {truncateText(node.sublabel || node.id, 30)}
                      </text>
                    )}
                  </g>
                )
              })}
            </svg>
          )}
        </div>

        {/* Clickable Node Forensic Strip */}
        {inspectedNode && (
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#1E222A] bg-[#101216] px-4 py-2.5 font-mono text-[11px]">
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <span className="flex items-center gap-1.5 font-semibold text-zinc-100">
                {provenanceNodeIcon(inspectedNode.type)}
                <span>{inspectedNode.label}</span>
              </span>
              <span className="rounded border border-[#272C35] bg-[#181B20] px-1.5 py-0.5 text-[9.5px] text-zinc-400 uppercase">
                {inspectedNode.type}
              </span>
              <span className="rounded border border-[#22262E] bg-[#0B0D10] px-2 py-0.5 text-[10px] text-zinc-300 tabular-nums">
                RISK <span style={{ color: riskColorHex(inspectedNode.risk_score) }} className="font-semibold">{Math.round(inspectedNode.risk_score)}</span>
              </span>
              {inspectedNode.rarity_score != null && (
                <span className="rounded border border-[#22262E] bg-[#0B0D10] px-2 py-0.5 text-[10px] text-zinc-300 tabular-nums">
                  RARITY <span className="text-[#D4A24C] font-semibold">{inspectedNode.rarity_score.toFixed(2)}</span>
                </span>
              )}
              {inspectedNode.pid != null && (
                <span className="rounded border border-[#22262E] bg-[#0B0D10] px-2 py-0.5 text-[10px] text-zinc-300 tabular-nums">
                  PID {inspectedNode.pid}
                </span>
              )}
              {inspectedNode.signature_status && (
                <span className="rounded border border-[#22262E] bg-[#0B0D10] px-2 py-0.5 text-[10px] text-zinc-300">
                  SIG {inspectedNode.signature_status}
                </span>
              )}
              {inspectedNode.taints.map((t) => (
                <span
                  key={t}
                  className={`rounded border px-1.5 py-0.5 text-[9.5px] font-semibold ${taintBadgeClass(t)}`}
                >
                  {t}
                </span>
              ))}
              {inspectedNode.details &&
                Object.entries(inspectedNode.details)
                  .filter(
                    ([k, v]) =>
                      !['pid', 'ppid', 'signature_status', 'signer', 'stage'].includes(k) &&
                      v !== null &&
                      v !== undefined &&
                      v !== '' &&
                      !(Array.isArray(v) && v.length === 0),
                  )
                  .slice(0, 3)
                  .map(([k, v]) => (
                    <span
                      key={k}
                      className="rounded border border-[#22262E] bg-[#0B0D10] px-2 py-0.5 text-[10px] text-zinc-300"
                    >
                      <span className="text-zinc-500">{k}: </span>
                      <span>{truncateText(formatDetailValue(v), 36)}</span>
                    </span>
                  ))}
            </div>

            <div className="flex shrink-0 items-center gap-1.5">
              {inspectedNode.type === 'process' && inspectedNode.pid != null && inspectedNode.pid > 0 && (
                <button
                  type="button"
                  onClick={() => onJumpMemoryScan(inspectedNode.pid!)}
                  className="flex items-center gap-1 rounded border border-[#2F3540] bg-[#181C23] px-2.5 py-1 text-[10px] font-semibold text-zinc-200 hover:bg-[#222731] cursor-pointer"
                >
                  <Cpu className="h-3 w-3" />
                  <span>SCAN MEM</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => triggerNodeInvestigate(inspectedNode)}
                className="flex items-center gap-1.5 rounded bg-zinc-100 px-2.5 py-1 text-[10px] font-semibold text-zinc-950 hover:bg-white cursor-pointer"
              >
                <Sparkles className="h-3 w-3" />
                <span>AI INVESTIGATE</span>
              </button>
            </div>
          </div>
        )}
      </section>

      {/* Active Tainted Kill-Chains Table */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-3.5 w-3.5 text-[#E06464]" />
            <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
              Active Tainted Kill-Chains · Multi-Hop Causal Lineage
            </h3>
            <span className="rounded border border-[#272C35] bg-[#0B0D10] px-1.5 py-0.5 font-mono text-[9.5px] text-zinc-400 tabular-nums">
              {graph?.tainted_chains.length ?? 0} CHAINS
            </span>
          </div>
          {focusedChainId && (
            <button
              type="button"
              onClick={() => setFocusedChainId(null)}
              className="font-mono text-[10px] text-zinc-400 hover:text-zinc-100 cursor-pointer"
            >
              RESET GRAPH FOCUS
            </button>
          )}
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left font-mono text-[11px]">
            <thead className="border-b border-[#1E222A] bg-[#0D0F13] text-[9.5px] text-zinc-500 uppercase">
              <tr>
                <th className="px-3.5 py-2">ROOT PROCESS / CHAIN</th>
                <th className="px-3 py-2">HOPS</th>
                <th className="px-3 py-2">NODOZE RARITY</th>
                <th className="px-3 py-2">RISK</th>
                <th className="px-3 py-2">PROPAGATED TAINTS</th>
                <th className="px-3 py-2">MITRE ATT&amp;CK</th>
                <th className="px-3 py-2">CAUSAL LINEAGE &amp; SUMMARY</th>
                <th className="px-3.5 py-2 text-right">ACTIONS</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1B1F27]">
              {!graph || graph.tainted_chains.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-zinc-500">
                    No multi-hop tainted kill-chains detected — Sysmon, SACL 4663, and live process provenance are actively monitored.
                  </td>
                </tr>
              ) : (
                graph.tainted_chains.map((chain) => {
                  const isFocused = focusedChainId === chain.chain_id
                  return (
                    <tr
                      key={chain.chain_id}
                      className={`transition-colors ${
                        isFocused
                          ? 'bg-[#1D1518]'
                          : chain.risk_score >= 75
                            ? 'bg-[#171214] hover:bg-[#1E1619]'
                            : 'hover:bg-[#15181F]'
                      }`}
                    >
                      <td className="whitespace-nowrap px-3.5 py-2.5 align-top">
                        <div className="font-semibold text-zinc-100">{chain.root_process}</div>
                        <div className="text-[9.5px] text-zinc-500">{chain.chain_id}</div>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 align-top tabular-nums">
                        <span className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.5 font-semibold text-zinc-200">
                          {chain.hop_count} HOPS
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 align-top tabular-nums">
                        <span
                          className={
                            chain.rarity_score >= 0.75
                              ? 'font-semibold text-[#E06464]'
                              : chain.rarity_score >= 0.45
                                ? 'font-semibold text-[#D4A24C]'
                                : 'text-zinc-300'
                          }
                        >
                          {chain.rarity_score.toFixed(2)}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 align-top tabular-nums">
                        <div className="flex items-center gap-1.5">
                          <span className="w-6 text-right font-semibold text-zinc-100">
                            {Math.round(chain.risk_score)}
                          </span>
                          <div className="h-1.5 w-10 overflow-hidden rounded-full bg-[#1C2028]">
                            <div
                              className={`h-full ${riskBarClass(chain.risk_score)}`}
                              style={{ width: `${Math.min(100, Math.max(6, chain.risk_score))}%` }}
                            />
                          </div>
                        </div>
                      </td>
                      <td className="px-3 py-2.5 align-top">
                        <div className="flex flex-wrap gap-1">
                          {chain.taints.length > 0 ? (
                            chain.taints.map((t) => (
                              <span
                                key={t}
                                className={`rounded border px-1.5 py-0.5 text-[9px] font-semibold ${taintBadgeClass(t)}`}
                              >
                                {t}
                              </span>
                            ))
                          ) : (
                            <span className="text-zinc-600">—</span>
                          )}
                        </div>
                      </td>
                      <td className="px-3 py-2.5 align-top">
                        <div className="flex flex-wrap gap-1">
                          {chain.mitre_techniques.length > 0 ? (
                            chain.mitre_techniques.map((m) => (
                              <span
                                key={m}
                                className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.5 text-[9px] text-zinc-300"
                              >
                                {m}
                              </span>
                            ))
                          ) : (
                            <span className="text-zinc-600">—</span>
                          )}
                        </div>
                      </td>
                      <td className="max-w-md px-3 py-2.5 align-top">
                        <div className="text-[10.5px] text-zinc-200">{chain.summary || 'Multi-hop causal chain'}</div>
                        {chain.node_ids.length > 0 && (
                          <div className="mt-1 truncate text-[9.5px] text-zinc-500" title={chain.node_ids.join(' → ')}>
                            {chain.node_ids.join(' → ')}
                          </div>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-3.5 py-2.5 align-top text-right">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() =>
                              setFocusedChainId((prev) =>
                                prev === chain.chain_id ? null : chain.chain_id,
                              )
                            }
                            className={`rounded border px-2 py-1 text-[9.5px] font-semibold cursor-pointer ${
                              isFocused
                                ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                                : 'border-[#272C35] bg-[#14171D] text-zinc-300 hover:text-zinc-100'
                            }`}
                          >
                            {isFocused ? 'UNFOCUS' : 'FOCUS'}
                          </button>
                          <button
                            type="button"
                            onClick={() => triggerChainInvestigate(chain)}
                            className="inline-flex items-center gap-1 rounded bg-zinc-100 px-2 py-1 text-[9.5px] font-semibold text-zinc-950 hover:bg-white cursor-pointer"
                          >
                            <Sparkles className="h-3 w-3" />
                            <span>AI INVESTIGATE</span>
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
      </section>

      {/* v2.0 Wave 3: ORTHRUS Attack Stories (Steiner Causal Reconstruction) */}
      {(graph?.attack_stories?.length ?? 0) > 0 && (
        <section className="obsidian-panel rounded-md overflow-hidden">
          <div className="flex items-center justify-between border-b border-[#1E222A] bg-[#13161B] px-4 py-2">
            <span className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
              ORTHRUS Attack Stories · Steiner Tree Causal Reconstruction ({graph?.attack_stories?.length ?? 0})
            </span>
          </div>
          <div className="divide-y divide-[#1B1F27] p-3 space-y-2 font-mono text-[10px]">
            {(graph?.attack_stories ?? []).map((story) => (
              <div
                key={story.story_id}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#1E222A] bg-[#0B0D10] p-2.5"
              >
                <div className="space-y-0.5">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span className={`rounded border px-1.5 py-0.2 text-[9px] font-semibold ${severityBadgeClass(story.severity)}`}>
                      {story.severity}
                    </span>
                    <span className="font-semibold text-zinc-100">{story.title}</span>
                    <span className="text-zinc-500">
                      QoA {story.qoa_score.toFixed(2)} · {story.hop_count} hops · {story.extraction_ms.toFixed(1)} ms
                    </span>
                  </div>
                  <div className="text-zinc-400">{story.summary}</div>
                </div>
                <button
                  type="button"
                  onClick={() =>
                    onInvestigate('detection', story.story_id, {
                      ...story,
                    })
                  }
                  className="inline-flex items-center gap-1 rounded bg-zinc-100 px-2 py-1 text-[9.5px] font-semibold text-zinc-950 hover:bg-white cursor-pointer"
                >
                  <Sparkles className="h-3 w-3" />
                  <span>AI INVESTIGATE</span>
                </button>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  )
}

/* ============================================================================
 * SUB-VIEW B: Live Memory Injection (VirtualQueryEx) & Rust YARA-X Scanner
 * ========================================================================== */

function MemoryAndYaraSubView({
  processes,
  memoryOverview,
  loadingMemory,
  scanningMemPid,
  lastMemScan,
  yaraxStatus,
  loadingYaraX,
  runningYaraX,
  lastYaraXScan,
  antiEvasion,
  onRefreshAntiEvasion,
  onRefreshMemory,
  onScanMemoryPid,
  onRefreshYaraX,
  onRunYaraXScan,
  onInvestigate,
}: {
  processes: LiveProcess[]
  memoryOverview: MemoryOverview | null
  loadingMemory: boolean
  scanningMemPid: number | null
  lastMemScan: MemoryScanResult | null
  yaraxStatus: YaraXStatus | null
  loadingYaraX: boolean
  runningYaraX: boolean
  lastYaraXScan: YaraXScanResult | null
  antiEvasion?: AntiEvasionOverview | null
  onRefreshAntiEvasion?: () => Promise<void>
  onRefreshMemory: () => Promise<void>
  onScanMemoryPid: (pid: number) => Promise<MemoryScanResult | null>
  onRefreshYaraX: () => Promise<void>
  onRunYaraXScan: (
    targetType: 'file' | 'pid' | 'directory',
    target: string | number,
  ) => Promise<YaraXScanResult | null>
  onInvestigate: (
    subjectType: SubjectType,
    subjectId: string,
    context: Record<string, unknown>,
  ) => void
}) {
  const [pidInput, setPidInput] = useState('')
  const [expandedMemPid, setExpandedMemPid] = useState<number | null>(null)
  const [showLastMemRegions, setShowLastMemRegions] = useState(true)

  const [yaraTargetType, setYaraTargetType] = useState<'file' | 'directory' | 'pid'>('directory')
  const [yaraTarget, setYaraTarget] = useState('%USERPROFILE%\\Documents\\Tracebox-Canary')
  const [showAllYaraRules, setShowAllYaraRules] = useState(true)

  const handleScanPidSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    const num = Number.parseInt(pidInput.trim(), 10)
    if (!Number.isFinite(num) || num <= 0) return
    setShowLastMemRegions(true)
    await onScanMemoryPid(num)
  }

  const handleYaraSubmit = async (e: React.FormEvent) => {
    e.preventDefault()
    const cleaned = yaraTarget.trim()
    if (!cleaned || runningYaraX) return
    const payload = yaraTargetType === 'pid' ? Number.parseInt(cleaned, 10) : cleaned
    if (yaraTargetType === 'pid' && (!Number.isFinite(payload as number) || (payload as number) <= 0)) {
      return
    }
    await onRunYaraXScan(yaraTargetType, payload)
  }

  const quickYaraScan = async (type: 'directory' | 'file' | 'pid', target: string) => {
    setYaraTargetType(type)
    setYaraTarget(target)
    await onRunYaraXScan(type, target)
  }

  const findings = memoryOverview?.findings ?? []

  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
      {/* LEFT PANEL: Live Virtual Memory Forensics (VirtualQueryEx) */}
      <section className="obsidian-panel rounded-md overflow-hidden flex flex-col">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
          <div className="flex items-center gap-2">
            <Cpu className="h-3.5 w-3.5 text-zinc-400" />
            <div>
              <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                Live Virtual Memory Forensics · Win32 VirtualQueryEx
              </h3>
              <p className="font-mono text-[9.5px] text-zinc-500">
                UNBACKED EXECUTABLE / RWX REGIONS · REFLECTIVE PE HEADER DETECTION · JIT FP SUPPRESSION
              </p>
            </div>
          </div>

          <button
            type="button"
            disabled={loadingMemory}
            onClick={onRefreshMemory}
            className="flex items-center gap-1.5 rounded border border-[#2B303A] bg-[#181C23] px-2.5 py-1 font-mono text-[10px] text-zinc-300 hover:bg-[#222731] disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`h-3 w-3 ${loadingMemory ? 'animate-spin' : ''}`} />
            <span>SYNC</span>
          </button>
        </div>

        {/* Memory KPI Strip */}
        <div className="grid grid-cols-2 divide-y divide-[#1D2027] border-b border-[#1E222A] bg-[#0B0C0F] sm:grid-cols-4 sm:divide-x sm:divide-y-0">
          <MiniStatCell
            label="SCANNED PROCS"
            value={String(memoryOverview?.scanned_processes ?? 0)}
            sub="PRIORITY NON-JIT"
            dot="nominal"
          />
          <MiniStatCell
            label="RWX VIOLATIONS"
            value={String(memoryOverview?.rwx_violations ?? 0)}
            sub="UNBACKED W^X"
            dot={(memoryOverview?.rwx_violations ?? 0) > 0 ? 'critical' : 'nominal'}
          />
          <MiniStatCell
            label="REFLECTIVE PE"
            value={String(memoryOverview?.reflective_pe_hits ?? 0)}
            sub="MZ/PE IN MEM_PRIVATE"
            dot={(memoryOverview?.reflective_pe_hits ?? 0) > 0 ? 'critical' : 'nominal'}
          />
          <MiniStatCell
            label="LAST SWEEP"
            value={memoryOverview?.last_scan_ts ? formatTimeShort(memoryOverview.last_scan_ts) : '--:--:--'}
            sub="READ-ONLY VM_READ"
            dot="neutral"
          />
        </div>

        {/* v2.0 Wave 2: Anti-Evasion Memory v2 Strip */}
        <div className="border-b border-[#1E222A] bg-[#0B0D10] px-4 py-2 font-mono text-[9.5px] space-y-1.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="font-semibold text-zinc-300 uppercase">ANTI-EVASION v2:</span>
              <span className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.2 text-zinc-300 tabular-nums">
                COW-STOMP {antiEvasion?.cow_stomping_hits ?? 0}
              </span>
              <span className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.2 text-zinc-300 tabular-nums">
                HWBP {antiEvasion?.hwbp_hits ?? 0}
              </span>
              <span className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.2 text-zinc-300 tabular-nums">
                VEH {antiEvasion?.veh_hook_hits ?? 0}
              </span>
              <span className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.2 text-zinc-300 tabular-nums">
                SLEEP-BEACON {antiEvasion?.sleeping_beacon_hits ?? 0}
              </span>
              <span className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.2 text-zinc-300 tabular-nums">
                POOLPARTY {antiEvasion?.poolparty_hits ?? 0}
              </span>
              <span className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.2 text-zinc-300 tabular-nums">
                SPOOF-STACK {antiEvasion?.call_stack_spoof_hits ?? 0}
              </span>
              <span className="text-zinc-500 tabular-nums">
                (PPL skipped: {antiEvasion?.ppl_skipped_count ?? 0})
              </span>
            </div>
            {onRefreshAntiEvasion && (
              <button
                type="button"
                onClick={() => void onRefreshAntiEvasion()}
                className="rounded border border-[#2B303A] bg-[#181C23] px-2 py-0.5 text-[9px] text-zinc-300 hover:bg-[#222731] cursor-pointer"
              >
                SCAN ANTI-EVASION
              </button>
            )}
          </div>
          {antiEvasion && antiEvasion.findings.length > 0 && (
            <div className="space-y-1">
              {antiEvasion.findings.slice(0, 4).map((af) => (
                <div
                  key={af.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#442328] bg-[#181214] px-2 py-1 text-[9.5px]"
                >
                  <span className="font-semibold text-[#E06464]">
                    [{af.detector.toUpperCase()}] {af.process_name} (PID {af.pid}) · {af.address}
                  </span>
                  <span className="text-zinc-400">
                    {af.mitre} · {af.summary}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* On-Demand Scan PID Input */}
        <div className="border-b border-[#1E222A] bg-[#0D0F13] p-3.5 space-y-3">
          <form onSubmit={handleScanPidSubmit} className="flex flex-wrap items-center gap-2">
            <div className="relative flex-1 min-w-[180px]">
              <input
                type="number"
                min={1}
                list="tracebox-live-pids"
                value={pidInput}
                onChange={(e) => setPidInput(e.target.value)}
                placeholder="Enter real Windows PID to scan via VirtualQueryEx…"
                className="w-full rounded border border-[#272C35] bg-[#0A0B0D] px-3 py-1.5 font-mono text-[11px] text-zinc-200 placeholder:text-zinc-600 focus:border-zinc-500 focus:outline-none tabular-nums"
              />
              <datalist id="tracebox-live-pids">
                {processes.slice(0, 60).map((p) => (
                  <option key={p.pid} value={p.pid}>
                    {p.name} (Risk {Math.round(p.risk_score)})
                  </option>
                ))}
              </datalist>
            </div>
            <button
              type="submit"
              disabled={!pidInput.trim() || scanningMemPid !== null}
              className="inline-flex items-center gap-1.5 rounded bg-zinc-100 px-3 py-1.5 font-mono text-[10.5px] font-semibold text-zinc-950 hover:bg-white disabled:opacity-45 cursor-pointer"
            >
              {scanningMemPid !== null ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Radar className="h-3.5 w-3.5" />
              )}
              <span>SCAN PID MEMORY</span>
            </button>
          </form>

          {/* On-Demand Scan Result Card */}
          {lastMemScan && (
            <div className="rounded border border-[#272C35] bg-[#111317] p-3 font-mono text-[10.5px] space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-zinc-100">
                    PID {lastMemScan.pid} · {lastMemScan.process_name}
                  </span>
                  <span
                    className={`rounded border px-1.5 py-0.5 text-[9px] font-semibold ${
                      lastMemScan.is_jit_process
                        ? 'border-[#272C35] bg-[#14171D] text-zinc-400'
                        : 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                    }`}
                  >
                    {lastMemScan.is_jit_process ? 'JIT FP SUPPRESSED' : 'NON-JIT NATIVE'}
                  </span>
                  <span
                    className={`rounded border px-1.5 py-0.5 text-[9px] font-semibold ${
                      lastMemScan.reflective_pe_detected
                        ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                        : 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                    }`}
                  >
                    {lastMemScan.reflective_pe_detected ? 'REFLECTIVE PE DETECTED' : 'NO REFLECTIVE PE'}
                  </span>
                </div>
                <span className="text-[9.5px] text-zinc-500 tabular-nums">
                  {lastMemScan.scan_ms.toFixed(1)} ms · RISK {Math.round(lastMemScan.risk_score)}
                </span>
              </div>

              {lastMemScan.error ? (
                <div className="rounded border border-[#3D311E] bg-[#1C1812] px-2.5 py-1.5 text-[10px] text-[#D4A24C]">
                  {lastMemScan.error}
                </div>
              ) : (
                <>
                  <div className="grid grid-cols-3 gap-2 text-[10px] tabular-nums">
                    <div className="rounded border border-[#1E222A] bg-[#0B0D10] px-2 py-1">
                      <span className="text-zinc-500">REGIONS </span>
                      <span className="font-semibold text-zinc-200">{lastMemScan.total_regions}</span>
                    </div>
                    <div className="rounded border border-[#1E222A] bg-[#0B0D10] px-2 py-1">
                      <span className="text-zinc-500">UNBACKED EXEC </span>
                      <span
                        className={`font-semibold ${
                          lastMemScan.unbacked_exec_regions > 0 ? 'text-[#D4A24C]' : 'text-[#6FB38E]'
                        }`}
                      >
                        {lastMemScan.unbacked_exec_regions}
                      </span>
                    </div>
                    <div className="rounded border border-[#1E222A] bg-[#0B0D10] px-2 py-1">
                      <span className="text-zinc-500">UNBACKED RWX </span>
                      <span
                        className={`font-semibold ${
                          lastMemScan.unbacked_rwx_regions > 0 && !lastMemScan.is_jit_process
                            ? 'text-[#E06464]'
                            : lastMemScan.unbacked_rwx_regions > 0
                              ? 'text-[#D4A24C]'
                              : 'text-[#6FB38E]'
                        }`}
                      >
                        {lastMemScan.unbacked_rwx_regions}
                      </span>
                    </div>
                  </div>

                  {lastMemScan.risk_reasons.length > 0 && (
                    <div className="text-[10px] text-[#D4A24C]">
                      {lastMemScan.risk_reasons.join(' · ')}
                    </div>
                  )}

                  {lastMemScan.suspicious_regions.length > 0 && (
                    <div>
                      <button
                        type="button"
                        onClick={() => setShowLastMemRegions((v) => !v)}
                        className="mb-1.5 inline-flex items-center gap-1 text-[9.5px] font-semibold text-zinc-400 hover:text-zinc-200 cursor-pointer"
                      >
                        {showLastMemRegions ? (
                          <ChevronDown className="h-3 w-3" />
                        ) : (
                          <ChevronRight className="h-3 w-3" />
                        )}
                        <span>
                          HEX MEMORY REGIONS ({lastMemScan.suspicious_regions.length})
                        </span>
                      </button>
                      {showLastMemRegions && (
                        <HexRegionsTable regions={lastMemScan.suspicious_regions} />
                      )}
                    </div>
                  )}
                </>
              )}
            </div>
          )}
        </div>

        {/* Scanned Non-JIT & Priority Processes Table */}
        <div className="max-h-[440px] flex-1 overflow-auto">
          <table className="w-full text-left font-mono text-[10.5px]">
            <thead className="sticky top-0 z-10 border-b border-[#1E222A] bg-[#0D0F13] text-[9px] text-zinc-500 uppercase">
              <tr>
                <th className="px-3 py-2">PROCESS / PID</th>
                <th className="px-2.5 py-2">JIT FLAG</th>
                <th className="px-2.5 py-2">EXEC / RWX</th>
                <th className="px-2.5 py-2">REFLECTIVE PE</th>
                <th className="px-2.5 py-2">RISK</th>
                <th className="px-3 py-2 text-right">ACTION</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1B1F27]">
              {findings.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-zinc-500">
                    Waiting for VirtualQueryEx priority sweep or scan any live PID above.
                  </td>
                </tr>
              ) : (
                findings.map((f) => {
                  const isExp = expandedMemPid === f.pid
                  const isCritical =
                    f.reflective_pe_detected ||
                    (f.unbacked_rwx_regions > 0 && !f.is_jit_process) ||
                    f.risk_score >= 70
                  return (
                    <MemoryFindingRow
                      key={f.pid}
                      finding={f}
                      expanded={isExp}
                      critical={isCritical}
                      scanning={scanningMemPid === f.pid}
                      onToggle={() => setExpandedMemPid((prev) => (prev === f.pid ? null : f.pid))}
                      onRescan={() => void onScanMemoryPid(f.pid)}
                      onInvestigate={() =>
                        onInvestigate('process', String(f.pid), {
                          memory_scan: f,
                          pid: f.pid,
                          process_name: f.process_name,
                          risk_score: f.risk_score,
                          risk_reasons: f.risk_reasons,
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

      {/* RIGHT PANEL: Rust YARA-X Rule Scanner */}
      <section className="obsidian-panel rounded-md overflow-hidden flex flex-col">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
          <div className="flex items-center gap-2">
            <FileSearch className="h-3.5 w-3.5 text-zinc-400" />
            <div>
              <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                Rust YARA-X Binary &amp; File Scanner · {yaraxStatus?.engine || 'yara-x'}
              </h3>
              <p className="font-mono text-[9.5px] text-zinc-500">
                COMPILED RUST RULESET · FILE / DIRECTORY / LIVE PID SCANNING · ZERO-FP APT &amp; EXFIL SIGNATURES
              </p>
            </div>
          </div>

          <button
            type="button"
            disabled={loadingYaraX}
            onClick={onRefreshYaraX}
            className="flex items-center gap-1.5 rounded border border-[#2B303A] bg-[#181C23] px-2.5 py-1 font-mono text-[10px] text-zinc-300 hover:bg-[#222731] disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`h-3 w-3 ${loadingYaraX ? 'animate-spin' : ''}`} />
            <span>SYNC</span>
          </button>
        </div>

        {/* YARA-X KPI Strip */}
        <div className="grid grid-cols-3 divide-x divide-[#1D2027] border-b border-[#1E222A] bg-[#0B0C0F]">
          <MiniStatCell
            label="RULES LOADED"
            value={String(yaraxStatus?.rules_loaded ?? 0)}
            sub="COMPILED IN RUST"
            dot={(yaraxStatus?.rules_loaded ?? 0) > 0 ? 'nominal' : 'warn'}
          />
          <MiniStatCell
            label="TOTAL SCANS"
            value={String(yaraxStatus?.total_scans ?? 0)}
            sub="FILES & LIVE PIDS"
            dot="neutral"
          />
          <MiniStatCell
            label="TOTAL MATCHES"
            value={String(yaraxStatus?.total_matches ?? 0)}
            sub="SIGNATURE HITS"
            dot={(yaraxStatus?.total_matches ?? 0) > 0 ? 'critical' : 'nominal'}
          />
        </div>

        {/* Interactive On-Demand YARA-X Scanner */}
        <div className="border-b border-[#1E222A] bg-[#0D0F13] p-3.5 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1 rounded border border-[#22262E] bg-[#0A0B0D] p-0.5 font-mono text-[9.5px]">
              {(['directory', 'file', 'pid'] as const).map((mode) => (
                <button
                  key={mode}
                  type="button"
                  onClick={() => {
                    setYaraTargetType(mode)
                    if (mode === 'directory') setYaraTarget('%USERPROFILE%\\Documents\\Tracebox-Canary')
                    else if (mode === 'file') setYaraTarget('C:\\Windows\\System32\\notepad.exe')
                    else setYaraTarget(processes[0] ? String(processes[0].pid) : '')
                  }}
                  className={`rounded px-2 py-1 font-semibold uppercase cursor-pointer ${
                    yaraTargetType === mode
                      ? 'bg-[#1C2028] text-zinc-100'
                      : 'text-zinc-500 hover:text-zinc-300'
                  }`}
                >
                  {mode}
                </button>
              ))}
            </div>

            <div className="flex flex-wrap items-center gap-1.5 font-mono text-[9.5px]">
              <span className="text-zinc-500">QUICK SCAN:</span>
              <button
                type="button"
                disabled={runningYaraX}
                onClick={() =>
                  void quickYaraScan('directory', '%USERPROFILE%\\Documents\\Tracebox-Canary')
                }
                className="inline-flex items-center gap-1 rounded border border-[#272C35] bg-[#14171D] px-2 py-0.5 text-zinc-300 hover:border-[#3A404D] hover:text-zinc-100 disabled:opacity-45 cursor-pointer"
              >
                <FolderSearch className="h-3 w-3 text-[#6FB38E]" />
                <span>Canary Vault</span>
              </button>
              <button
                type="button"
                disabled={runningYaraX}
                onClick={() => void quickYaraScan('directory', '%USERPROFILE%\\Downloads')}
                className="inline-flex items-center gap-1 rounded border border-[#272C35] bg-[#14171D] px-2 py-0.5 text-zinc-300 hover:border-[#3A404D] hover:text-zinc-100 disabled:opacity-45 cursor-pointer"
              >
                <FolderSearch className="h-3 w-3 text-[#D4A24C]" />
                <span>Downloads</span>
              </button>
            </div>
          </div>

          <form onSubmit={handleYaraSubmit} className="flex flex-wrap items-center gap-2">
            <input
              type={yaraTargetType === 'pid' ? 'number' : 'text'}
              value={yaraTarget}
              onChange={(e) => setYaraTarget(e.target.value)}
              placeholder={
                yaraTargetType === 'pid'
                  ? 'Enter live Windows PID…'
                  : yaraTargetType === 'file'
                    ? 'C:\\path\\to\\binary.exe'
                    : '%USERPROFILE%\\Downloads'
              }
              className="flex-1 min-w-[200px] rounded border border-[#272C35] bg-[#0A0B0D] px-3 py-1.5 font-mono text-[11px] text-zinc-200 placeholder:text-zinc-600 focus:border-zinc-500 focus:outline-none"
            />
            <button
              type="submit"
              disabled={!yaraTarget.trim() || runningYaraX}
              className="inline-flex items-center gap-1.5 rounded bg-zinc-100 px-3 py-1.5 font-mono text-[10.5px] font-semibold text-zinc-950 hover:bg-white disabled:opacity-45 cursor-pointer"
            >
              {runningYaraX ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <FileSearch className="h-3.5 w-3.5" />
              )}
              <span>RUN YARA-X SCAN</span>
            </button>
          </form>

          {/* On-Demand Scan Output */}
          {lastYaraXScan && (
            <div className="rounded border border-[#272C35] bg-[#111317] p-3 font-mono text-[10.5px] space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0 truncate text-zinc-200" title={lastYaraXScan.target}>
                  <span className="text-zinc-500">TARGET: </span>
                  <span className="font-semibold">{lastYaraXScan.target}</span>
                </div>
                <div className="flex items-center gap-2 text-[9.5px] tabular-nums">
                  <span className="text-zinc-500">
                    {lastYaraXScan.scanned_files} FILES · {lastYaraXScan.scan_ms.toFixed(1)} ms
                  </span>
                  <span
                    className={`rounded border px-1.5 py-0.5 font-semibold ${
                      lastYaraXScan.matches.length > 0
                        ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                        : 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                    }`}
                  >
                    {lastYaraXScan.matches.length > 0
                      ? `${lastYaraXScan.matches.length} MATCH${lastYaraXScan.matches.length > 1 ? 'ES' : ''}`
                      : 'CLEAN · 0 HITS'}
                  </span>
                </div>
              </div>

              {lastYaraXScan.error && (
                <div className="rounded border border-[#3D311E] bg-[#1C1812] px-2.5 py-1 text-[10px] text-[#D4A24C]">
                  {lastYaraXScan.error}
                </div>
              )}

              {lastYaraXScan.matches.length > 0 && (
                <div className="space-y-1.5">
                  {lastYaraXScan.matches.map((m, i) => (
                    <div
                      key={`${m.rule}_${m.file_path}_${i}`}
                      className="rounded border border-[#442328] bg-[#1A1214] p-2 space-y-1"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-semibold text-[#E06464]">{m.rule}</span>
                          <span className={`rounded border px-1.5 py-0.2 text-[9px] font-semibold ${severityBadgeClass(m.severity)}`}>
                            {m.severity}
                          </span>
                          {m.mitre && (
                            <span className="rounded border border-[#272C35] bg-[#111317] px-1.5 py-0.2 text-[9px] text-zinc-300">
                              {m.mitre}
                            </span>
                          )}
                        </div>
                        <button
                          type="button"
                          onClick={() =>
                            onInvestigate('detection', `yarax_${m.rule}`, {
                              title: `YARA-X Match · ${m.rule}`,
                              rule: m.rule,
                              file_path: m.file_path,
                              severity: m.severity,
                              mitre: m.mitre,
                              meta: m.meta,
                            })
                          }
                          className="inline-flex items-center gap-1 rounded border border-[#2F3540] bg-[#181C23] px-1.5 py-0.5 text-[9px] text-zinc-200 hover:text-white cursor-pointer"
                        >
                          <Sparkles className="h-2.5 w-2.5" />
                          <span>INVESTIGATE</span>
                        </button>
                      </div>
                      <div className="break-all text-[10px] text-zinc-300">{m.file_path}</div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        {/* Recent Matches + Armed Ruleset */}
        <div className="flex-1 divide-y divide-[#1E222A] overflow-auto max-h-[440px]">
          <div className="p-3.5 space-y-2">
            <div className="flex items-center justify-between font-mono text-[10px]">
              <span className="font-semibold tracking-wider text-zinc-400 uppercase">
                RECENT YARA-X DETECTIONS ({yaraxStatus?.recent_matches.length ?? 0})
              </span>
            </div>
            {!yaraxStatus || yaraxStatus.recent_matches.length === 0 ? (
              <div className="rounded border border-[#1E222A] bg-[#0B0D10] px-3 py-3 font-mono text-[10.5px] text-zinc-500">
                Zero malicious YARA-X signature hits recorded across unsigned binaries &amp; on-demand scans.
              </div>
            ) : (
              <div className="space-y-1.5">
                {yaraxStatus.recent_matches.slice(0, 12).map((m, idx) => (
                  <div
                    key={`${m.rule}_${m.file_path}_${idx}`}
                    className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#442328] bg-[#191214] px-2.5 py-2 font-mono text-[10px]"
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="font-semibold text-[#E06464]">{m.rule}</span>
                        <span className={`rounded border px-1 py-0.2 text-[8.5px] ${severityBadgeClass(m.severity)}`}>
                          {m.severity}
                        </span>
                        {m.mitre && (
                          <span className="rounded border border-[#272C35] bg-[#111317] px-1 py-0.2 text-[8.5px] text-zinc-300">
                            {m.mitre}
                          </span>
                        )}
                      </div>
                      <div className="mt-0.5 truncate text-[9.5px] text-zinc-400" title={m.file_path}>
                        {m.file_path}
                      </div>
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      {m.ts && <span className="text-[9px] text-zinc-500 tabular-nums">{formatTimeShort(m.ts)}</span>}
                      <button
                        type="button"
                        onClick={() =>
                          onInvestigate('detection', `yarax_${m.rule}_${idx}`, {
                            title: `YARA-X Match · ${m.rule}`,
                            ...m,
                          })
                        }
                        className="rounded border border-[#2F3540] bg-[#181C23] px-2 py-0.5 text-[9px] text-zinc-200 hover:text-white cursor-pointer"
                      >
                        INVESTIGATE
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="p-3.5 space-y-2">
            <button
              type="button"
              onClick={() => setShowAllYaraRules((v) => !v)}
              className="flex w-full items-center justify-between font-mono text-[10px] font-semibold tracking-wider text-zinc-400 uppercase cursor-pointer"
            >
              <span>ARMED RUST YARA-X RULESET ({yaraxStatus?.rule_names.length ?? 0})</span>
              {showAllYaraRules ? <ChevronDown className="h-3.5 w-3.5" /> : <ChevronRight className="h-3.5 w-3.5" />}
            </button>
            {showAllYaraRules && (
              <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                {(yaraxStatus?.rule_names ?? []).length === 0 ? (
                  <div className="col-span-full font-mono text-[10px] text-zinc-500">
                    Waiting for compiled YARA-X ruleset…
                  </div>
                ) : (
                  (yaraxStatus?.rule_names ?? []).map((name) => (
                    <div
                      key={name}
                      className="flex items-center gap-1.5 rounded border border-[#1E222A] bg-[#0B0D10] px-2.5 py-1.5 font-mono text-[10px] text-zinc-300"
                    >
                      <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[#4A9670]" />
                      <span className="truncate" title={name}>
                        {name}
                      </span>
                    </div>
                  ))
                )}
              </div>
            )}
          </div>
        </div>
      </section>
    </div>
  )
}

function MemoryFindingRow({
  finding,
  expanded,
  critical,
  scanning,
  onToggle,
  onRescan,
  onInvestigate,
}: {
  finding: MemoryScanResult
  expanded: boolean
  critical: boolean
  scanning: boolean
  onToggle: () => void
  onRescan: () => void
  onInvestigate: () => void
}) {
  return (
    <>
      <tr className={critical ? 'bg-[#191315] hover:bg-[#20171A]' : 'hover:bg-[#15181F]'}>
        <td className="px-3 py-2 align-top">
          <button type="button" onClick={onToggle} className="flex items-center gap-1 text-left cursor-pointer">
            {expanded ? (
              <ChevronDown className="h-3 w-3 text-zinc-500" />
            ) : (
              <ChevronRight className="h-3 w-3 text-zinc-600" />
            )}
            <span className="font-semibold text-zinc-100">{finding.process_name}</span>
          </button>
          <div className="pl-4 text-[9.5px] text-zinc-500 tabular-nums">
            PID {finding.pid} · {finding.total_regions} reg · {finding.scan_ms.toFixed(1)} ms
          </div>
        </td>
        <td className="whitespace-nowrap px-2.5 py-2 align-top">
          <span
            className={`rounded border px-1.5 py-0.5 text-[9px] font-semibold ${
              finding.is_jit_process
                ? 'border-[#272C35] bg-[#14171D] text-zinc-400'
                : 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
            }`}
          >
            {finding.is_jit_process ? 'JIT SUPP' : 'NON-JIT'}
          </span>
        </td>
        <td className="whitespace-nowrap px-2.5 py-2 align-top tabular-nums">
          <span className="text-zinc-300">{finding.unbacked_exec_regions} exec</span>
          <span className="text-zinc-600"> / </span>
          <span
            className={
              finding.unbacked_rwx_regions > 0 && !finding.is_jit_process
                ? 'font-semibold text-[#E06464]'
                : finding.unbacked_rwx_regions > 0
                  ? 'text-[#D4A24C]'
                  : 'text-[#6FB38E]'
            }
          >
            {finding.unbacked_rwx_regions} RWX
          </span>
        </td>
        <td className="whitespace-nowrap px-2.5 py-2 align-top">
          {finding.reflective_pe_detected ? (
            <span className="rounded border border-[#442328] bg-[#1E1416] px-1.5 py-0.5 text-[9px] font-semibold text-[#E06464]">
              PE HEADER HIT
            </span>
          ) : (
            <span className="text-[9.5px] text-[#6FB38E]">CLEAN</span>
          )}
        </td>
        <td className="whitespace-nowrap px-2.5 py-2 align-top tabular-nums">
          <span style={{ color: riskColorHex(finding.risk_score) }} className="font-semibold">
            {Math.round(finding.risk_score)}
          </span>
        </td>
        <td className="whitespace-nowrap px-3 py-2 align-top text-right">
          <div className="inline-flex items-center gap-1">
            <button
              type="button"
              disabled={scanning}
              onClick={onRescan}
              className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.5 text-[9px] text-zinc-300 hover:text-zinc-100 disabled:opacity-45 cursor-pointer"
            >
              {scanning ? '…' : 'RESCAN'}
            </button>
            <button
              type="button"
              onClick={onInvestigate}
              className="rounded border border-[#2F3540] bg-[#181C23] px-1.5 py-0.5 text-[9px] text-zinc-200 hover:text-white cursor-pointer"
            >
              AI
            </button>
          </div>
        </td>
      </tr>
      {expanded && (
        <tr className="bg-[#0B0D10]">
          <td colSpan={6} className="px-4 py-2.5 space-y-2">
            {finding.error && (
              <div className="text-[10px] text-[#D4A24C]">Error: {finding.error}</div>
            )}
            {finding.risk_reasons.length > 0 && (
              <div className="text-[10px] text-[#D4A24C]">
                Signals: {finding.risk_reasons.join(' · ')}
              </div>
            )}
            {finding.suspicious_regions.length > 0 ? (
              <HexRegionsTable regions={finding.suspicious_regions} />
            ) : (
              <div className="text-[10px] text-zinc-500">
                No suspicious unbacked executable regions detected in virtual address space.
              </div>
            )}
          </td>
        </tr>
      )}
    </>
  )
}

function HexRegionsTable({ regions }: { regions: MemoryRegionFinding[] }) {
  return (
    <div className="overflow-x-auto rounded border border-[#1E222A] bg-[#0A0B0D]">
      <table className="w-full text-left font-mono text-[9.5px]">
        <thead className="border-b border-[#1E222A] bg-[#111317] text-[8.5px] text-zinc-500 uppercase">
          <tr>
            <th className="px-2.5 py-1.5">BaseAddr</th>
            <th className="px-2 py-1.5">Size KB</th>
            <th className="px-2 py-1.5">Protect</th>
            <th className="px-2 py-1.5">Type</th>
            <th className="px-2.5 py-1.5">PE Header</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-[#181B22]">
          {regions.map((r, idx) => (
            <tr key={`${r.base_address}_${idx}`} className="hover:bg-[#13161B]">
              <td className="whitespace-nowrap px-2.5 py-1.5 text-zinc-200 tabular-nums">
                {r.base_address}
              </td>
              <td className="whitespace-nowrap px-2 py-1.5 text-zinc-300 tabular-nums">
                {r.size_kb.toFixed(1)}
              </td>
              <td className="whitespace-nowrap px-2 py-1.5">
                <span
                  className={
                    r.protect.includes('READWRITE')
                      ? 'font-semibold text-[#E06464]'
                      : 'text-[#D4A24C]'
                  }
                >
                  {r.protect}
                </span>
              </td>
              <td className="whitespace-nowrap px-2 py-1.5 text-zinc-400">{r.mem_type}</td>
              <td className="whitespace-nowrap px-2.5 py-1.5">
                <div className="flex flex-wrap items-center gap-1">
                  {r.has_pe_header ? (
                    <span className="rounded border border-[#442328] bg-[#1E1416] px-1.5 py-0.2 font-semibold text-[#E06464]">
                      MZ/PE HIT
                    </span>
                  ) : r.shellcode_indicator ? (
                    <span className="rounded border border-[#3D311E] bg-[#1C1812] px-1.5 py-0.2 font-semibold text-[#D4A24C]">
                      SHELLCODE
                    </span>
                  ) : (
                    <span className="text-zinc-500">NONE</span>
                  )}
                  {(r.yara_ram_matches ?? []).map((ym) => (
                    <span
                      key={ym}
                      className="rounded border border-[#442328] bg-[#1E1416] px-1 py-0.2 text-[8.5px] font-semibold text-[#E06464]"
                    >
                      RAM:{ym}
                    </span>
                  ))}
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

/* ============================================================================
 * SUB-VIEW C: Live Community Sigma Detection Engine
 * ========================================================================== */

function SigmaSubView({
  sigmaStatus,
  loading,
  togglingRuleId,
  addingRule,
  sensorStatus,
  onRefreshSensor,
  onRefresh,
  onToggleRule,
  onAddRule,
  onInvestigate,
}: {
  sigmaStatus: SigmaStatus | null
  loading: boolean
  togglingRuleId: string | null
  addingRule: boolean
  sensorStatus?: SensorStatusSnapshot | null
  onRefreshSensor?: () => Promise<void>
  onRefresh: () => Promise<void>
  onToggleRule: (ruleId: string) => Promise<void>
  onAddRule: (yamlContent: string) => Promise<boolean>
  onInvestigate: (
    subjectType: SubjectType,
    subjectId: string,
    context: Record<string, unknown>,
  ) => void
}) {
  const [search, setSearch] = useState('')
  const [levelFilter, setLevelFilter] = useState('ALL')
  const [hitsOnly, setHitsOnly] = useState(false)
  const [editorOpen, setEditorOpen] = useState(false)
  const [yamlDraft, setYamlDraft] = useState(DEFAULT_SIGMA_YAML)
  const [yamlError, setYamlError] = useState<string | null>(null)

  const rules = sigmaStatus?.rules ?? []
  const recentHits = sigmaStatus?.recent_hits ?? []
  const armedCount = useMemo(() => rules.filter((r) => r.enabled).length, [rules])

  const filteredRules = useMemo(() => {
    const q = search.trim().toLowerCase()
    return rules.filter((r) => {
      if (hitsOnly && r.hits <= 0) return false
      if (levelFilter !== 'ALL' && r.level.toUpperCase() !== levelFilter) return false
      if (!q) return true
      const hay = `${r.id} ${r.title} ${r.level} ${r.mitre.join(' ')} ${JSON.stringify(r.logsource)}`.toLowerCase()
      return hay.includes(q)
    })
  }, [rules, search, levelFilter, hitsOnly])

  const handleSubmitYaml = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!yamlDraft.trim() || addingRule) return
    setYamlError(null)
    const ok = await onAddRule(yamlDraft.trim())
    if (ok) {
      setEditorOpen(false)
    } else {
      setYamlError('Failed to compile Sigma YAML — verify title, detection, and condition blocks.')
    }
  }

  return (
    <div className="space-y-4">
      {/* KPI Strip + Add Rule Header */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
          <div className="flex items-center gap-2">
            <FileCode2 className="h-3.5 w-3.5 text-zinc-400" />
            <div>
              <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                Live Community Sigma YAML Engine · Real-Time Sysmon, Security &amp; PowerShell Matching
              </h3>
              <p className="font-mono text-[9.5px] text-zinc-500">
                OFFICIAL SIGMA SPECIFICATION · LIVE HOT-RELOAD · MODIFIER EVALUATION · INSTANT ARM / DISABLE
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setEditorOpen((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded bg-zinc-100 px-2.5 py-1 font-mono text-[10px] font-semibold text-zinc-950 hover:bg-white cursor-pointer"
            >
              <Plus className="h-3 w-3" />
              <span>{editorOpen ? 'CLOSE YAML EDITOR' : 'ADD LIVE SIGMA RULE'}</span>
            </button>
            <button
              type="button"
              disabled={loading}
              onClick={onRefresh}
              className="flex items-center gap-1.5 rounded border border-[#2B303A] bg-[#181C23] px-2.5 py-1 font-mono text-[10px] text-zinc-300 hover:bg-[#222731] disabled:opacity-50 cursor-pointer"
            >
              <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} />
              <span>SYNC</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 divide-y divide-[#1D2027] bg-[#0B0C0F] sm:grid-cols-4 sm:divide-x sm:divide-y-0">
          <MiniStatCell
            label="SIGMA RULES LOADED"
            value={String(sigmaStatus?.rules_loaded ?? rules.length)}
            sub="OFFICIAL YAML FORMAT"
            dot={rules.length > 0 ? 'nominal' : 'warn'}
          />
          <MiniStatCell
            label="ARMED RULES"
            value={`${armedCount} / ${rules.length}`}
            sub="REAL-TIME EVALUATION"
            dot="nominal"
          />
          <MiniStatCell
            label="TOTAL EVALUATIONS"
            value={String(sigmaStatus?.total_evaluations ?? 0)}
            sub="NORMALIZED TELEMETRY"
            dot="neutral"
          />
          <MiniStatCell
            label="LIVE SIGMA HITS"
            value={String(sigmaStatus?.total_hits ?? 0)}
            sub="DEDUPLICATED DETECTIONS"
            dot={(sigmaStatus?.total_hits ?? 0) > 0 ? 'warn' : 'nominal'}
          />
        </div>

        {/* v2.0 F19: Kernel Sensor Backend & Compiled ROBDD Pre-Filter Strip */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#1E222A] bg-[#0B0D10] px-4 py-2 font-mono text-[9.5px]">
          <div className="flex flex-wrap items-center gap-2 text-zinc-300">
            <span className="font-semibold text-zinc-400 uppercase">SENSOR PRE-FILTER (ROBDD):</span>
            <span className="rounded border border-[#24382E] bg-[#141A17] px-1.5 py-0.2 text-[#6FB38E]">
              {sensorStatus?.active_backend || 'FallbackPollingBackend'}
            </span>
            <span className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.2 text-zinc-300 tabular-nums">
              WESP: {sensorStatus?.wesp_status || 'ready_not_installed'} · EVAL:{' '}
              {sensorStatus?.evaluated ?? 0} · DROPPED: {sensorStatus?.dropped ?? 0} (
              {(sensorStatus?.drop_rate_pct ?? 0).toFixed(1)}%)
            </span>
            <span className="text-zinc-500">
              INVARIANTS: {sensorStatus?.safety_invariants_locked !== false ? 'LOCKED (SACL/AMSI/DPAPI/P99 SAFE)' : 'CHECK'}
            </span>
          </div>
          {onRefreshSensor && (
            <button
              type="button"
              onClick={() => void onRefreshSensor()}
              className="rounded border border-[#2B303A] bg-[#181C23] px-2 py-0.5 text-[9px] text-zinc-300 hover:bg-[#222731] cursor-pointer"
            >
              SYNC SENSOR
            </button>
          )}
        </div>

        {/* Expandable Add Live Sigma YAML Rule Editor */}
        {editorOpen && (
          <form onSubmit={handleSubmitYaml} className="border-t border-[#1E222A] bg-[#0D0F13] p-4 space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[10px]">
              <span className="flex items-center gap-1.5 font-semibold text-zinc-200">
                <Code2 className="h-3.5 w-3.5 text-zinc-400" />
                <span>LIVE SIGMA YAML COMPILER (POST /api/tracebox/v3/sigma/rules)</span>
              </span>
              <button
                type="button"
                onClick={() => {
                  setYamlDraft(DEFAULT_SIGMA_YAML)
                  setYamlError(null)
                }}
                className="text-zinc-400 hover:text-zinc-200 cursor-pointer"
              >
                RESET TEMPLATE
              </button>
            </div>
            <textarea
              value={yamlDraft}
              onChange={(e) => setYamlDraft(e.target.value)}
              rows={11}
              spellCheck={false}
              className="w-full rounded border border-[#272C35] bg-[#090A0C] p-3 font-mono text-[11px] leading-relaxed text-zinc-200 focus:border-zinc-500 focus:outline-none"
            />
            {yamlError && (
              <div className="rounded border border-[#442328] bg-[#1E1416] px-3 py-1.5 font-mono text-[10.5px] text-[#E06464]">
                {yamlError}
              </div>
            )}
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setEditorOpen(false)}
                className="rounded border border-[#272C35] bg-[#14171D] px-3 py-1.5 font-mono text-[10px] text-zinc-400 hover:text-zinc-200 cursor-pointer"
              >
                CANCEL
              </button>
              <button
                type="submit"
                disabled={addingRule || !yamlDraft.trim()}
                className="inline-flex items-center gap-1.5 rounded bg-zinc-100 px-3.5 py-1.5 font-mono text-[10.5px] font-semibold text-zinc-950 hover:bg-white disabled:opacity-45 cursor-pointer"
              >
                {addingRule ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Plus className="h-3.5 w-3.5" />}
                <span>COMPILE &amp; ARM RULE</span>
              </button>
            </div>
          </form>
        )}
      </section>

      {/* Recent Live Sigma Detections */}
      {recentHits.length > 0 && (
        <section className="obsidian-panel rounded-md overflow-hidden">
          <div className="flex items-center justify-between border-b border-[#1E222A] bg-[#13161B] px-4 py-2">
            <div className="flex items-center gap-2">
              <AlertTriangle className="h-3.5 w-3.5 text-[#D4A24C]" />
              <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                Recent Live Sigma Detections ({recentHits.length})
              </h3>
            </div>
          </div>
          <div className="max-h-[240px] divide-y divide-[#1B1F27] overflow-auto">
            {recentHits.slice(0, 20).map((hit) => (
              <div
                key={hit.id}
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-2 font-mono text-[10.5px] hover:bg-[#15181F]"
              >
                <div className="min-w-0 flex-1 space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`rounded border px-1.5 py-0.2 text-[9px] font-semibold ${severityBadgeClass(hit.level)}`}>
                      {hit.level}
                    </span>
                    <span className="font-semibold text-zinc-100">{hit.rule_title}</span>
                    {hit.process_name && (
                      <span className="text-zinc-400">
                        {hit.process_name}
                        {hit.pid != null ? ` (PID ${hit.pid})` : ''}
                      </span>
                    )}
                    {hit.mitre.slice(0, 2).map((m) => (
                      <span
                        key={m}
                        className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.2 text-[9px] text-zinc-300"
                      >
                        {m}
                      </span>
                    ))}
                  </div>
                  <div className="truncate text-[10px] text-zinc-400">{hit.summary}</div>
                </div>
                <div className="flex shrink-0 items-center gap-2">
                  <span className="text-[9.5px] text-zinc-500 tabular-nums">{formatTimeShort(hit.ts)}</span>
                  <button
                    type="button"
                    onClick={() =>
                      onInvestigate('detection', hit.id, {
                        title: `Sigma Hit · ${hit.rule_title}`,
                        ...hit,
                      })
                    }
                    className="inline-flex items-center gap-1 rounded border border-[#2F3540] bg-[#181C23] px-2 py-0.5 text-[9.5px] text-zinc-200 hover:text-white cursor-pointer"
                  >
                    <Sparkles className="h-3 w-3" />
                    <span>AI INVESTIGATE</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        </section>
      )}

      {/* Armed Sigma Ruleset Table */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
          <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
            {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((lvl) => (
              <button
                key={lvl}
                type="button"
                onClick={() => setLevelFilter(lvl)}
                className={`rounded border px-2 py-1 font-medium cursor-pointer ${
                  levelFilter === lvl
                    ? 'border-[#3E4552] bg-[#1D2129] text-zinc-100'
                    : 'border-[#272C35] bg-[#14171D] text-zinc-400 hover:text-zinc-200'
                }`}
              >
                {lvl}
              </button>
            ))}
            <button
              type="button"
              onClick={() => setHitsOnly((v) => !v)}
              className={`rounded border px-2 py-1 font-medium cursor-pointer ${
                hitsOnly
                  ? 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                  : 'border-[#272C35] bg-[#14171D] text-zinc-400 hover:text-zinc-200'
              }`}
            >
              HITS &gt; 0 ONLY
            </button>
          </div>

          <div className="flex items-center gap-2">
            <span className="font-mono text-[10px] text-zinc-500 tabular-nums">
              {filteredRules.length} OF {rules.length} RULES
            </span>
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-500" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search Sigma rule, MITRE, logsource…"
                className="w-56 rounded border border-[#272C35] bg-[#0A0B0D] py-1.5 pl-8 pr-3 font-mono text-[11px] text-zinc-200 placeholder:text-zinc-600 focus:border-zinc-500 focus:outline-none sm:w-64"
              />
            </div>
          </div>
        </div>

        <div className="max-h-[540px] overflow-auto">
          <table className="w-full text-left font-mono text-[11px]">
            <thead className="sticky top-0 z-10 border-b border-[#1E222A] bg-[#0D0F13] text-[9.5px] text-zinc-500 uppercase">
              <tr>
                <th className="px-3.5 py-2">RULE TITLE &amp; ID</th>
                <th className="px-3 py-2">LOGSOURCE</th>
                <th className="px-3 py-2">SEVERITY</th>
                <th className="px-3 py-2">MITRE ATT&amp;CK</th>
                <th className="px-3 py-2 text-right">LIVE HITS</th>
                <th className="px-3.5 py-2 text-right">STATE</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1B1F27]">
              {filteredRules.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-8 text-center text-zinc-500">
                    No Sigma rules match the active filter.
                  </td>
                </tr>
              ) : (
                filteredRules.map((rule) => {
                  const isBusy = togglingRuleId === rule.id
                  const lsParts = [
                    rule.logsource.product,
                    rule.logsource.category,
                    rule.logsource.service,
                  ]
                    .filter(Boolean)
                    .map(String)
                  return (
                    <tr
                      key={rule.id}
                      className={`transition-colors ${
                        !rule.enabled
                          ? 'opacity-55 hover:bg-[#13161B]'
                          : rule.hits > 0
                            ? 'bg-[#191512] hover:bg-[#211B16]'
                            : 'hover:bg-[#15181F]'
                      }`}
                    >
                      <td className="px-3.5 py-2.5 align-top">
                        <div className="flex flex-wrap items-center gap-1.5 font-sans text-[12px] font-medium text-zinc-100">
                          <span>{rule.title}</span>
                          {rule.rule_type === 'correlation' && (
                            <span className="rounded border border-[#3D311E] bg-[#1C1812] px-1.5 py-0.2 font-mono text-[8.5px] font-semibold text-[#D4A24C]">
                              SIGMA v2 CORR{rule.correlation_type ? `: ${rule.correlation_type.toUpperCase()}` : ''}
                            </span>
                          )}
                        </div>
                        <div className="text-[9.5px] text-zinc-500">{rule.id}</div>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 align-top text-[10px] text-zinc-400">
                        {lsParts.length > 0 ? lsParts.join(' / ') : 'windows'}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 align-top">
                        <span
                          className={`rounded border px-1.5 py-0.5 text-[9.5px] font-semibold ${severityBadgeClass(rule.level)}`}
                        >
                          {rule.level}
                        </span>
                      </td>
                      <td className="px-3 py-2.5 align-top">
                        <div className="flex flex-wrap gap-1">
                          {rule.mitre.length > 0 ? (
                            rule.mitre.map((tag) => (
                              <span
                                key={tag}
                                className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.5 text-[9px] text-zinc-300"
                              >
                                {tag}
                              </span>
                            ))
                          ) : (
                            <span className="text-zinc-600">—</span>
                          )}
                        </div>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 align-top text-right tabular-nums">
                        <span
                          className={`font-semibold ${
                            rule.hits > 0 ? 'text-[#D4A24C]' : 'text-zinc-500'
                          }`}
                        >
                          {rule.hits}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-3.5 py-2.5 align-top text-right">
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => void onToggleRule(rule.id)}
                          className={`inline-flex items-center gap-1 rounded border px-2 py-1 text-[9.5px] font-semibold transition-colors disabled:opacity-50 cursor-pointer ${
                            rule.enabled
                              ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E] hover:bg-[#19231E]'
                              : 'border-[#272C35] bg-[#14171D] text-zinc-400 hover:text-zinc-200'
                          }`}
                        >
                          {isBusy ? (
                            <Loader2 className="h-3 w-3 animate-spin" />
                          ) : (
                            <Power className="h-3 w-3" />
                          )}
                          <span>{rule.enabled ? 'ARMED' : 'DISABLED'}</span>
                        </button>
                      </td>
                    </tr>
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

/* ============================================================================
 * SUB-VIEW D: Windows Persistence (ASEP) Hunter & Host Hardening Posture
 * ========================================================================== */

function PersistenceAndHardeningSubView({
  persistence,
  loading,
  rescanning,
  lockingBaseline,
  byovdStatus,
  enforcingWdac = false,
  wdacResult,
  onRefreshByovd,
  onEnforceWdac,
  onRefresh,
  onRescan,
  onLockBaseline,
  onInvestigate,
}: {
  persistence: PersistenceResponse | null
  loading: boolean
  rescanning: boolean
  lockingBaseline: boolean
  byovdStatus?: ByovdStatusResponse | null
  enforcingWdac?: boolean
  wdacResult?: EnforceWdacResponse | null
  onRefreshByovd?: () => Promise<void>
  onEnforceWdac?: (dryRun: boolean) => Promise<void>
  onRefresh: () => Promise<void>
  onRescan: () => Promise<void>
  onLockBaseline: () => Promise<void>
  onInvestigate: (
    subjectType: SubjectType,
    subjectId: string,
    context: Record<string, unknown>,
  ) => void
}) {
  const [categoryFilter, setCategoryFilter] = useState('ALL')
  const [driftOnly, setDriftOnly] = useState(false)
  const [suspiciousOnly, setSuspiciousOnly] = useState(false)
  const [search, setSearch] = useState('')
  const [expandedRemediationId, setExpandedRemediationId] = useState<string | null>(null)
  const [copiedRemediationId, setCopiedRemediationId] = useState<string | null>(null)
  const [expandedEntryId, setExpandedEntryId] = useState<string | null>(null)

  const hardening = persistence?.hardening ?? {
    score_pct: 0,
    passed: 0,
    total: 0,
    checks: [],
  }
  const entries = persistence?.entries ?? []
  const categories = useMemo(() => {
    const keys = Object.keys(persistence?.by_category ?? {})
    if (keys.length > 0) return keys
    return Array.from(new Set(entries.map((e) => e.category)))
  }, [persistence, entries])

  const filteredEntries = useMemo(() => {
    const q = search.trim().toLowerCase()
    return entries.filter((e) => {
      if (categoryFilter !== 'ALL' && e.category !== categoryFilter) return false
      if (driftOnly && !e.is_new_drift) return false
      if (suspiciousOnly && e.risk_score < 35) return false
      if (!q) return true
      const hay = `${e.name} ${e.category} ${e.command} ${e.location} ${e.signer} ${e.mitre} ${e.risk_reasons.join(' ')}`.toLowerCase()
      return hay.includes(q)
    })
  }, [entries, categoryFilter, driftOnly, suspiciousOnly, search])

  const handleCopyRemediation = async (checkId: string, cmd: string) => {
    await copyText(cmd)
    setCopiedRemediationId(checkId)
    setTimeout(() => setCopiedRemediationId((prev) => (prev === checkId ? null : prev)), 1600)
  }

  const scoreBarCls =
    hardening.score_pct >= 80
      ? 'bg-[#4A9670]'
      : hardening.score_pct >= 50
        ? 'bg-[#C9963A]'
        : 'bg-[#D95353]'
  const scoreTextCls =
    hardening.score_pct >= 80
      ? 'text-[#6FB38E]'
      : hardening.score_pct >= 50
        ? 'text-[#D4A24C]'
        : 'text-[#E06464]'

  return (
    <div className="space-y-4">
      {/* TOP: Real Host Hardening Posture Score (0-100%) + 10 Real OS Security Checks */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="h-4 w-4 text-[#6FB38E]" />
            <div>
              <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                Real Windows Host Hardening Posture · 10 Live OS Security Controls
              </h3>
              <p className="font-mono text-[9.5px] text-zinc-500">
                DEFENDER RTP · FIREWALL PROFILES · UAC · SMARTSCREEN · SYSMON64 · SACL 4663 · NETPULSE · CROWDSEC · RDP · VBS/SECUREBOOT
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3 font-mono">
            <div className="text-right">
              <div className={`text-[18px] font-bold leading-none tabular-nums ${scoreTextCls}`}>
                {hardening.score_pct}%
              </div>
              <div className="mt-0.5 text-[9.5px] text-zinc-500 tabular-nums">
                {hardening.passed} / {hardening.total} PASSED
              </div>
            </div>
            <button
              type="button"
              disabled={loading}
              onClick={onRefresh}
              className="flex items-center gap-1.5 rounded border border-[#2B303A] bg-[#181C23] px-2.5 py-1.5 text-[10px] text-zinc-300 hover:bg-[#222731] disabled:opacity-50 cursor-pointer"
            >
              <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} />
              <span>SYNC</span>
            </button>
          </div>
        </div>

        {/* Horizontal Progress Bar */}
        <div className="border-b border-[#1E222A] bg-[#0B0C0F] px-4 py-2.5">
          <div className="h-2 w-full overflow-hidden rounded-full bg-[#181C23]">
            <div
              className={`h-full transition-all duration-300 ${scoreBarCls}`}
              style={{ width: `${Math.min(100, Math.max(0, hardening.score_pct))}%` }}
            />
          </div>
        </div>

        {/* 10-Control Checklist Grid */}
        <div className="grid grid-cols-1 gap-2.5 p-4 md:grid-cols-2 xl:grid-cols-5">
          {hardening.checks.length === 0 ? (
            <div className="col-span-full py-6 text-center font-mono text-xs text-zinc-500">
              Waiting for host hardening audit from /api/tracebox/v3/persistence…
            </div>
          ) : (
            hardening.checks.map((chk) => {
              const showRem = expandedRemediationId === chk.id
              return (
                <div
                  key={chk.id}
                  className={`flex flex-col justify-between rounded border p-3 font-mono ${
                    chk.passed
                      ? 'border-[#202B25] bg-[#101412]'
                      : 'border-[#442328] bg-[#181214]'
                  }`}
                >
                  <div className="space-y-1.5">
                    <div className="flex items-start justify-between gap-2">
                      <span className="font-sans text-[11.5px] font-semibold text-zinc-100 leading-tight">
                        {chk.name}
                      </span>
                      {chk.passed ? (
                        <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#6FB38E]" />
                      ) : (
                        <XCircle className="h-3.5 w-3.5 shrink-0 text-[#E06464]" />
                      )}
                    </div>
                    <div className="flex items-center gap-1.5 text-[9px]">
                      <span
                        className={`rounded border px-1.5 py-0.2 font-semibold ${
                          chk.passed
                            ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                            : 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                        }`}
                      >
                        {chk.passed ? 'PASS' : 'ACTION REQ'}
                      </span>
                      <span className="text-zinc-500 uppercase">{chk.category}</span>
                    </div>
                    <p className="text-[10px] leading-snug text-zinc-400">{chk.detail}</p>
                  </div>

                  {!chk.passed && chk.remediation && (
                    <div className="mt-2.5 pt-2 border-t border-[#2A1C1F]">
                      <button
                        type="button"
                        onClick={() =>
                          setExpandedRemediationId((prev) => (prev === chk.id ? null : chk.id))
                        }
                        className="flex w-full items-center justify-between text-[9.5px] font-semibold text-[#D4A24C] hover:text-zinc-100 cursor-pointer"
                      >
                        <span>REMEDIATION CMD</span>
                        {showRem ? (
                          <ChevronDown className="h-3 w-3" />
                        ) : (
                          <ChevronRight className="h-3 w-3" />
                        )}
                      </button>
                      {showRem && (
                        <div className="mt-1.5 rounded border border-[#272C35] bg-[#090A0C] p-2 space-y-1.5">
                          <div className="break-all text-[9.5px] leading-relaxed text-zinc-200">
                            {chk.remediation}
                          </div>
                          <button
                            type="button"
                            onClick={() => void handleCopyRemediation(chk.id, chk.remediation)}
                            className="inline-flex items-center gap-1 rounded border border-[#2F3540] bg-[#14171D] px-2 py-0.5 text-[9px] text-zinc-300 hover:text-white cursor-pointer"
                          >
                            {copiedRemediationId === chk.id ? (
                              <Check className="h-2.5 w-2.5 text-[#6FB38E]" />
                            ) : (
                              <Copy className="h-2.5 w-2.5" />
                            )}
                            <span>{copiedRemediationId === chk.id ? 'COPIED' : 'COPY CMD'}</span>
                          </button>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )
            })
          )}
        </div>
      </section>

      {/* v2.0 Wave 2: BYOVD LOLDrivers Scanner & WDAC Kernel Posture */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-3.5 w-3.5 text-[#D4A24C]" />
            <div>
              <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
                BYOVD LOLDrivers &amp; WDAC Kernel Blocklist Posture
              </h3>
              <p className="font-mono text-[9.5px] text-zinc-500">
                ENUMDEVICEDRIVERS + AUTHENTICODE + HVCI/VBS · {byovdStatus?.loldrivers_index_count ?? 0} SIGNATURES
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 font-mono text-[9.5px]">
            {onRefreshByovd && (
              <button
                type="button"
                onClick={() => void onRefreshByovd()}
                className="rounded border border-[#2B303A] bg-[#181C23] px-2.5 py-1 text-zinc-300 hover:bg-[#222731] cursor-pointer"
              >
                SYNC BYOVD
              </button>
            )}
            {onEnforceWdac && (
              <>
                <button
                  type="button"
                  disabled={enforcingWdac}
                  onClick={() => void onEnforceWdac(true)}
                  className="rounded border border-[#3D311E] bg-[#1C1812] px-2.5 py-1 font-semibold text-[#D4A24C] hover:bg-[#262016] disabled:opacity-50 cursor-pointer"
                >
                  DRY-RUN WDAC POLICY
                </button>
                <button
                  type="button"
                  disabled={enforcingWdac}
                  onClick={() => void onEnforceWdac(false)}
                  className="rounded border border-[#24382E] bg-[#141A17] px-2.5 py-1 font-semibold text-[#6FB38E] hover:bg-[#19231E] disabled:opacity-50 cursor-pointer"
                >
                  ENFORCE WDAC
                </button>
              </>
            )}
          </div>
        </div>

        <div className="space-y-2 p-3.5 font-mono text-[10px]">
          <div className="flex flex-wrap items-center gap-2">
            <span
              className={`rounded border px-1.5 py-0.5 ${
                byovdStatus?.hvci_enabled
                  ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                  : 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
              }`}
            >
              HVCI: {byovdStatus?.hvci_enabled ? 'ENABLED' : 'OFF'}
            </span>
            <span
              className={`rounded border px-1.5 py-0.5 ${
                byovdStatus?.vbs_enabled
                  ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                  : 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
              }`}
            >
              VBS: {byovdStatus?.vbs_enabled ? 'ENABLED' : 'OFF'}
            </span>
            <span
              className={`rounded border px-1.5 py-0.5 ${
                byovdStatus?.vulnerable_driver_blocklist_enabled
                  ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
                  : 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
              }`}
            >
              MS BLOCKLIST: {byovdStatus?.vulnerable_driver_blocklist_enabled ? 'ON' : 'OFF'}
            </span>
            <span className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.5 text-zinc-300">
              WDAC: {byovdStatus?.wdac_posture_status || 'Unknown'}
            </span>
            <span className="text-zinc-400 tabular-nums">
              Loaded Drivers: {byovdStatus?.loaded_drivers_count ?? 0} · Suspicious:{' '}
              {byovdStatus?.suspicious_drivers_count ?? 0} · Alerts: {byovdStatus?.byovd_alerts_count ?? 0}
            </span>
          </div>

          {wdacResult && (
            <div className="rounded border border-[#272C35] bg-[#0B0D10] px-3 py-1.5 text-[9.5px] text-zinc-300">
              WDAC Action ({wdacResult.dry_run ? 'DRY-RUN' : 'ENFORCE'}): {wdacResult.message || wdacResult.wdac_posture_status}
              {wdacResult.policy_path ? ` · ${wdacResult.policy_path}` : ''}
            </div>
          )}

          {byovdStatus && byovdStatus.byovd_alerts.length > 0 && (
            <div className="space-y-1">
              {byovdStatus.byovd_alerts.slice(0, 5).map((al) => (
                <div
                  key={al.id}
                  className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#442328] bg-[#181214] px-2.5 py-1 text-[10px]"
                >
                  <span className="font-semibold text-[#E06464]">
                    {al.driver_name} ({al.cve}) · {al.severity}
                  </span>
                  <span className="text-zinc-400">{al.summary}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>

      {/* BOTTOM: Real Windows Autostart Extension Points (ASEP) Table */}
      <section className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <Layers className="h-3.5 w-3.5 text-zinc-400" />
            <h3 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
              Windows Persistence (ASEP) Hunter · Autostart &amp; Baseline Drift
            </h3>
            <span className="rounded border border-[#272C35] bg-[#0B0D10] px-1.5 py-0.5 font-mono text-[9.5px] text-zinc-400 tabular-nums">
              {persistence?.total_entries ?? 0} ASEPs
            </span>
            {(persistence?.drift_count ?? 0) > 0 && (
              <span className="rounded border border-[#3D311E] bg-[#1C1812] px-1.5 py-0.5 font-mono text-[9.5px] font-semibold text-[#D4A24C] tabular-nums">
                {persistence?.drift_count} NEW DRIFT
              </span>
            )}
            {persistence?.scanned_at && (
              <span className="hidden font-mono text-[9.5px] text-zinc-500 md:inline">
                SCANNED {formatDateTime(persistence.scanned_at)}
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={rescanning}
              onClick={onRescan}
              className="inline-flex items-center gap-1.5 rounded border border-[#2F3540] bg-[#181C23] px-2.5 py-1 font-mono text-[10px] font-semibold text-zinc-200 hover:bg-[#222731] disabled:opacity-50 cursor-pointer"
            >
              {rescanning ? (
                <Loader2 className="h-3 w-3 animate-spin" />
              ) : (
                <RefreshCw className="h-3 w-3" />
              )}
              <span>RESCAN ASEPs</span>
            </button>
            <button
              type="button"
              disabled={lockingBaseline}
              onClick={onLockBaseline}
              className="inline-flex items-center gap-1.5 rounded bg-zinc-100 px-2.5 py-1 font-mono text-[10px] font-semibold text-zinc-950 hover:bg-white disabled:opacity-50 cursor-pointer"
            >
              {lockingBaseline ? (
                <Loader2 className="h-3 w-3 animate-spin" />
              ) : (
                <Lock className="h-3 w-3" />
              )}
              <span>LOCK BASELINE</span>
            </button>
          </div>
        </div>

        {/* Category Filter Pills + New Drift Toggle + Search */}
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-b border-[#1E222A] bg-[#0D0F13] px-4 py-2.5">
          <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
            <button
              type="button"
              onClick={() => setCategoryFilter('ALL')}
              className={`rounded border px-2 py-1 font-medium cursor-pointer ${
                categoryFilter === 'ALL'
                  ? 'border-[#3E4552] bg-[#1D2129] text-zinc-100'
                  : 'border-[#272C35] bg-[#14171D] text-zinc-400 hover:text-zinc-200'
              }`}
            >
              ALL ({entries.length})
            </button>
            {categories.map((cat) => (
              <button
                key={cat}
                type="button"
                onClick={() => setCategoryFilter(cat)}
                className={`rounded border px-2 py-1 font-medium cursor-pointer ${
                  categoryFilter === cat
                    ? 'border-[#3E4552] bg-[#1D2129] text-zinc-100'
                    : 'border-[#272C35] bg-[#14171D] text-zinc-400 hover:text-zinc-200'
                }`}
              >
                {cat.replace(/_/g, ' ')} ({persistence?.by_category[cat] ?? entries.filter((e) => e.category === cat).length})
              </button>
            ))}
            <button
              type="button"
              onClick={() => setDriftOnly((v) => !v)}
              className={`rounded border px-2 py-1 font-semibold cursor-pointer ${
                driftOnly
                  ? 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
                  : 'border-[#272C35] bg-[#14171D] text-zinc-400 hover:text-zinc-200'
              }`}
            >
              New Drift Only ({persistence?.drift_count ?? 0})
            </button>
            <button
              type="button"
              onClick={() => setSuspiciousOnly((v) => !v)}
              className={`rounded border px-2 py-1 font-semibold cursor-pointer ${
                suspiciousOnly
                  ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
                  : 'border-[#272C35] bg-[#14171D] text-zinc-400 hover:text-zinc-200'
              }`}
            >
              Suspicious ({persistence?.suspicious_count ?? 0})
            </button>
          </div>

          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-2 h-3.5 w-3.5 text-zinc-500" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search Run key, Task, Service, signer…"
              className="w-56 rounded border border-[#272C35] bg-[#0A0B0D] py-1.5 pl-8 pr-3 font-mono text-[11px] text-zinc-200 placeholder:text-zinc-600 focus:border-zinc-500 focus:outline-none sm:w-64"
            />
          </div>
        </div>

        <div className="max-h-[520px] overflow-auto">
          <table className="w-full text-left font-mono text-[11px]">
            <thead className="sticky top-0 z-10 border-b border-[#1E222A] bg-[#0D0F13] text-[9.5px] text-zinc-500 uppercase">
              <tr>
                <th className="px-3.5 py-2">ENTRY / CATEGORY</th>
                <th className="px-3 py-2">LOCATION</th>
                <th className="px-3 py-2">COMMAND / TARGET</th>
                <th className="px-3 py-2">SIGNER</th>
                <th className="px-3 py-2">MITRE</th>
                <th className="px-3 py-2">RISK</th>
                <th className="px-3.5 py-2 text-right">ACTION</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1B1F27]">
              {filteredEntries.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-zinc-500">
                    {driftOnly
                      ? 'Zero new persistence drift entries since baseline lock.'
                      : 'No Windows ASEP entries match the active filter.'}
                  </td>
                </tr>
              ) : (
                filteredEntries.map((entry) => {
                  const isExp = expandedEntryId === entry.id
                  return (
                    <tr
                      key={entry.id}
                      onClick={() => setExpandedEntryId((prev) => (prev === entry.id ? null : entry.id))}
                      className={`cursor-pointer transition-colors ${
                        entry.risk_score >= 60
                          ? 'bg-[#191315] hover:bg-[#20171A]'
                          : entry.is_new_drift
                            ? 'bg-[#171410] hover:bg-[#1E1A14]'
                            : 'hover:bg-[#15181F]'
                      }`}
                    >
                      <td className="px-3.5 py-2.5 align-top">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-semibold text-zinc-100">{entry.name}</span>
                          {entry.is_new_drift && (
                            <span className="rounded border border-[#3D311E] bg-[#1C1812] px-1.5 py-0.2 text-[8.5px] font-semibold text-[#D4A24C]">
                              NEW DRIFT
                            </span>
                          )}
                        </div>
                        <div className="mt-0.5 text-[9.5px] text-zinc-500">{entry.category.replace(/_/g, ' ')}</div>
                      </td>
                      <td className="max-w-[220px] px-3 py-2.5 align-top text-[10px] text-zinc-400">
                        <div className={isExp ? 'break-all' : 'truncate'} title={entry.location}>
                          {entry.location}
                        </div>
                      </td>
                      <td className="max-w-md px-3 py-2.5 align-top text-[10.5px] text-zinc-300">
                        <div className={isExp ? 'break-all' : 'truncate'} title={entry.command}>
                          {entry.command || '—'}
                        </div>
                        {entry.risk_reasons.length > 0 && (
                          <div className="mt-0.5 text-[9.5px] text-[#D4A24C]">
                            {entry.risk_reasons.join(' · ')}
                          </div>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 align-top text-[10px] text-zinc-400">
                        {truncateText(entry.signer || 'Unknown', 24)}
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 align-top">
                        <span className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.5 text-[9.5px] text-zinc-300">
                          {entry.mitre}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 align-top tabular-nums">
                        <div className="flex items-center gap-1.5">
                          <span className="w-6 text-right font-semibold text-zinc-200">
                            {Math.round(entry.risk_score)}
                          </span>
                          <div className="h-1.5 w-10 overflow-hidden rounded-full bg-[#1C2028]">
                            <div
                              className={`h-full ${riskBarClass(entry.risk_score)}`}
                              style={{ width: `${Math.min(100, Math.max(4, entry.risk_score))}%` }}
                            />
                          </div>
                        </div>
                      </td>
                      <td
                        className="whitespace-nowrap px-3.5 py-2.5 align-top text-right"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <button
                          type="button"
                          onClick={() =>
                            onInvestigate('detection', entry.id, {
                              title: `Windows Persistence (${entry.category}) · ${entry.name}`,
                              ...entry,
                            })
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
      </section>
    </div>
  )
}

/* ============================================================================
 * Shared Helpers
 * ========================================================================== */

function provenanceNodeIcon(type: string) {
  const t = type.toLowerCase()
  if (t === 'process') return <Terminal className="h-3.5 w-3.5 text-zinc-300" />
  if (t === 'canary') return <Fingerprint className="h-3.5 w-3.5 text-[#E06464]" />
  if (t === 'file') return <HardDrive className="h-3.5 w-3.5 text-[#D4A24C]" />
  if (t === 'dns' || t === 'domain') return <Shield className="h-3.5 w-3.5 text-[#D4A24C]" />
  return <Globe className="h-3.5 w-3.5 text-zinc-400" />
}

function SubViewButton({
  active,
  onClick,
  icon,
  label,
  badge,
  tone,
}: {
  active: boolean
  onClick: () => void
  icon: React.ReactNode
  label: string
  badge?: string
  tone: 'nominal' | 'warn' | 'critical' | 'neutral'
}) {
  const badgeCls =
    tone === 'critical'
      ? 'border-[#442328] bg-[#1E1416] text-[#E06464]'
      : tone === 'warn'
        ? 'border-[#3D311E] bg-[#1C1812] text-[#D4A24C]'
        : tone === 'nominal'
          ? 'border-[#24382E] bg-[#141A17] text-[#6FB38E]'
          : 'border-[#22262E] bg-[#111317] text-zinc-400'
  return (
    <button
      type="button"
      onClick={onClick}
      className={`flex items-center gap-1.5 rounded px-2.5 py-1.5 text-[11px] font-medium transition-colors cursor-pointer ${
        active
          ? 'bg-[#1C2028] text-zinc-100'
          : 'text-zinc-400 hover:bg-[#14171D] hover:text-zinc-200'
      }`}
    >
      <span className={active ? 'text-zinc-100' : 'text-zinc-500'}>{icon}</span>
      <span>{label}</span>
      {badge && (
        <span
          className={`rounded border px-1.5 py-0.2 font-mono text-[9px] font-semibold tabular-nums ${badgeCls}`}
        >
          {badge}
        </span>
      )}
    </button>
  )
}

function MiniStatCell({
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
    <div className="px-3.5 py-2.5">
      <div className="flex items-center justify-between gap-2">
        <span className="truncate font-mono text-[9.5px] font-medium tracking-[0.08em] text-zinc-500">
          {label}
        </span>
        <span className={`h-1.5 w-1.5 shrink-0 rounded-full ${dotCls}`} />
      </div>
      <div className="mt-1 truncate font-mono text-[16px] font-semibold text-zinc-100 tabular-nums">
        {value}
      </div>
      <div className="mt-0.5 truncate font-mono text-[9.5px] tracking-wider text-zinc-500">
        {sub}
      </div>
    </div>
  )
}
