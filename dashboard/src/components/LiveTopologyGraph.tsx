import { useMemo, useState } from 'react'
import {
  Activity,
  Fingerprint,
  Globe,
  Laptop,
  Loader2,
  Lock,
  Pause,
  RefreshCw,
  Shield,
  Skull,
  Sparkles,
  Terminal,
} from 'lucide-react'
import type { SubjectType, TopologyGraph, TopologyNode } from '../types'
import { formatDetailValue, riskColorHex, truncateText } from '../utils'

interface LiveTopologyGraphProps {
  graph: TopologyGraph | null
  loading: boolean
  busyPid: number | null
  onRefresh: () => Promise<void>
  onInvestigate: (
    subjectType: SubjectType,
    subjectId: string,
    context: Record<string, unknown>,
  ) => void
  onSuspendPid: (pid: number) => Promise<void>
  onKillPid: (pid: number) => Promise<void>
  onFirewallBlockIp: (ip: string) => Promise<void>
}

interface PositionedNode {
  node: TopologyNode
  x: number
  y: number
  accent: string
}

const NODE_W = 224
const NODE_H = 62

const COLUMN_TITLES: Record<number, string> = {
  0: 'STAGE 0 · ACTIVE WINDOWS PROCESSES',
  1: 'STAGE 1 · LOCAL HOST & CANARY VAULT',
  2: 'STAGE 2 · REMOTE EXTERNAL ENDPOINTS',
}

function accentForNode(node: TopologyNode): string {
  const status = (node.status ?? '').toLowerCase()
  const risk = node.risk ?? 0
  if (status.includes('trip') || status.includes('block') || status.includes('kill') || risk >= 75) {
    return '#D95353'
  }
  if (status.includes('anom') || status.includes('warn') || status.includes('suspend') || risk >= 40) {
    return '#C9963A'
  }
  if (node.type === 'canary' || node.type === 'host' || status.includes('arm') || status.includes('protect')) {
    return '#4A9670'
  }
  return '#6E7785'
}

export function LiveTopologyGraph({
  graph,
  loading,
  busyPid,
  onRefresh,
  onInvestigate,
  onSuspendPid,
  onKillPid,
  onFirewallBlockIp,
}: LiveTopologyGraphProps) {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null)
  const [confirmKillPid, setConfirmKillPid] = useState<number | null>(null)

  const layout = useMemo(() => {
    const nodes = graph?.nodes ?? []
    const buckets: Record<number, TopologyNode[]> = { 0: [], 1: [], 2: [] }

    for (const n of nodes) {
      let col = typeof n.stage === 'number' ? Math.max(0, Math.min(2, n.stage)) : 0
      if (n.type === 'host' || n.type === 'canary') col = 1
      else if (n.type === 'endpoint') col = 2
      else if (n.type === 'process') col = 0
      buckets[col].push(n)
    }

    // Keep topology crisp & readable (up to 8 per outer column)
    buckets[0] = buckets[0].slice(0, 8)
    buckets[1] = buckets[1].slice(0, 4)
    buckets[2] = buckets[2].slice(0, 8)

    const width = 1140
    const colXs = [24, (width - NODE_W) / 2, width - NODE_W - 24]
    const maxCount = Math.max(2, buckets[0].length, buckets[1].length, buckets[2].length)
    const topPad = 38
    const bottomPad = 18
    const rowStep = 72
    const height = Math.max(250, topPad + bottomPad + maxCount * rowStep)

    const positioned: PositionedNode[] = []
    const byId = new Map<string, PositionedNode>()

    ;[0, 1, 2].forEach((col) => {
      const list = buckets[col]
      const availH = height - topPad - bottomPad
      const spacing = availH / (list.length + 1)
      list.forEach((node, idx) => {
        const y = topPad + spacing * (idx + 1) - NODE_H / 2
        const pn: PositionedNode = {
          node,
          x: colXs[col],
          y,
          accent: accentForNode(node),
        }
        positioned.push(pn)
        byId.set(node.id, pn)
      })
    })

    return { positioned, byId, colXs, width, height }
  }, [graph])

  const inspectedNode = useMemo(() => {
    if (!graph || graph.nodes.length === 0) return null
    if (selectedNodeId) {
      const found = graph.nodes.find((n) => n.id === selectedNodeId)
      if (found) return found
    }
    return graph.nodes.find((n) => n.type === 'host') ?? graph.nodes[0]
  }, [graph, selectedNodeId])

  const visibleEdges = useMemo(() => {
    return (graph?.edges ?? []).filter(
      (e) => layout.byId.has(e.source) && layout.byId.has(e.target),
    )
  }, [graph, layout.byId])

  const detailsObj = inspectedNode?.details ?? {}
  const inspectedPid =
    inspectedNode?.type === 'process' && detailsObj.pid != null
      ? Number(detailsObj.pid)
      : null
  const isProtected = Boolean(detailsObj.is_protected)
  const inspectedIp =
    inspectedNode?.type === 'endpoint'
      ? String(detailsObj.ip ?? inspectedNode.label)
      : null

  const triggerInvestigate = () => {
    if (!inspectedNode) return
    if (inspectedNode.type === 'process') {
      onInvestigate('process', String(inspectedPid ?? inspectedNode.label), {
        label: inspectedNode.label,
        sublabel: inspectedNode.sublabel,
        risk_score: inspectedNode.risk,
        status: inspectedNode.status,
        ...detailsObj,
      })
    } else if (inspectedNode.type === 'endpoint') {
      onInvestigate('ip', inspectedIp ?? inspectedNode.label, {
        ip: inspectedIp ?? inspectedNode.label,
        sublabel: inspectedNode.sublabel,
        risk_score: inspectedNode.risk,
        ...detailsObj,
      })
    } else {
      onInvestigate('detection', inspectedNode.id, {
        node_type: inspectedNode.type,
        label: inspectedNode.label,
        sublabel: inspectedNode.sublabel,
        status: inspectedNode.status,
        ...detailsObj,
      })
    }
  }

  return (
    <section className="obsidian-panel rounded-md overflow-hidden">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-2.5">
          <Activity className="h-3.5 w-3.5 text-zinc-400" />
          <h2 className="text-[11px] font-semibold tracking-[0.12em] text-zinc-200 uppercase">
            Live Host Runtime Topology · Process → Host &amp; Canary → Remote Endpoint
          </h2>
          <span className="rounded border border-[#272C35] bg-[#0B0D10] px-1.5 py-0.5 font-mono text-[9.5px] text-zinc-400 tabular-nums">
            {layout.positioned.length} NODES · {visibleEdges.length} FLOWS
          </span>
        </div>

        <div className="flex items-center gap-4 font-mono text-[10px] text-zinc-500">
          <span className="hidden items-center gap-1.5 sm:flex">
            <span className="h-1.5 w-1.5 rounded-full bg-[#4A9670]" />
            PROTECTED / ARMED
          </span>
          <span className="hidden items-center gap-1.5 sm:flex">
            <span className="h-1.5 w-1.5 rounded-full bg-[#C9963A]" />
            ELEVATED
          </span>
          <span className="hidden items-center gap-1.5 sm:flex">
            <span className="h-1.5 w-1.5 rounded-full bg-[#D95353]" />
            CRITICAL / TRIP
          </span>
          <button
            type="button"
            disabled={loading}
            onClick={onRefresh}
            className="flex items-center gap-1.5 rounded border border-[#2B303A] bg-[#181C23] px-2.5 py-1 text-[10px] text-zinc-300 hover:bg-[#222731] hover:text-zinc-100 disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`h-3 w-3 ${loading ? 'animate-spin' : ''}`} />
            <span>SYNC</span>
          </button>
        </div>
      </div>

      {/* SVG Topology Canvas */}
      <div className="relative overflow-x-auto bg-[#0B0D10] px-4 py-3">
        {layout.positioned.length === 0 ? (
          <div className="flex h-[240px] items-center justify-center font-mono text-xs text-zinc-500">
            Waiting for live process-to-endpoint topology from /api/live/topology…
          </div>
        ) : (
          <svg
            viewBox={`0 0 ${layout.width} ${layout.height}`}
            className="mx-auto block h-auto w-full min-w-[880px] max-h-[440px] select-none"
            role="img"
            aria-label="Live Windows process to remote endpoint topology graph"
          >
            <defs>
              <marker id="topo-arrow-slate" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
                <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#545D6B" />
              </marker>
              <marker id="topo-arrow-amber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
                <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#C9963A" />
              </marker>
              <marker id="topo-arrow-red" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
                <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#D95353" />
              </marker>
              <marker id="topo-arrow-sage" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
                <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#4A9670" />
              </marker>
            </defs>

            {/* Column Headers */}
            {[0, 1, 2].map((col) => (
              <text
                key={col}
                x={layout.colXs[col] + 2}
                y={20}
                fill="#626A78"
                fontSize="9.5"
                fontFamily="JetBrains Mono, monospace"
                fontWeight="600"
                letterSpacing="1"
              >
                {COLUMN_TITLES[col]}
              </text>
            ))}

            {/* Edges */}
            {visibleEdges.map((edge, idx) => {
              const from = layout.byId.get(edge.source)
              const to = layout.byId.get(edge.target)
              if (!from || !to) return null

              const x1 = from.x + NODE_W
              const y1 = from.y + NODE_H / 2
              const x2 = to.x
              const y2 = to.y + NODE_H / 2
              const dx = Math.max(40, Math.abs(x2 - x1) * 0.45)
              const pathD = `M ${x1} ${y1} C ${x1 + dx} ${y1}, ${x2 - dx} ${y2}, ${x2 - 4} ${y2}`

              const sev = (edge.severity ?? 'normal').toLowerCase()
              const isRelated =
                !selectedNodeId ||
                edge.source === selectedNodeId ||
                edge.target === selectedNodeId

              const edgeColor =
                sev === 'critical' || sev === 'high' || to.accent === '#D95353' || from.accent === '#D95353'
                  ? '#D95353'
                  : sev === 'medium' || sev === 'warn' || sev === 'anomaly' || to.accent === '#C9963A'
                    ? '#C9963A'
                    : from.node.type === 'canary' || to.node.type === 'canary'
                      ? '#4A9670'
                      : '#545D6B'

              const markerId =
                edgeColor === '#D95353'
                  ? 'url(#topo-arrow-red)'
                  : edgeColor === '#C9963A'
                    ? 'url(#topo-arrow-amber)'
                    : edgeColor === '#4A9670'
                      ? 'url(#topo-arrow-sage)'
                      : 'url(#topo-arrow-slate)'

              const midX = (x1 + x2) / 2
              const midY = (y1 + y2) / 2

              return (
                <g
                  key={edge.id ?? `${edge.source}_${edge.target}_${idx}`}
                  opacity={isRelated ? 1 : 0.22}
                >
                  <path
                    d={pathD}
                    fill="none"
                    stroke={edgeColor}
                    strokeOpacity="0.25"
                    strokeWidth="1.5"
                  />
                  <path
                    d={pathD}
                    fill="none"
                    stroke={edgeColor}
                    strokeOpacity="0.82"
                    strokeWidth="1.25"
                    markerEnd={markerId}
                    className={edgeColor === '#D95353' ? 'svg-flow-dash-fast' : 'svg-flow-dash'}
                  />
                  {edge.label && isRelated && (
                    <g transform={`translate(${midX}, ${midY})`}>
                      <rect
                        x={-Math.min(48, edge.label.length * 3 + 7)}
                        y={-7.5}
                        width={Math.min(96, edge.label.length * 6 + 14)}
                        height={15}
                        rx={3}
                        fill="#111317"
                        stroke="#252A33"
                        strokeWidth="0.8"
                      />
                      <text
                        textAnchor="middle"
                        y={2.5}
                        fill="#9AA2B1"
                        fontSize="7.8"
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {truncateText(edge.label.toUpperCase(), 14)}
                      </text>
                    </g>
                  )}
                </g>
              )
            })}

            {/* Flat Architectural Nodes */}
            {layout.positioned.map(({ node, x, y, accent }) => {
              const isSelected = inspectedNode?.id === node.id
              const risk = node.risk ?? 0

              return (
                <g
                  key={node.id}
                  transform={`translate(${x}, ${y})`}
                  onClick={() => {
                    setSelectedNodeId(node.id)
                    setConfirmKillPid(null)
                  }}
                  className="cursor-pointer"
                >
                  <rect
                    x={0}
                    y={0}
                    width={NODE_W}
                    height={NODE_H}
                    rx={5}
                    fill={isSelected ? '#191D24' : '#13161B'}
                    stroke={isSelected ? '#D4D8DF' : '#262B35'}
                    strokeWidth={isSelected ? '1.3' : '1'}
                  />
                  <rect
                    x={0.5}
                    y={0.5}
                    width={3}
                    height={NODE_H - 1}
                    rx={1.5}
                    fill={accent}
                  />

                  <text
                    x={11}
                    y={16}
                    fill="#7A8291"
                    fontSize="8.2"
                    fontFamily="JetBrains Mono, monospace"
                    fontWeight="600"
                    letterSpacing="0.6"
                  >
                    {truncateText(`${node.type.toUpperCase()} · ${(node.status ?? 'ACTIVE').toUpperCase()}`, 26)}
                  </text>

                  {risk > 0 && (
                    <g transform={`translate(${NODE_W - 34}, 7)`}>
                      <rect
                        x={0}
                        y={0}
                        width={26}
                        height={13}
                        rx={2.5}
                        fill="#0B0D10"
                        stroke="#252A33"
                        strokeWidth="0.8"
                      />
                      <text
                        x={13}
                        y={9.5}
                        textAnchor="middle"
                        fill={riskColorHex(risk)}
                        fontSize="8.5"
                        fontFamily="JetBrains Mono, monospace"
                        fontWeight="700"
                      >
                        {Math.round(risk)}
                      </text>
                    </g>
                  )}

                  <text
                    x={11}
                    y={35}
                    fill="#ECEEF2"
                    fontSize="11.5"
                    fontFamily="Inter, sans-serif"
                    fontWeight="600"
                  >
                    {truncateText(node.label, 27)}
                  </text>

                  <text
                    x={11}
                    y={51}
                    fill="#7E8796"
                    fontSize="8.8"
                    fontFamily="JetBrains Mono, monospace"
                  >
                    {truncateText(node.sublabel || node.id, 32)}
                  </text>
                </g>
              )
            })}
          </svg>
        )}
      </div>

      {/* Forensic Node Inspector Strip & Direct OS Quick Actions */}
      {inspectedNode && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#1E222A] bg-[#101216] px-4 py-2.5 font-mono text-[11px]">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <span className="flex items-center gap-1.5 font-semibold text-zinc-100">
              {nodeIcon(inspectedNode.type)}
              <span>{inspectedNode.label}</span>
            </span>
            <span className="rounded border border-[#272C35] bg-[#181B20] px-1.5 py-0.5 text-[9.5px] text-zinc-400 uppercase">
              {inspectedNode.type}
            </span>
            {Object.entries(detailsObj)
              .filter(
                ([k, v]) =>
                  k !== 'is_protected' &&
                  v !== null &&
                  v !== undefined &&
                  v !== '' &&
                  !(Array.isArray(v) && v.length === 0),
              )
              .slice(0, 6)
              .map(([k, v]) => (
                <span
                  key={k}
                  className="rounded border border-[#22262E] bg-[#0B0D10] px-2 py-0.5 text-[10px] text-zinc-300"
                >
                  <span className="text-zinc-500">{k}: </span>
                  <span className="text-zinc-200">{truncateText(formatDetailValue(v), 42)}</span>
                </span>
              ))}
          </div>

          {/* Direct Action Strip */}
          <div className="flex shrink-0 flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={triggerInvestigate}
              className="flex items-center gap-1.5 rounded bg-zinc-100 px-2.5 py-1 text-[10px] font-semibold text-zinc-950 hover:bg-white cursor-pointer"
            >
              <Sparkles className="h-3 w-3" />
              <span>AI INVESTIGATE</span>
            </button>

            {inspectedNode.type === 'process' && inspectedPid != null && inspectedPid > 0 && (
              isProtected ? (
                <span
                  title="Protected Windows / tracebox system process — termination disabled"
                  className="inline-flex items-center gap-1 rounded border border-[#272C35] bg-[#14171D] px-2 py-1 text-[10px] text-zinc-500"
                >
                  <Lock className="h-3 w-3" />
                  <span>OS PROTECTED</span>
                </span>
              ) : (
                <>
                  <button
                    type="button"
                    disabled={busyPid === inspectedPid}
                    onClick={() => onSuspendPid(inspectedPid)}
                    className="flex items-center gap-1 rounded border border-[#3D311E] bg-[#1C1812] px-2.5 py-1 text-[10px] font-semibold text-[#D4A24C] hover:bg-[#262016] disabled:opacity-50 cursor-pointer"
                  >
                    {busyPid === inspectedPid ? (
                      <Loader2 className="h-3 w-3 animate-spin" />
                    ) : (
                      <Pause className="h-3 w-3" />
                    )}
                    <span>SUSPEND PID</span>
                  </button>

                  {confirmKillPid === inspectedPid ? (
                    <button
                      type="button"
                      disabled={busyPid === inspectedPid}
                      onClick={() => {
                        setConfirmKillPid(null)
                        void onKillPid(inspectedPid)
                      }}
                      className="flex items-center gap-1 rounded border border-[#6E2C33] bg-[#361619] px-2.5 py-1 text-[10px] font-semibold text-[#F08080] hover:bg-[#471D21] cursor-pointer"
                    >
                      <Skull className="h-3 w-3" />
                      <span>CONFIRM KILL {inspectedPid}</span>
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled={busyPid === inspectedPid}
                      onClick={() => setConfirmKillPid(inspectedPid)}
                      className="flex items-center gap-1 rounded border border-[#442328] bg-[#1E1416] px-2.5 py-1 text-[10px] font-semibold text-[#E06464] hover:bg-[#29191C] disabled:opacity-50 cursor-pointer"
                    >
                      <Skull className="h-3 w-3" />
                      <span>KILL PID</span>
                    </button>
                  )}
                </>
              )
            )}

            {inspectedNode.type === 'endpoint' && inspectedIp && (
              <button
                type="button"
                onClick={() => onFirewallBlockIp(inspectedIp)}
                className="flex items-center gap-1 rounded border border-[#442328] bg-[#1E1416] px-2.5 py-1 text-[10px] font-semibold text-[#E06464] hover:bg-[#29191C] cursor-pointer"
              >
                <Shield className="h-3 w-3" />
                <span>FW BLOCK</span>
              </button>
            )}
          </div>
        </div>
      )}
    </section>
  )
}

function nodeIcon(type: string) {
  const t = type.toLowerCase()
  if (t === 'process') return <Terminal className="h-3.5 w-3.5 text-zinc-300" />
  if (t === 'host') return <Laptop className="h-3.5 w-3.5 text-[#6FB38E]" />
  if (t === 'canary') return <Fingerprint className="h-3.5 w-3.5 text-[#D4A24C]" />
  return <Globe className="h-3.5 w-3.5 text-zinc-400" />
}
