import { useMemo, useState } from 'react'
import { ArrowUpDown, HardDrive } from 'lucide-react'
import type { TimeseriesPoint } from '../types'
import { formatNumRate, formatTimeShort } from '../utils'

interface LiveMetricsChartsProps {
  timeseries: TimeseriesPoint[]
  netpulseBaselineKbps?: number | null
}

const CHART_W = 560
const CHART_H = 176
const PAD = { top: 14, right: 44, bottom: 24, left: 10 }
const PLOT_W = CHART_W - PAD.left - PAD.right
const PLOT_H = CHART_H - PAD.top - PAD.bottom

export function LiveMetricsCharts({
  timeseries,
  netpulseBaselineKbps,
}: LiveMetricsChartsProps) {
  const points = useMemo(() => {
    if (timeseries.length === 0) return []
    return timeseries.slice(-60)
  }, [timeseries])

  return (
    <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
      <NetworkThroughputChart points={points} baselineKbps={netpulseBaselineKbps} />
      <DiskPressureChart points={points} />
    </div>
  )
}

function NetworkThroughputChart({
  points,
  baselineKbps,
}: {
  points: TimeseriesPoint[]
  baselineKbps?: number | null
}) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null)

  const stats = useMemo(() => {
    if (points.length === 0) {
      return { curTx: 0, curRx: 0, peakTx: 0, peakRx: 0, avgTotal: 0, maxY: 100 }
    }
    let peakTx = 0
    let peakRx = 0
    let sumTotal = 0
    for (const p of points) {
      if (p.net_tx_kbps > peakTx) peakTx = p.net_tx_kbps
      if (p.net_rx_kbps > peakRx) peakRx = p.net_rx_kbps
      sumTotal += p.net_tx_kbps + p.net_rx_kbps
    }
    const last = points[points.length - 1]
    const rawMax = Math.max(peakTx, peakRx, baselineKbps ?? 0, 10)
    const maxY = niceScaleMax(rawMax * 1.18)
    return {
      curTx: last.net_tx_kbps,
      curRx: last.net_rx_kbps,
      peakTx,
      peakRx,
      avgTotal: sumTotal / points.length,
      maxY,
    }
  }, [points, baselineKbps])

  const computedBaseline = useMemo(() => {
    if (baselineKbps != null && baselineKbps > 0) return baselineKbps
    if (points.length < 4) return null
    const avg = points.reduce((acc, p) => acc + p.net_tx_kbps + p.net_rx_kbps, 0) / (points.length * 2)
    return avg > 0 ? avg : null
  }, [baselineKbps, points])

  const coords = useMemo(() => {
    if (points.length === 0) return []
    const denom = Math.max(1, points.length - 1)
    return points.map((p, idx) => {
      const x = PAD.left + (points.length === 1 ? PLOT_W : (idx / denom) * PLOT_W)
      const yTx = PAD.top + PLOT_H - Math.min(1, p.net_tx_kbps / stats.maxY) * PLOT_H
      const yRx = PAD.top + PLOT_H - Math.min(1, p.net_rx_kbps / stats.maxY) * PLOT_H
      return { x, yTx, yRx, point: p }
    })
  }, [points, stats.maxY])

  const txLine = coords.map((c) => `${c.x.toFixed(1)},${c.yTx.toFixed(1)}`).join(' ')
  const rxLine = coords.map((c) => `${c.x.toFixed(1)},${c.yRx.toFixed(1)}`).join(' ')
  const txArea =
    coords.length > 1
      ? `${coords[0].x.toFixed(1)},${PAD.top + PLOT_H} ${txLine} ${coords[coords.length - 1].x.toFixed(1)},${PAD.top + PLOT_H}`
      : ''
  const rxArea =
    coords.length > 1
      ? `${coords[0].x.toFixed(1)},${PAD.top + PLOT_H} ${rxLine} ${coords[coords.length - 1].x.toFixed(1)},${PAD.top + PLOT_H}`
      : ''

  const hovered = hoverIdx != null && coords[hoverIdx] ? coords[hoverIdx] : null
  const yTicks = [0, 0.25, 0.5, 0.75, 1].map((frac) => ({
    val: stats.maxY * frac,
    y: PAD.top + PLOT_H * (1 - frac),
  }))

  const baselineY =
    computedBaseline != null && computedBaseline <= stats.maxY
      ? PAD.top + PLOT_H - (computedBaseline / stats.maxY) * PLOT_H
      : null

  return (
    <section className="obsidian-panel rounded-md overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
        <div className="flex items-center gap-2">
          <ArrowUpDown className="h-3.5 w-3.5 text-zinc-400" />
          <div>
            <h2 className="text-[11px] font-semibold tracking-[0.11em] text-zinc-200 uppercase">
              Live Network Egress / Ingress Throughput
            </h2>
            <p className="font-mono text-[9.5px] text-zinc-500">
              REAL OS NIC DELTAS · 1.5S STREAM · NETPULSE BASELINE
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3 font-mono text-[10.5px] tabular-nums">
          <span className="flex items-center gap-1.5 text-zinc-200">
            <span className="h-2 w-2 rounded-[2px] bg-[#C9963A]" />
            TX <strong className="text-[#D4A24C]">{formatNumRate(stats.curTx, 1)}</strong>
            <span className="text-[9.5px] text-zinc-500">KB/s</span>
          </span>
          <span className="flex items-center gap-1.5 text-zinc-200">
            <span className="h-2 w-2 rounded-[2px] bg-[#8C94A3]" />
            RX <strong className="text-zinc-100">{formatNumRate(stats.curRx, 1)}</strong>
            <span className="text-[9.5px] text-zinc-500">KB/s</span>
          </span>
          <span className="hidden rounded border border-[#22262E] bg-[#0B0D10] px-1.5 py-0.5 text-[9.5px] text-zinc-400 sm:inline">
            PEAK {formatNumRate(Math.max(stats.peakTx, stats.peakRx), 1)} KB/s
          </span>
        </div>
      </div>

      <div className="relative bg-[#0B0D10] px-3 pt-2 pb-1.5">
        {points.length === 0 ? (
          <div className="flex h-[176px] items-center justify-center font-mono text-[11px] text-zinc-500">
            Waiting for live WebSocket telemetry ticks (/ws/live)…
          </div>
        ) : (
          <svg
            viewBox={`0 0 ${CHART_W} ${CHART_H}`}
            className="block h-[176px] w-full select-none"
            onMouseLeave={() => setHoverIdx(null)}
            onMouseMove={(e) => {
              const rect = e.currentTarget.getBoundingClientRect()
              const relX = ((e.clientX - rect.left) / rect.width) * CHART_W
              const clamped = Math.max(0, Math.min(PLOT_W, relX - PAD.left))
              const idx = Math.round((clamped / PLOT_W) * Math.max(0, coords.length - 1))
              setHoverIdx(idx)
            }}
          >
            <defs>
              <linearGradient id="txAreaGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#C9963A" stopOpacity="0.24" />
                <stop offset="100%" stopColor="#C9963A" stopOpacity="0.01" />
              </linearGradient>
              <linearGradient id="rxAreaGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#8C94A3" stopOpacity="0.18" />
                <stop offset="100%" stopColor="#8C94A3" stopOpacity="0.01" />
              </linearGradient>
            </defs>

            {/* Horizontal Gridlines & Right Y-Axis Ticks */}
            {yTicks.map((t, idx) => (
              <g key={idx}>
                <line
                  x1={PAD.left}
                  x2={PAD.left + PLOT_W}
                  y1={t.y}
                  y2={t.y}
                  stroke="#1B1F27"
                  strokeWidth="1"
                  strokeDasharray={idx === 0 ? undefined : '2 3'}
                />
                <text
                  x={PAD.left + PLOT_W + 6}
                  y={t.y + 3}
                  fill="#666E7C"
                  fontSize="8.5"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {formatAxisVal(t.val)}
                </text>
              </g>
            ))}

            {/* NetPulse Baseline Reference Line */}
            {baselineY != null && (
              <g>
                <line
                  x1={PAD.left}
                  x2={PAD.left + PLOT_W}
                  y1={baselineY}
                  y2={baselineY}
                  stroke="#4A9670"
                  strokeOpacity="0.55"
                  strokeWidth="1"
                  strokeDasharray="4 4"
                />
                <text
                  x={PAD.left + 4}
                  y={Math.max(PAD.top + 9, baselineY - 4)}
                  fill="#6FB38E"
                  fontSize="8"
                  fontFamily="JetBrains Mono, monospace"
                >
                  NETPULSE BASELINE {formatNumRate(computedBaseline, 1)} KB/s
                </text>
              </g>
            )}

            {/* Area Fills */}
            {rxArea && <polygon points={rxArea} fill="url(#rxAreaGrad)" />}
            {txArea && <polygon points={txArea} fill="url(#txAreaGrad)" />}

            {/* Polylines */}
            {coords.length > 1 && (
              <>
                <polyline
                  points={rxLine}
                  fill="none"
                  stroke="#8C94A3"
                  strokeWidth="1.5"
                  strokeLinejoin="round"
                />
                <polyline
                  points={txLine}
                  fill="none"
                  stroke="#C9963A"
                  strokeWidth="1.7"
                  strokeLinejoin="round"
                />
              </>
            )}

            {/* Bottom Time Labels */}
            {renderXLabels(coords)}

            {/* Hover Crosshair & Markers */}
            {hovered && (
              <g>
                <line
                  x1={hovered.x}
                  x2={hovered.x}
                  y1={PAD.top}
                  y2={PAD.top + PLOT_H}
                  stroke="#3E4552"
                  strokeWidth="1"
                  strokeDasharray="2 2"
                />
                <circle cx={hovered.x} cy={hovered.yRx} r="3" fill="#0B0D10" stroke="#B6BDC9" strokeWidth="1.5" />
                <circle cx={hovered.x} cy={hovered.yTx} r="3.2" fill="#0B0D10" stroke="#D4A24C" strokeWidth="1.6" />
              </g>
            )}
          </svg>
        )}

        {/* Hover Precision Readout Tooltip */}
        {hovered && (
          <div
            className="pointer-events-none absolute top-3 rounded border border-[#2C313B] bg-[#13161C]/95 px-2.5 py-1.5 font-mono text-[10px] text-zinc-200 tabular-nums"
            style={{
              left: hovered.x > CHART_W * 0.58 ? '16px' : undefined,
              right: hovered.x <= CHART_W * 0.58 ? '56px' : undefined,
            }}
          >
            <div className="text-[9.5px] text-zinc-500">{formatTimeShort(hovered.point.ts)}</div>
            <div className="mt-0.5 flex items-center gap-3">
              <span className="text-[#D4A24C]">TX {formatNumRate(hovered.point.net_tx_kbps, 1)} KB/s</span>
              <span className="text-zinc-200">RX {formatNumRate(hovered.point.net_rx_kbps, 1)} KB/s</span>
            </div>
            <div className="text-[9.5px] text-zinc-500">
              Sockets: {hovered.point.active_sockets}
            </div>
          </div>
        )}
      </div>
    </section>
  )
}

function DiskPressureChart({ points }: { points: TimeseriesPoint[] }) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null)

  const stats = useMemo(() => {
    if (points.length === 0) {
      return { curRead: 0, curWrite: 0, peakRead: 0, peakWrite: 0, maxY: 20 }
    }
    let peakRead = 0
    let peakWrite = 0
    for (const p of points) {
      if (p.disk_read_mbps > peakRead) peakRead = p.disk_read_mbps
      if (p.disk_write_mbps > peakWrite) peakWrite = p.disk_write_mbps
    }
    const last = points[points.length - 1]
    const rawMax = Math.max(peakRead, peakWrite, 5)
    return {
      curRead: last.disk_read_mbps,
      curWrite: last.disk_write_mbps,
      peakRead,
      peakWrite,
      maxY: niceScaleMax(rawMax * 1.2),
    }
  }, [points])

  const coords = useMemo(() => {
    if (points.length === 0) return []
    const denom = Math.max(1, points.length - 1)
    return points.map((p, idx) => {
      const x = PAD.left + (points.length === 1 ? PLOT_W : (idx / denom) * PLOT_W)
      const yRead = PAD.top + PLOT_H - Math.min(1, p.disk_read_mbps / stats.maxY) * PLOT_H
      const yWrite = PAD.top + PLOT_H - Math.min(1, p.disk_write_mbps / stats.maxY) * PLOT_H
      return { x, yRead, yWrite, point: p }
    })
  }, [points, stats.maxY])

  const readLine = coords.map((c) => `${c.x.toFixed(1)},${c.yRead.toFixed(1)}`).join(' ')
  const writeLine = coords.map((c) => `${c.x.toFixed(1)},${c.yWrite.toFixed(1)}`).join(' ')
  const readArea =
    coords.length > 1
      ? `${coords[0].x.toFixed(1)},${PAD.top + PLOT_H} ${readLine} ${coords[coords.length - 1].x.toFixed(1)},${PAD.top + PLOT_H}`
      : ''

  const hovered = hoverIdx != null && coords[hoverIdx] ? coords[hoverIdx] : null
  const yTicks = [0, 0.25, 0.5, 0.75, 1].map((frac) => ({
    val: stats.maxY * frac,
    y: PAD.top + PLOT_H * (1 - frac),
  }))

  const isSpike = stats.curRead >= 15 || stats.peakRead >= 25
  const readStroke = isSpike ? '#D95353' : '#D4D8DF'

  return (
    <section className="obsidian-panel rounded-md overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
        <div className="flex items-center gap-2">
          <HardDrive className="h-3.5 w-3.5 text-zinc-400" />
          <div>
            <h2 className="text-[11px] font-semibold tracking-[0.11em] text-zinc-200 uppercase">
              Live Disk Read / Write Exfiltration Pressure
            </h2>
            <p className="font-mono text-[9.5px] text-zinc-500">
              BULK FILE STAGING RADAR · REAL WINDOWS I/O COUNTERS (MB/S)
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3 font-mono text-[10.5px] tabular-nums">
          <span className="flex items-center gap-1.5 text-zinc-200">
            <span
              className={`h-2 w-2 rounded-[2px] ${isSpike ? 'bg-[#D95353]' : 'bg-[#D4D8DF]'}`}
            />
            READ{' '}
            <strong className={isSpike ? 'text-[#E06464]' : 'text-zinc-100'}>
              {formatNumRate(stats.curRead, 2)}
            </strong>
            <span className="text-[9.5px] text-zinc-500">MB/s</span>
          </span>
          <span className="flex items-center gap-1.5 text-zinc-200">
            <span className="h-2 w-2 rounded-[2px] bg-[#6E7785]" />
            WRITE <strong className="text-zinc-300">{formatNumRate(stats.curWrite, 2)}</strong>
            <span className="text-[9.5px] text-zinc-500">MB/s</span>
          </span>
          <span className="hidden rounded border border-[#22262E] bg-[#0B0D10] px-1.5 py-0.5 text-[9.5px] text-zinc-400 sm:inline">
            PEAK {formatNumRate(stats.peakRead, 2)} MB/s
          </span>
        </div>
      </div>

      <div className="relative bg-[#0B0D10] px-3 pt-2 pb-1.5">
        {points.length === 0 ? (
          <div className="flex h-[176px] items-center justify-center font-mono text-[11px] text-zinc-500">
            Waiting for live disk I/O telemetry ticks…
          </div>
        ) : (
          <svg
            viewBox={`0 0 ${CHART_W} ${CHART_H}`}
            className="block h-[176px] w-full select-none"
            onMouseLeave={() => setHoverIdx(null)}
            onMouseMove={(e) => {
              const rect = e.currentTarget.getBoundingClientRect()
              const relX = ((e.clientX - rect.left) / rect.width) * CHART_W
              const clamped = Math.max(0, Math.min(PLOT_W, relX - PAD.left))
              const idx = Math.round((clamped / PLOT_W) * Math.max(0, coords.length - 1))
              setHoverIdx(idx)
            }}
          >
            <defs>
              <linearGradient id="diskReadGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor={readStroke} stopOpacity="0.22" />
                <stop offset="100%" stopColor={readStroke} stopOpacity="0.01" />
              </linearGradient>
            </defs>

            {yTicks.map((t, idx) => (
              <g key={idx}>
                <line
                  x1={PAD.left}
                  x2={PAD.left + PLOT_W}
                  y1={t.y}
                  y2={t.y}
                  stroke="#1B1F27"
                  strokeWidth="1"
                  strokeDasharray={idx === 0 ? undefined : '2 3'}
                />
                <text
                  x={PAD.left + PLOT_W + 6}
                  y={t.y + 3}
                  fill="#666E7C"
                  fontSize="8.5"
                  fontFamily="JetBrains Mono, monospace"
                >
                  {formatAxisVal(t.val)}
                </text>
              </g>
            ))}

            {/* 10 MB/s Bulk Staging Watch Line if in viewport */}
            {stats.maxY >= 12 && (
              <g>
                <line
                  x1={PAD.left}
                  x2={PAD.left + PLOT_W}
                  y1={PAD.top + PLOT_H - (10 / stats.maxY) * PLOT_H}
                  y2={PAD.top + PLOT_H - (10 / stats.maxY) * PLOT_H}
                  stroke="#D95353"
                  strokeOpacity="0.4"
                  strokeWidth="1"
                  strokeDasharray="4 4"
                />
                <text
                  x={PAD.left + 4}
                  y={PAD.top + PLOT_H - (10 / stats.maxY) * PLOT_H - 4}
                  fill="#B46262"
                  fontSize="8"
                  fontFamily="JetBrains Mono, monospace"
                >
                  STAGING THRESHOLD 10 MB/s
                </text>
              </g>
            )}

            {readArea && <polygon points={readArea} fill="url(#diskReadGrad)" />}

            {/* Subtle Write Impulse Bars */}
            {coords.map((c, idx) => {
              const barH = Math.max(0, PAD.top + PLOT_H - c.yWrite)
              if (barH <= 0.5) return null
              return (
                <rect
                  key={idx}
                  x={c.x - 1.5}
                  y={c.yWrite}
                  width={3}
                  height={barH}
                  fill="#6E7785"
                  fillOpacity="0.35"
                />
              )
            })}

            {coords.length > 1 && (
              <>
                <polyline
                  points={writeLine}
                  fill="none"
                  stroke="#6E7785"
                  strokeWidth="1.2"
                  strokeLinejoin="round"
                />
                <polyline
                  points={readLine}
                  fill="none"
                  stroke={readStroke}
                  strokeWidth="1.7"
                  strokeLinejoin="round"
                />
              </>
            )}

            {renderXLabels(coords)}

            {hovered && (
              <g>
                <line
                  x1={hovered.x}
                  x2={hovered.x}
                  y1={PAD.top}
                  y2={PAD.top + PLOT_H}
                  stroke="#3E4552"
                  strokeWidth="1"
                  strokeDasharray="2 2"
                />
                <circle cx={hovered.x} cy={hovered.yWrite} r="2.8" fill="#0B0D10" stroke="#8C94A3" strokeWidth="1.4" />
                <circle cx={hovered.x} cy={hovered.yRead} r="3.2" fill="#0B0D10" stroke={readStroke} strokeWidth="1.6" />
              </g>
            )}
          </svg>
        )}

        {hovered && (
          <div
            className="pointer-events-none absolute top-3 rounded border border-[#2C313B] bg-[#13161C]/95 px-2.5 py-1.5 font-mono text-[10px] text-zinc-200 tabular-nums"
            style={{
              left: hovered.x > CHART_W * 0.58 ? '16px' : undefined,
              right: hovered.x <= CHART_W * 0.58 ? '56px' : undefined,
            }}
          >
            <div className="text-[9.5px] text-zinc-500">{formatTimeShort(hovered.point.ts)}</div>
            <div className="mt-0.5 flex items-center gap-3">
              <span className={hovered.point.disk_read_mbps >= 10 ? 'text-[#E06464]' : 'text-zinc-100'}>
                READ {formatNumRate(hovered.point.disk_read_mbps, 2)} MB/s
              </span>
              <span className="text-zinc-400">
                WRITE {formatNumRate(hovered.point.disk_write_mbps, 2)} MB/s
              </span>
            </div>
            <div className="text-[9.5px] text-zinc-500">
              Anomaly Index: {Math.round(hovered.point.anomaly_score)}
            </div>
          </div>
        )}
      </div>
    </section>
  )
}

function renderXLabels(coords: Array<{ x: number; point: TimeseriesPoint }>) {
  if (coords.length === 0) return null
  const idxs =
    coords.length <= 2
      ? coords.map((_, i) => i)
      : [0, Math.floor(coords.length / 2), coords.length - 1]
  return idxs.map((i) => {
    const c = coords[i]
    const anchor = i === 0 ? 'start' : i === coords.length - 1 ? 'end' : 'middle'
    return (
      <text
        key={i}
        x={c.x}
        y={CHART_H - 6}
        textAnchor={anchor}
        fill="#5C6470"
        fontSize="8.5"
        fontFamily="JetBrains Mono, monospace"
      >
        {formatTimeShort(c.point.ts)}
      </text>
    )
  })
}

function niceScaleMax(val: number): number {
  if (val <= 1) return 1
  const exp = Math.floor(Math.log10(val))
  const mag = Math.pow(10, exp)
  const norm = val / mag
  if (norm <= 1.2) return 1.2 * mag
  if (norm <= 2) return 2 * mag
  if (norm <= 2.5) return 2.5 * mag
  if (norm <= 5) return 5 * mag
  return 10 * mag
}

function formatAxisVal(v: number): string {
  if (v >= 1000) return `${(v / 1000).toFixed(1)}k`
  if (v >= 10) return v.toFixed(0)
  return v.toFixed(1)
}
