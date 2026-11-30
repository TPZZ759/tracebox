import type { AllowlistKind, LiveDetection } from './types'

export function severityBadgeClass(severity?: string | null): string {
  const s = String(severity || '').toUpperCase()
  if (s === 'CRITICAL' || s === 'CRIT' || s === 'ERROR') {
    return 'bg-[#1E1416] text-[#E06464] border-[#442328]'
  }
  if (s === 'HIGH') {
    return 'bg-[#1D1713] text-[#D88C54] border-[#3F2D20]'
  }
  if (s === 'MEDIUM' || s === 'MED' || s === 'WARNING' || s === 'WARN' || s === 'ANOMALY') {
    return 'bg-[#1C1812] text-[#D4A24C] border-[#3D311E]'
  }
  if (s === 'LOW' || s === 'INFO' || s === 'NOMINAL' || s === 'NORMAL' || s === 'CLEAN') {
    return 'bg-[#141A17] text-[#6FB38E] border-[#24382E]'
  }
  return 'bg-[#181B20] text-[#9EA6B3] border-[#272C35]'
}

export function detectionTypeLabel(type?: string | null): string {
  const t = String(type || 'detection').toLowerCase()
  if (t.includes('infostealer') || t.includes('vault_access')) return 'VAULT_GUARD'
  if (t.includes('malwarebazaar')) return 'MALWAREBAZAAR'
  if (t.includes('canary')) return 'CANARY_TRIP'
  if (t.includes('block') || t.includes('kill')) return 'PROC_BLOCKED'
  if (t.includes('ja4')) return 'JA4_THREAT'
  if (t.includes('wire_dpi')) return 'WIRE_DPI'
  if (t.includes('memory')) return 'MEM_INJECT'
  if (t.includes('lineage')) return 'LINEAGE_RISK'
  if (t.includes('dns')) return 'DNS_ENTROPY'
  if (t.includes('port')) return 'PORT_EXPOSURE'
  if (t.includes('powershell') || t === 'ps_log') return 'POWERSHELL'
  if (t.includes('defender')) return 'DEFENDER'
  if (t.includes('netpulse') || t.includes('beacon')) return 'NETPULSE'
  if (t.includes('io') || t.includes('disk')) return 'IO_SPIKE'
  if (t.includes('os_exec') || t.includes('process')) return 'OS_EXEC'
  return t.replace(/-/g, '_').toUpperCase()
}

export function detectionTypeBadgeClass(type?: string | null): string {
  const t = String(type || '').toLowerCase()
  if (
    t.includes('canary') ||
    t.includes('infostealer') ||
    t.includes('vault_access') ||
    t.includes('malwarebazaar') ||
    t.includes('ja4') ||
    t.includes('kill') ||
    t.includes('block')
  ) {
    return 'bg-[#1E1416] text-[#E06464] border-[#442328]'
  }
  if (
    t.includes('dns') ||
    t.includes('port') ||
    t.includes('io') ||
    t.includes('netpulse') ||
    t.includes('memory') ||
    t.includes('lineage') ||
    t.includes('wire_dpi')
  ) {
    return 'bg-[#1C1812] text-[#D4A24C] border-[#3D311E]'
  }
  return 'bg-[#181B20] text-[#9EA6B3] border-[#272C35]'
}

const NON_SUPPRESSIBLE_DETECTION_TOKENS = [
  'canary',
  'infostealer',
  'vault_access',
  'malwarebazaar',
]

const DOMAIN_REGEX = /\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)\b/i

function extractDomainCandidate(det: LiveDetection): string | null {
  const details = det.details ?? {}
  for (const key of ['domain', 'entry', 'query_name', 'sni', 'hostname']) {
    const raw = details[key]
    if (typeof raw === 'string' && raw.trim().includes('.')) {
      return raw.trim().toLowerCase()
    }
  }
  if (det.subject_id && det.subject_id.includes('.') && !/^\d+\.\d+\.\d+\.\d+$/.test(det.subject_id)) {
    return det.subject_id.trim().toLowerCase()
  }
  for (const text of [det.title, det.summary]) {
    if (!text) continue
    const match = text.match(DOMAIN_REGEX)
    if (match?.[1] && !/^\d+\.\d+\.\d+\.\d+$/.test(match[1])) {
      return match[1].toLowerCase()
    }
  }
  return null
}

/**
 * Resolves the allowlist entry (domain / process / ip) for a suppressible false-positive detection.
 * Returns null for critical hard-alert sensors (canary_trip, infostealer_vault_access, malwarebazaar_hit)
 * or detections without a concrete suppressible artifact.
 */
export function deriveAllowlistTargetFromDetection(det: LiveDetection): {
  kind: AllowlistKind
  value: string
  note: string
} | null {
  const t = String(det.type || '').toLowerCase()
  if (NON_SUPPRESSIBLE_DETECTION_TOKENS.some((tok) => t.includes(tok))) {
    return null
  }

  const label = detectionTypeLabel(det.type)

  if (t.includes('dns')) {
    const domain = extractDomainCandidate(det)
    if (domain) {
      return { kind: 'domain', value: domain, note: `Silenced ${label} false positive` }
    }
    if (det.ip) {
      return { kind: 'ip', value: det.ip.trim(), note: `Silenced ${label} false positive` }
    }
  }

  if (t.includes('netpulse') || t.includes('beacon') || t.includes('wire_dpi')) {
    const domain = extractDomainCandidate(det)
    if (domain) {
      return { kind: 'domain', value: domain, note: `Silenced ${label} alert` }
    }
    if (det.ip) {
      return { kind: 'ip', value: det.ip.trim(), note: `Silenced ${label} alert` }
    }
  }

  if (det.process_name && det.process_name.trim()) {
    return {
      kind: 'process',
      value: det.process_name.trim(),
      note: `Silenced ${label}${det.pid ? ` (PID ${det.pid})` : ''}`,
    }
  }

  const fallbackDomain = extractDomainCandidate(det)
  if (fallbackDomain) {
    return { kind: 'domain', value: fallbackDomain, note: `Silenced ${label} alert` }
  }

  if (det.ip && det.ip.trim()) {
    return { kind: 'ip', value: det.ip.trim(), note: `Silenced ${label} alert` }
  }

  return null
}

export function actionBadgeClass(action?: string | null): string {
  const a = String(action || '').toUpperCase()
  if (
    a.includes('KILL') ||
    a.includes('BLOCK') ||
    a.includes('TERMINATED') ||
    a.includes('CRITICAL')
  ) {
    return 'bg-[#1E1416] text-[#E06464] border-[#442328]'
  }
  if (
    a.includes('SUSPEND') ||
    a.includes('CONTAIN') ||
    a.includes('THROTTLE') ||
    a.includes('WATCH') ||
    a.includes('ALERT') ||
    a.includes('FLAG')
  ) {
    return 'bg-[#1C1812] text-[#D4A24C] border-[#3D311E]'
  }
  if (a.includes('ALLOW') || a.includes('RESUMED') || a.includes('APPLIED') || a.includes('ARMED')) {
    return 'bg-[#141A17] text-[#6FB38E] border-[#24382E]'
  }
  return 'bg-[#181B20] text-[#9EA6B3] border-[#272C35]'
}

export function exposureBadgeClass(exposure?: string | null): string {
  const e = String(exposure || '').toUpperCase()
  if (e === 'ALL_INTERFACES') {
    return 'bg-[#1E1416] text-[#E06464] border-[#442328]'
  }
  if (e === 'LAN') {
    return 'bg-[#1C1812] text-[#D4A24C] border-[#3D311E]'
  }
  if (e === 'TAILSCALE') {
    return 'bg-[#141A17] text-[#6FB38E] border-[#24382E]'
  }
  return 'bg-[#181B20] text-[#8C94A3] border-[#272C35]'
}

export function riskColorHex(score: number): string {
  if (score >= 75) return '#D95353'
  if (score >= 40) return '#C9963A'
  if (score >= 15) return '#8C94A3'
  return '#4A9670'
}

export function riskBarClass(score: number): string {
  if (score >= 75) return 'bg-[#D95353]'
  if (score >= 40) return 'bg-[#C9963A]'
  if (score >= 15) return 'bg-[#6E7785]'
  return 'bg-[#4A9670]'
}

export function formatTimeShort(ts?: string | number | null): string {
  if (ts == null || ts === '') return '--:--:--'
  try {
    const d = typeof ts === 'number' ? new Date(ts < 1e12 ? ts * 1000 : ts) : new Date(ts)
    if (Number.isNaN(d.getTime())) return String(ts).slice(11, 19) || '--:--:--'
    return d.toLocaleTimeString('en-AU', {
      hour12: false,
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    })
  } catch {
    return '--:--:--'
  }
}

export function formatDateTime(ts?: string | number | null): string {
  if (ts == null || ts === '') return '—'
  try {
    const d = typeof ts === 'number' ? new Date(ts < 1e12 ? ts * 1000 : ts) : new Date(ts)
    if (Number.isNaN(d.getTime())) return String(ts)
    return d.toLocaleString('en-AU', {
      hour12: false,
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    })
  } catch {
    return String(ts)
  }
}

export function formatBytes(bytes?: number | null): string {
  if (!bytes || bytes <= 0) return '0 B'
  if (bytes >= 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${Math.round(bytes)} B`
}

export function formatRateKBps(bytesPerSec?: number | null): string {
  const val = Number(bytesPerSec ?? 0)
  if (!Number.isFinite(val) || val <= 0) return '0.0'
  return (val / 1024).toFixed(val / 1024 >= 100 ? 0 : 1)
}

export function formatRateMBps(bytesPerSec?: number | null): string {
  const val = Number(bytesPerSec ?? 0)
  if (!Number.isFinite(val) || val <= 0) return '0.00'
  const mb = val / (1024 * 1024)
  return mb >= 10 ? mb.toFixed(1) : mb.toFixed(2)
}

export function formatNumRate(n?: number | null, digits = 1): string {
  const val = Number(n ?? 0)
  if (!Number.isFinite(val) || val <= 0) return (0).toFixed(digits)
  return val >= 100 ? val.toFixed(0) : val.toFixed(digits)
}

export function truncateText(str?: string | null, max = 32): string {
  if (!str) return ''
  return str.length > max ? `${str.slice(0, max - 1)}…` : str
}

export function truncateHash(hash?: string | null, len = 14): string {
  if (!hash) return '—'
  if (hash.length <= len) return hash
  return `${hash.slice(0, len)}…`
}

/**
 * Safely renders any scalar, array, or nested object for forensic strips — NEVER emits "[object Object]".
 */
export function formatDetailValue(value: unknown, depth = 0): string {
  if (value === null || value === undefined || value === '') return '—'
  if (typeof value === 'string') return value
  if (typeof value === 'number') return Number.isInteger(value) ? String(value) : value.toFixed(2)
  if (typeof value === 'boolean') return value ? 'true' : 'false'
  if (Array.isArray(value)) {
    if (value.length === 0) return '—'
    const items = value
      .slice(0, 5)
      .map((item) => formatDetailValue(item, depth + 1))
      .filter((s) => s && s !== '—')
    const suffix = value.length > 5 ? ` (+${value.length - 5})` : ''
    return items.length > 0 ? `${items.join(', ')}${suffix}` : '—'
  }
  if (typeof value === 'object') {
    if (depth >= 2) {
      try {
        return JSON.stringify(value)
      } catch {
        return '—'
      }
    }
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, v]) => v !== null && v !== undefined && v !== '' && !(Array.isArray(v) && v.length === 0))
      .slice(0, 4)
      .map(([k, v]) => `${k}=${formatDetailValue(v, depth + 1)}`)
    return entries.length > 0 ? entries.join(' · ') : '—'
  }
  return String(value)
}

export async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text)
    return true
  } catch {
    const ta = document.createElement('textarea')
    ta.value = text
    ta.style.position = 'fixed'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.select()
    const ok = document.execCommand('copy')
    document.body.removeChild(ta)
    return ok
  }
}
