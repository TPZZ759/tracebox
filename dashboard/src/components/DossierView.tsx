import { useState } from 'react'
import {
  Building2,
  Check,
  Code2,
  Copy,
  FileCode2,
  Scale,
  ShieldCheck,
  Sparkles,
  Terminal,
} from 'lucide-react'
import type { EnterpriseTranslationRow, RealDossier } from '../types'
import { copyText, formatTimeShort, severityBadgeClass } from '../utils'

export const BASELINE_ENTERPRISE_MATRIX: EnterpriseTranslationRow[] = [
  {
    home_control: 'Windows ReadDirectoryChangesW Canary Vault (watchdog)',
    enterprise_equivalent: 'SharePoint / SQL Honey-Data & Thinkst Canary Fleet',
    vendor_or_standard: 'Thinkst Canary / Microsoft Purview DLP',
    regulatory_alignment: 'OAIC NDB Scheme · APRA CPS 234 (Detection)',
  },
  {
    home_control: 'Live psutil PID Suspend / Kill + 500ms Runtime Watchdog',
    enterprise_equivalent: 'In-Kernel eBPF Process Enforcement & Fleet EDR Isolation',
    vendor_or_standard: 'Cilium Tetragon eBPF / CrowdStrike Falcon / Defender for Endpoint',
    regulatory_alignment: 'ACSC Essential Eight ML3 · NIST SP 800-53 SI-4',
  },
  {
    home_control: 'NetPulse 3D Socket Vault + RITA Beacon & DNS Shannon Entropy',
    enterprise_equivalent: 'East-West & Egress NDR + Passive DNS Tunneling Prevention',
    vendor_or_standard: 'Zeek / Corelight / Palo Alto Cortex XDR / Defender NDR',
    regulatory_alignment: 'APRA CPS 234 · MITRE ATT&CK C2 & Exfiltration',
  },
  {
    home_control: 'Windows Defender Firewall PS1 + Listening Port Surface Audit',
    enterprise_equivalent: 'Zero-Trust Micro-Segmentation & Automated Firewall Orchestration',
    vendor_or_standard: 'Tailscale ACLs / Windows Defender Firewall / Cisco ISE',
    regulatory_alignment: 'ACSC Essential Eight · ISO 27001 A.8.20',
  },
  {
    home_control: 'SQLite SHA-256 Hash-Chained Enforcement Audit Ledger',
    enterprise_equivalent: 'Immutable WORM SIEM Ledger & Cryptographic Chain-of-Custody',
    vendor_or_standard: 'Microsoft Sentinel / Splunk Immutable S3 Object Lock',
    regulatory_alignment: 'OAIC NDB 30-Day Evidence · APRA CPS 234 Audit',
  },
]

interface DossierViewProps {
  dossier: RealDossier
  compact?: boolean
}

type ArtifactTab = 'ps1' | 'sysmon' | 'tetragon' | 'sigma'

export function DossierView({ dossier, compact = false }: DossierViewProps) {
  const [artifactTab, setArtifactTab] = useState<ArtifactTab>('ps1')
  const [copiedKey, setCopiedKey] = useState<ArtifactTab | null>(null)

  const artifactContent: Record<ArtifactTab, { label: string; code: string }> = {
    ps1: {
      label: 'Windows Firewall / Containment PS1',
      code: dossier.windows_firewall_ps1 || '# No Windows PowerShell artifact returned.',
    },
    sysmon: {
      label: 'Sysmon 4.90 XML',
      code: dossier.sysmon_xml_snippet || '<!-- No Sysmon XML snippet returned. -->',
    },
    tetragon: {
      label: 'Cilium Tetragon eBPF YAML',
      code: dossier.generated_tetragon_yaml || '# No Tetragon TracingPolicy YAML returned.',
    },
    sigma: {
      label: 'Sigma YAML',
      code: dossier.generated_sigma_yaml || '# No Sigma detection rule YAML returned.',
    },
  }

  const handleCopy = async (key: ArtifactTab) => {
    await copyText(artifactContent[key].code)
    setCopiedKey(key)
    setTimeout(() => setCopiedKey(null), 1600)
  }

  const translationRows =
    dossier.enterprise_translation && dossier.enterprise_translation.length > 0
      ? dossier.enterprise_translation
      : BASELINE_ENTERPRISE_MATRIX

  return (
    <div className="space-y-4">
      {/* Header Metadata Strip */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#22262E] bg-[#0D0F13] px-3.5 py-2.5 font-mono text-[10.5px]">
        <div className="flex flex-wrap items-center gap-2">
          <Sparkles className="h-3.5 w-3.5 text-zinc-300" />
          <span className="font-semibold text-zinc-100 uppercase">
            {dossier.subject_type}: {dossier.subject_id}
          </span>
          <span className="rounded border border-[#272C35] bg-[#14171D] px-1.5 py-0.5 text-[9.5px] text-zinc-400">
            MODE: {dossier.mode}
          </span>
        </div>
        <div className="flex items-center gap-3 text-[10px] text-zinc-500 tabular-nums">
          {dossier.generation_ms != null && (
            <span className="text-[#6FB38E]">{Math.round(dossier.generation_ms)} ms</span>
          )}
          <span>{formatTimeShort(dossier.generated_at)}</span>
        </div>
      </div>

      {/* Executive Summary & Technical Findings */}
      <div className="rounded border border-[#22262E] bg-[#111317] p-4 space-y-3">
        <div>
          <div className="font-mono text-[9.5px] font-semibold tracking-[0.11em] text-zinc-500 uppercase">
            EXECUTIVE SUMMARY (GROUNDED IN REAL HOST TELEMETRY)
          </div>
          <p className="mt-1.5 text-[12.5px] leading-relaxed text-zinc-200">
            {dossier.executive_summary}
          </p>
        </div>

        {dossier.technical_findings.length > 0 && (
          <div className="border-t border-[#1E222A] pt-3">
            <div className="font-mono text-[9.5px] font-semibold tracking-[0.11em] text-zinc-500 uppercase">
              TECHNICAL FORENSIC FINDINGS
            </div>
            <ul className="mt-1.5 space-y-1 text-[11.5px] text-zinc-300">
              {dossier.technical_findings.map((finding, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-zinc-500" />
                  <span>{finding}</span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>

      {/* MITRE ATT&CK Cards */}
      {dossier.mitre_attack_mapping.length > 0 && (
        <div className="space-y-2">
          <div className="font-mono text-[9.5px] font-semibold tracking-[0.11em] text-zinc-500 uppercase">
            MITRE ATT&amp;CK TELEMETRY MAPPING
          </div>
          <div className={`grid grid-cols-1 gap-2.5 ${compact ? '' : 'md:grid-cols-2 xl:grid-cols-3'}`}>
            {dossier.mitre_attack_mapping.map((m, idx) => (
              <div
                key={`${m.id}_${idx}`}
                className="rounded border border-[#22262E] bg-[#111317] p-3 space-y-1"
              >
                <div className="flex items-center justify-between gap-2 font-mono text-[10px]">
                  <span className="rounded border border-[#3D311E] bg-[#1C1812] px-1.5 py-0.5 font-semibold text-[#D4A24C]">
                    {m.id}
                  </span>
                  <span className="text-[9.5px] text-zinc-500 uppercase">{m.tactic}</span>
                </div>
                <div className="text-xs font-semibold text-zinc-100">{m.name}</div>
                <p className="text-[11px] leading-snug text-zinc-400">{m.evidence}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* OAIC NDB Assessment + Recommended Actions */}
      <div className={`grid grid-cols-1 gap-3 ${compact ? '' : 'lg:grid-cols-2'}`}>
        <div className="rounded border border-[#22262E] bg-[#111317] p-3.5 space-y-2">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold tracking-wider text-zinc-300 uppercase">
              <Scale className="h-3.5 w-3.5 text-zinc-400" />
              <span>OAIC NDB Regulatory Assessment</span>
            </div>
            <span
              className={`rounded border px-1.5 py-0.5 font-mono text-[9.5px] font-semibold uppercase ${severityBadgeClass(
                dossier.oaic_ndb_assessment.likely_notifiable
                  ? 'CRITICAL'
                  : dossier.oaic_ndb_assessment.risk_level,
              )}`}
            >
              {dossier.oaic_ndb_assessment.likely_notifiable ? 'NOTIFIABLE' : 'MONITOR'} ·{' '}
              {dossier.oaic_ndb_assessment.risk_level}
            </span>
          </div>

          <p className="text-[11.5px] leading-relaxed text-zinc-300">
            {dossier.oaic_ndb_assessment.rationale}
          </p>

          <div className="flex flex-wrap items-center gap-2 pt-1 font-mono text-[9.5px] text-zinc-500">
            {dossier.oaic_ndb_assessment.statutory_window && (
              <span className="rounded border border-[#22262E] bg-[#0B0D10] px-2 py-0.5 text-zinc-300">
                WINDOW: {dossier.oaic_ndb_assessment.statutory_window}
              </span>
            )}
            {(dossier.oaic_ndb_assessment.recommended_regulators ?? []).map((reg, i) => (
              <span
                key={i}
                className="rounded border border-[#22262E] bg-[#0B0D10] px-2 py-0.5 text-zinc-400"
              >
                {reg}
              </span>
            ))}
          </div>
        </div>

        <div className="rounded border border-[#22262E] bg-[#111317] p-3.5 space-y-2">
          <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold tracking-wider text-zinc-300 uppercase">
            <ShieldCheck className="h-3.5 w-3.5 text-[#6FB38E]" />
            <span>Recommended Host &amp; Fleet Actions</span>
          </div>
          <ol className="space-y-1.5 text-[11.5px] text-zinc-300">
            {dossier.recommended_actions.map((act, idx) => (
              <li key={idx} className="flex items-start gap-2">
                <span className="font-mono text-[10px] font-semibold text-zinc-500 tabular-nums">
                  {idx + 1}.
                </span>
                <span>{act}</span>
              </li>
            ))}
          </ol>
        </div>
      </div>

      {/* 4 Copyable Deployment Artifact Tabs */}
      <div className="obsidian-panel rounded-md overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E222A] bg-[#13161B] px-3.5 py-2">
          <div className="flex flex-wrap items-center gap-1 rounded border border-[#22262E] bg-[#0A0B0D] p-0.5">
            <ArtifactTabBtn
              active={artifactTab === 'ps1'}
              onClick={() => setArtifactTab('ps1')}
              icon={<Terminal className="h-3 w-3" />}
              label="Windows Firewall PS1"
            />
            <ArtifactTabBtn
              active={artifactTab === 'sysmon'}
              onClick={() => setArtifactTab('sysmon')}
              icon={<Code2 className="h-3 w-3" />}
              label="Sysmon 4.90 XML"
            />
            <ArtifactTabBtn
              active={artifactTab === 'tetragon'}
              onClick={() => setArtifactTab('tetragon')}
              icon={<FileCode2 className="h-3 w-3" />}
              label="Cilium Tetragon eBPF YAML"
            />
            <ArtifactTabBtn
              active={artifactTab === 'sigma'}
              onClick={() => setArtifactTab('sigma')}
              icon={<Code2 className="h-3 w-3" />}
              label="Sigma YAML"
            />
          </div>

          <button
            type="button"
            onClick={() => void handleCopy(artifactTab)}
            className="flex items-center gap-1 rounded border border-[#2F3540] bg-[#181C23] px-2.5 py-1 font-mono text-[10px] font-semibold text-zinc-200 hover:text-white cursor-pointer"
          >
            {copiedKey === artifactTab ? (
              <>
                <Check className="h-3 w-3 text-[#6FB38E]" />
                <span className="text-[#6FB38E]">COPIED</span>
              </>
            ) : (
              <>
                <Copy className="h-3 w-3" />
                <span>COPY ARTIFACT</span>
              </>
            )}
          </button>
        </div>

        <pre className="max-h-[300px] overflow-auto bg-[#090A0C] p-4 font-mono text-[11px] leading-relaxed text-zinc-300">
          {artifactContent[artifactTab].code}
        </pre>
      </div>

      {/* Home-to-Enterprise Translation Matrix */}
      <EnterpriseMatrixTable rows={translationRows} />
    </div>
  )
}

export function EnterpriseMatrixTable({ rows }: { rows: EnterpriseTranslationRow[] }) {
  return (
    <div className="obsidian-panel rounded-md overflow-hidden">
      <div className="flex items-center justify-between border-b border-[#1E222A] bg-[#13161B] px-4 py-2.5">
        <div className="flex items-center gap-2">
          <Building2 className="h-3.5 w-3.5 text-zinc-400" />
          <h3 className="text-[11px] font-semibold tracking-[0.11em] text-zinc-200 uppercase">
            Home-to-Enterprise Translation Matrix
          </h3>
        </div>
        <span className="font-mono text-[9.5px] text-zinc-500">
          1:1 LIVE WORKSTATION TO FINANCIAL-SERVICES FLEET MAPPING
        </span>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-left font-mono text-[10.5px]">
          <thead className="border-b border-[#1E222A] bg-[#0D0F13] text-[9.5px] text-zinc-500 uppercase">
            <tr>
              <th className="px-4 py-2">LIVE LOCAL HOST CONTROL</th>
              <th className="px-3 py-2">ENTERPRISE FLEET EQUIVALENT</th>
              <th className="px-3 py-2">VENDOR / STANDARD</th>
              <th className="px-4 py-2">REGULATORY ALIGNMENT</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[#1B1F27]">
            {rows.map((row, idx) => (
              <tr key={idx} className="hover:bg-[#15181F]">
                <td className="px-4 py-2.5 text-zinc-100">{row.home_control}</td>
                <td className="px-3 py-2.5 text-zinc-300">{row.enterprise_equivalent}</td>
                <td className="px-3 py-2.5 text-zinc-400">{row.vendor_or_standard}</td>
                <td className="px-4 py-2.5 text-[#6FB38E]">{row.regulatory_alignment}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

function ArtifactTabBtn({
  active,
  onClick,
  icon,
  label,
}: {
  active: boolean
  onClick: () => void
  icon: React.ReactNode
  label: string
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={`flex items-center gap-1.5 rounded px-2.5 py-1 font-mono text-[10px] font-medium cursor-pointer ${
        active ? 'bg-[#1F242D] text-zinc-100' : 'text-zinc-500 hover:text-zinc-300'
      }`}
    >
      {icon}
      <span>{label}</span>
    </button>
  )
}
