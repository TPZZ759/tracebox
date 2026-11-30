import { ArrowUpRight, Loader2, Sparkles, X } from 'lucide-react'
import type { RealDossier } from '../types'
import { DossierView } from './DossierView'

interface DossierDrawerProps {
  open: boolean
  loading: boolean
  subjectLabel: string
  dossier: RealDossier | null
  error: string | null
  onClose: () => void
  onOpenFullTab: () => void
}

export function DossierDrawer({
  open,
  loading,
  subjectLabel,
  dossier,
  error,
  onClose,
  onOpenFullTab,
}: DossierDrawerProps) {
  if (!open) return null

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/65">
      <div className="flex h-full w-full max-w-[780px] flex-col border-l border-[#2C313B] bg-[#0D0F13] shadow-2xl">
        {/* Drawer Header */}
        <div className="flex items-center justify-between gap-3 border-b border-[#22262E] bg-[#13161B] px-4 py-3">
          <div className="flex items-center gap-2 min-w-0">
            <Sparkles className="h-4 w-4 shrink-0 text-zinc-300" />
            <div className="min-w-0">
              <h2 className="truncate text-xs font-semibold tracking-[0.11em] text-zinc-100 uppercase">
                Live AI Forensic Dossier
              </h2>
              <p className="truncate font-mono text-[10px] text-zinc-500">{subjectLabel}</p>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            {dossier && (
              <button
                type="button"
                onClick={onOpenFullTab}
                className="flex items-center gap-1 rounded border border-[#2F3540] bg-[#181C23] px-2.5 py-1 font-mono text-[10px] font-medium text-zinc-200 hover:text-white cursor-pointer"
              >
                <span>OPEN FULL TAB</span>
                <ArrowUpRight className="h-3 w-3" />
              </button>
            )}
            <button
              type="button"
              onClick={onClose}
              className="rounded border border-[#272C35] bg-[#14171D] p-1 text-zinc-400 hover:text-zinc-100 cursor-pointer"
              aria-label="Close dossier drawer"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
        </div>

        {/* Drawer Body */}
        <div className="flex-1 overflow-y-auto p-4">
          {loading ? (
            <div className="flex h-64 flex-col items-center justify-center gap-3 font-mono text-xs text-zinc-400">
              <Loader2 className="h-5 w-5 animate-spin text-zinc-300" />
              <span>Synthesizing MITRE ATT&amp;CK, OAIC NDB, PS1, Sysmon, Tetragon &amp; Sigma…</span>
            </div>
          ) : error ? (
            <div className="rounded border border-[#442328] bg-[#1E1416] p-4 font-mono text-xs text-[#E06464]">
              Investigation failed: {error}
            </div>
          ) : dossier ? (
            <DossierView dossier={dossier} compact />
          ) : (
            <div className="p-8 text-center font-mono text-xs text-zinc-500">
              Select any live detection, process, IP, LAN device, or Windows Event Log to investigate.
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
