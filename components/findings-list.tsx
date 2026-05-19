'use client'

import { useMemo, useState } from 'react'
import { Finding, Severity, SEVERITY_LABELS, SEVERITY_ORDER } from '@/lib/types'
import { FindingCard } from '@/components/finding-card'
import { Filter, ArrowUpDown, Inbox } from 'lucide-react'
import { cn } from '@/lib/utils'
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select'

const severityRank: Record<Severity, number> = {
  KRITISCH: 4, HOCH: 3, MITTEL: 2, NIEDRIG: 1, INFO: 0,
}

export function FindingsList({ findings }: { findings: Finding[] }) {
  const [filter, setFilter] = useState<Severity | 'ALL'>('ALL')
  const [sort, setSort] = useState<'severity' | 'category' | 'title'>('severity')

  const filtered = useMemo(() => {
    const list = (findings ?? []).filter(f => filter === 'ALL' || f?.severity === filter)
    const sorted = [...list].sort((a, b) => {
      if (sort === 'severity') {
        return (severityRank[b?.severity ?? 'INFO'] ?? 0) - (severityRank[a?.severity ?? 'INFO'] ?? 0)
      }
      if (sort === 'category') {
        return (a?.owaspCategory ?? '').localeCompare(b?.owaspCategory ?? '')
      }
      return (a?.title ?? '').localeCompare(b?.title ?? '')
    })
    return sorted
  }, [findings, filter, sort])

  const counts = useMemo(() => {
    const c: Record<Severity, number> = { KRITISCH: 0, HOCH: 0, MITTEL: 0, NIEDRIG: 0, INFO: 0 }
    for (const f of findings ?? []) {
      if (f?.severity) c[f.severity] = (c[f.severity] ?? 0) + 1
    }
    return c
  }, [findings])

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 bg-card/60 border border-border rounded-xl p-3">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="flex items-center gap-1.5 text-xs text-muted-foreground uppercase tracking-wider font-semibold pl-1">
            <Filter className="w-3.5 h-3.5" /> Filter
          </span>
          <FilterChip
            active={filter === 'ALL'}
            onClick={() => setFilter('ALL')}
            label={`Alle (${findings?.length ?? 0})`}
          />
          {SEVERITY_ORDER.map(sev => (
            <FilterChip
              key={sev}
              active={filter === sev}
              onClick={() => setFilter(sev)}
              label={`${SEVERITY_LABELS[sev]} (${counts[sev] ?? 0})`}
              severity={sev}
            />
          ))}
        </div>
        <div className="flex items-center gap-2">
          <span className="flex items-center gap-1.5 text-xs text-muted-foreground uppercase tracking-wider font-semibold">
            <ArrowUpDown className="w-3.5 h-3.5" /> Sortieren
          </span>
          <Select value={sort} onValueChange={(v) => setSort(v as typeof sort)}>
            <SelectTrigger className="h-8 w-[160px] text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="severity">Schweregrad</SelectItem>
              <SelectItem value="category">OWASP-Kategorie</SelectItem>
              <SelectItem value="title">Titel (A–Z)</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="flex flex-col items-center justify-center text-center bg-card/40 border border-dashed border-border rounded-xl p-12">
          <Inbox className="w-10 h-10 text-muted-foreground mb-3" />
          <p className="font-medium">Keine Befunde in dieser Auswahl</p>
          <p className="text-sm text-muted-foreground mt-1">
            {filter === 'ALL'
              ? 'Für diese URL wurden keine Schwachstellen erkannt.'
              : 'Versuche einen anderen Filter, um mehr Befunde zu sehen.'}
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3">
          {filtered.map((f, idx) => (
            <FindingCard key={f?.id ?? idx} finding={f} defaultOpen={idx === 0 && filtered.length <= 3} />
          ))}
        </div>
      )}
    </div>
  )
}

const sevColor: Record<Severity, string> = {
  KRITISCH: 'data-[active=true]:sev-kritisch',
  HOCH: 'data-[active=true]:sev-hoch',
  MITTEL: 'data-[active=true]:sev-mittel',
  NIEDRIG: 'data-[active=true]:sev-niedrig',
  INFO: 'data-[active=true]:sev-info',
}

function FilterChip({ active, onClick, label, severity }: { active: boolean; onClick: () => void; label: string; severity?: Severity }) {
  return (
    <button
      type="button"
      onClick={onClick}
      data-active={active}
      className={cn(
        'text-xs px-3 py-1.5 rounded-full transition-colors font-medium',
        active
          ? severity
            ? ''
            : 'bg-primary text-primary-foreground'
          : 'bg-muted text-muted-foreground hover:text-foreground hover:bg-accent',
        severity && active && sevColorClass(severity),
      )}
    >
      {label}
    </button>
  )
}

function sevColorClass(sev: Severity): string {
  switch (sev) {
    case 'KRITISCH': return 'sev-kritisch'
    case 'HOCH': return 'sev-hoch'
    case 'MITTEL': return 'sev-mittel'
    case 'NIEDRIG': return 'sev-niedrig'
    case 'INFO': return 'sev-info'
  }
}
