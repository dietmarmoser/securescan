'use client'

import useSWR from 'swr'
import Link from 'next/link'
import { useRouter } from 'next/navigation'
import { useMemo, useState } from 'react'
import { Severity, ScanType, SEVERITY_LABELS, SEVERITY_ORDER, SCAN_TYPE_LABELS } from '@/lib/types'
import {
  Clock,
  AlertTriangle,
  ShieldCheck,
  Globe,
  FileCode,
  Network,
  Search,
  Filter,
  Download,
  GitCompare,
  X,
  Calendar,
} from 'lucide-react'
import { Input } from '@/components/ui/input'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { toast } from 'sonner'

interface ScanItem {
  id: string
  url: string
  createdAt: string | null
  durationMs: number
  totalScore: number
  totalFindings: number
  severityCounts: Record<Severity, number>
  scanType?: ScanType
  filesScanned?: number
  linesScanned?: number
  language?: string | null
}

const fetcher = (u: string) => fetch(u).then((r) => r.json())

const SEV_COLORS: Record<Severity, string> = {
  KRITISCH: 'bg-red-500',
  HOCH: 'bg-orange-500',
  MITTEL: 'bg-yellow-500',
  NIEDRIG: 'bg-green-500',
  INFO: 'bg-blue-500',
}

function formatDate(iso: string | null): string {
  if (!iso) return '—'
  try {
    const d = new Date(iso)
    return d.toLocaleString('de-DE', { dateStyle: 'medium', timeStyle: 'short' })
  } catch {
    return iso
  }
}

function typeBadge(scanType: ScanType) {
  if (scanType === 'CODE_SCAN') {
    return {
      label: 'Code',
      icon: FileCode,
      cls: 'bg-purple-500/10 text-purple-300 border-purple-500/40',
    }
  }
  if (scanType === 'API_SCAN') {
    return {
      label: 'API',
      icon: Network,
      cls: 'bg-orange-500/10 text-orange-300 border-orange-500/40',
    }
  }
  return {
    label: 'URL',
    icon: Globe,
    cls: 'bg-blue-500/10 text-blue-300 border-blue-500/40',
  }
}

export function ScanHistoryList({
  limit,
  compact = false,
  showFilters = false,
}: {
  limit?: number
  compact?: boolean
  showFilters?: boolean
}) {
  const router = useRouter()
  const { data, isLoading } = useSWR<{ scans: ScanItem[] }>('/api/scans', fetcher, { refreshInterval: 0 })
  const allScans = data?.scans ?? []

  // filter state
  const [search, setSearch] = useState('')
  const [typeFilter, setTypeFilter] = useState<'ALL' | ScanType>('ALL')
  const [severityFilter, setSeverityFilter] = useState<'ALL' | Severity>('ALL')
  const [dateFrom, setDateFrom] = useState('')
  const [dateTo, setDateTo] = useState('')

  // diff mode
  const [diffMode, setDiffMode] = useState(false)
  const [selected, setSelected] = useState<string[]>([])
  const [csvLoading, setCsvLoading] = useState(false)

  async function downloadCsv() {
    setCsvLoading(true)
    try {
      const res = await fetch('/api/export/csv', { cache: 'no-store' })
      if (!res.ok) {
        const txt = await res.text().catch(() => '')
        throw new Error(txt || `Fehler ${res.status}`)
      }
      const blob = await res.blob()
      const cd = res.headers.get('content-disposition') || ''
      const match = /filename="([^"]+)"/.exec(cd)
      const ts = new Date().toISOString().replace(/[:T]/g, '-').slice(0, 19)
      const filename = match?.[1] ?? `securescan-history-${ts}.csv`
      const objUrl = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = objUrl
      a.download = filename
      document.body.appendChild(a)
      a.click()
      a.remove()
      setTimeout(() => URL.revokeObjectURL(objUrl), 5_000)
      toast.success('CSV-Export erstellt')
    } catch (err: any) {
      toast.error(err?.message ?? 'CSV-Export fehlgeschlagen')
    } finally {
      setCsvLoading(false)
    }
  }

  const filtered = useMemo(() => {
    let list = allScans
    if (typeFilter !== 'ALL') list = list.filter((s) => (s?.scanType ?? 'URL_SCAN') === typeFilter)
    if (severityFilter !== 'ALL') {
      list = list.filter((s) => (s?.severityCounts?.[severityFilter] ?? 0) > 0)
    }
    const q = search.trim().toLowerCase()
    if (q) {
      list = list.filter((s) => (s?.url ?? '').toLowerCase().includes(q))
    }
    if (dateFrom) {
      const ts = new Date(dateFrom + 'T00:00:00').getTime()
      list = list.filter((s) => (s?.createdAt ? new Date(s.createdAt).getTime() >= ts : false))
    }
    if (dateTo) {
      const ts = new Date(dateTo + 'T23:59:59').getTime()
      list = list.filter((s) => (s?.createdAt ? new Date(s.createdAt).getTime() <= ts : false))
    }
    return list
  }, [allScans, typeFilter, severityFilter, search, dateFrom, dateTo])

  const list = typeof limit === 'number' ? filtered.slice(0, limit) : filtered

  function toggleSelect(id: string) {
    setSelected((prev) => {
      if (prev.includes(id)) return prev.filter((x) => x !== id)
      if (prev.length >= 2) {
        toast.warning('Maximal 2 Scans für Vergleich wählbar.')
        return prev
      }
      return [...prev, id]
    })
  }

  function startDiff() {
    if (selected.length !== 2) {
      toast.error('Bitte genau 2 Scans wählen.')
      return
    }
    router.push(`/vergleich?a=${selected[0]}&b=${selected[1]}`)
  }

  function cancelDiff() {
    setDiffMode(false)
    setSelected([])
  }

  function clearFilters() {
    setSearch('')
    setTypeFilter('ALL')
    setSeverityFilter('ALL')
    setDateFrom('')
    setDateTo('')
  }

  const activeFilterCount =
    (search ? 1 : 0) + (typeFilter !== 'ALL' ? 1 : 0) + (severityFilter !== 'ALL' ? 1 : 0) + (dateFrom ? 1 : 0) + (dateTo ? 1 : 0)

  if (isLoading) {
    return (
      <div className="grid grid-cols-1 gap-3">
        {[0, 1, 2].map((i) => (
          <div key={i} className="h-20 rounded-xl bg-card/60 border border-border animate-pulse" />
        ))}
      </div>
    )
  }

  return (
    <div className="space-y-4">
      {showFilters && (
        <div className="rounded-xl border border-border bg-card/40 p-4 space-y-3">
          {/* Top row: search + actions */}
          <div className="flex flex-col sm:flex-row gap-2 items-stretch">
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-muted-foreground absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <Input
                type="text"
                placeholder="Suche nach URL oder Bezeichnung …"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                className="pl-10 h-10 bg-background/60"
                autoComplete="off"
              />
            </div>
            {!diffMode ? (
              <>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={() => setDiffMode(true)}
                  className="gap-2 h-10"
                  disabled={allScans.length < 2}
                >
                  <GitCompare className="w-4 h-4" />
                  Diff-Modus
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  onClick={downloadCsv}
                  disabled={csvLoading || allScans.length === 0}
                  className="gap-2 h-10"
                >
                  <Download className="w-4 h-4" />
                  {csvLoading ? 'Export läuft …' : 'CSV-Export'}
                </Button>
              </>
            ) : (
              <>
                <Button
                  type="button"
                  size="sm"
                  onClick={startDiff}
                  disabled={selected.length !== 2}
                  className="gap-2 h-10"
                >
                  <GitCompare className="w-4 h-4" />
                  Vergleichen ({selected.length}/2)
                </Button>
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={cancelDiff}
                  className="gap-2 h-10"
                >
                  <X className="w-4 h-4" />
                  Abbrechen
                </Button>
              </>
            )}
          </div>

          {/* Filter row */}
          <div className="flex flex-col sm:flex-row gap-2">
            <div className="flex items-center gap-2 text-xs text-muted-foreground shrink-0">
              <Filter className="w-3.5 h-3.5" />
              <span>Filter:</span>
            </div>
            <Select value={typeFilter} onValueChange={(v) => setTypeFilter(v as any)}>
              <SelectTrigger className="h-9 w-full sm:w-[180px] bg-background/60 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="ALL">Alle Scan-Typen</SelectItem>
                <SelectItem value="URL_SCAN">{SCAN_TYPE_LABELS.URL_SCAN}</SelectItem>
                <SelectItem value="CODE_SCAN">{SCAN_TYPE_LABELS.CODE_SCAN}</SelectItem>
                <SelectItem value="API_SCAN">{SCAN_TYPE_LABELS.API_SCAN}</SelectItem>
              </SelectContent>
            </Select>
            <Select value={severityFilter} onValueChange={(v) => setSeverityFilter(v as any)}>
              <SelectTrigger className="h-9 w-full sm:w-[180px] bg-background/60 text-xs">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="ALL">Alle Schweregrade</SelectItem>
                <SelectItem value="KRITISCH">Hat KRITISCH</SelectItem>
                <SelectItem value="HOCH">Hat HOCH</SelectItem>
                <SelectItem value="MITTEL">Hat MITTEL</SelectItem>
                <SelectItem value="NIEDRIG">Hat NIEDRIG</SelectItem>
                <SelectItem value="INFO">Hat INFO</SelectItem>
              </SelectContent>
            </Select>
            <div className="relative">
              <Calendar className="w-3.5 h-3.5 text-muted-foreground absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <Input
                type="date"
                value={dateFrom}
                onChange={(e) => setDateFrom(e.target.value)}
                className="pl-9 h-9 w-full sm:w-[170px] bg-background/60 text-xs"
                placeholder="Von"
              />
            </div>
            <div className="relative">
              <Calendar className="w-3.5 h-3.5 text-muted-foreground absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <Input
                type="date"
                value={dateTo}
                onChange={(e) => setDateTo(e.target.value)}
                className="pl-9 h-9 w-full sm:w-[170px] bg-background/60 text-xs"
                placeholder="Bis"
              />
            </div>
            {activeFilterCount > 0 && (
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={clearFilters}
                className="h-9 gap-1 text-xs"
              >
                <X className="w-3 h-3" />
                Zurücksetzen
              </Button>
            )}
          </div>

          {diffMode && (
            <div className="flex items-center gap-2 text-xs text-muted-foreground border-t border-border pt-3">
              <GitCompare className="w-3.5 h-3.5 text-primary" />
              <span>Wähle <strong className="text-foreground">2 Scans</strong> mit den Checkboxen, um sie zu vergleichen.</span>
            </div>
          )}
        </div>
      )}

      {list.length === 0 ? (
        <div className="flex flex-col items-center text-center bg-card/40 border border-dashed border-border rounded-xl p-10">
          <ShieldCheck className="w-10 h-10 text-muted-foreground mb-3" />
          <p className="font-medium">{allScans.length === 0 ? 'Noch keine Scans vorhanden' : 'Keine Scans entsprechen den Filtern'}</p>
          <p className="text-sm text-muted-foreground mt-1">
            {allScans.length === 0 ? 'Starte oben deinen ersten autorisierten Scan.' : 'Passe die Filter an oder setze sie zurück.'}
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 gap-3">
          {list.map((scan) => {
            const total = scan?.totalFindings ?? 0
            const counts = scan?.severityCounts ?? { KRITISCH: 0, HOCH: 0, MITTEL: 0, NIEDRIG: 0, INFO: 0 }
            const score = scan?.totalScore ?? 0
            const scoreColor = score >= 80 ? 'text-green-400' : score >= 50 ? 'text-yellow-400' : 'text-red-400'
            const tBadge = typeBadge((scan?.scanType ?? 'URL_SCAN') as ScanType)
            const TIcon = tBadge.icon
            const isSelected = selected.includes(scan?.id ?? '')
            const isApi = scan?.scanType === 'API_SCAN'
            const isCode = scan?.scanType === 'CODE_SCAN'

            const inner = (
              <div className="flex items-center gap-4">
                {diffMode && (
                  <div className="shrink-0">
                    <Checkbox
                      checked={isSelected}
                      onCheckedChange={() => toggleSelect(scan?.id ?? '')}
                      className="w-5 h-5"
                    />
                  </div>
                )}
                <div
                  className={`shrink-0 w-14 h-14 rounded-lg bg-background/60 border border-border flex flex-col items-center justify-center ${scoreColor}`}
                >
                  <span className="text-lg font-bold leading-none">{score}</span>
                  <span className="text-[9px] uppercase tracking-wider text-muted-foreground mt-0.5">Score</span>
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2 min-w-0 flex-wrap">
                    <span
                      className={
                        'inline-flex items-center gap-1 text-[10px] uppercase tracking-wider px-1.5 py-0.5 rounded border ' +
                        tBadge.cls
                      }
                    >
                      <TIcon className="w-3 h-3" />
                      {tBadge.label}
                    </span>
                    <span className="font-mono text-sm truncate group-hover:text-primary transition-colors">
                      {scan?.url ?? '—'}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 mt-2 text-xs text-muted-foreground">
                    <span className="flex items-center gap-1">
                      <Clock className="w-3 h-3" /> {formatDate(scan?.createdAt ?? null)}
                    </span>
                    <span className="flex items-center gap-1">
                      <AlertTriangle className="w-3 h-3" /> {total} Befund{total === 1 ? '' : 'e'}
                    </span>
                    {!compact && isCode && typeof scan?.filesScanned === 'number' && (
                      <span className="terminal-text">
                        {scan.filesScanned} Datei{scan.filesScanned === 1 ? '' : 'en'}
                      </span>
                    )}
                    {!compact && isCode && typeof scan?.linesScanned === 'number' && (
                      <span className="terminal-text">{scan.linesScanned.toLocaleString('de-DE')} Zeilen</span>
                    )}
                    {!compact && isApi && typeof scan?.filesScanned === 'number' && (
                      <span className="terminal-text">
                        {scan.filesScanned} Endpoint{scan.filesScanned === 1 ? '' : 's'}
                      </span>
                    )}
                    {!compact && !isCode && !isApi && (
                      <span className="terminal-text">Dauer: {Math.round((scan?.durationMs ?? 0) / 100) / 10}s</span>
                    )}
                  </div>
                  <div className="flex items-center gap-1 mt-2">
                    {SEVERITY_ORDER.map((sev) => {
                      const count = counts?.[sev] ?? 0
                      if (count === 0) return null
                      return (
                        <span
                          key={sev}
                          className={`text-[10px] font-bold px-1.5 py-0.5 rounded text-white ${SEV_COLORS[sev]}`}
                          title={`${SEVERITY_LABELS[sev]}: ${count}`}
                        >
                          {count}
                        </span>
                      )
                    })}
                  </div>
                </div>
              </div>
            )

            const cardCls =
              'group block bg-card border rounded-xl p-4 transition-all ' +
              (isSelected
                ? 'border-primary shadow-[0_8px_24px_-12px_rgba(16,185,129,0.5)]'
                : 'border-border hover:border-primary/50 hover:shadow-[0_8px_24px_-12px_rgba(16,185,129,0.4)]')

            if (diffMode) {
              return (
                <button
                  key={scan?.id}
                  type="button"
                  onClick={() => toggleSelect(scan?.id ?? '')}
                  className={cardCls + ' text-left w-full'}
                >
                  {inner}
                </button>
              )
            }

            return (
              <Link href={`/scan/${scan?.id}`} key={scan?.id} className={cardCls}>
                {inner}
              </Link>
            )
          })}
        </div>
      )}
    </div>
  )
}
