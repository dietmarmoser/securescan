import { notFound } from 'next/navigation'
import Link from 'next/link'
import { prisma } from '@/lib/db'
import { ScanResultData, ScanType, SEVERITY_LABELS, SEVERITY_ORDER, SCAN_TYPE_LABELS } from '@/lib/types'
import { FindingsList } from '@/components/findings-list'
import { SeverityChart } from '@/components/severity-chart'
import { ReportDownloadButtons } from '@/components/report-download-buttons'
import {
  ChevronLeft,
  Clock,
  ExternalLink,
  Gauge,
  ListChecks,
  AlertTriangle,
  FileCode,
  Globe,
  FileType,
  Hash,
  Network,
} from 'lucide-react'

export const dynamic = 'force-dynamic'

interface FullScan extends ScanResultData {
  scanType: ScanType
  filesScanned: number
  linesScanned: number
  language: string | null
}

async function getScan(id: string): Promise<FullScan | null> {
  const r = await prisma.scanResult.findUnique({ where: { id } })
  if (!r) return null
  return {
    id: r?.id,
    url: r?.url ?? '',
    createdAt: r?.createdAt?.toISOString?.() ?? '',
    durationMs: r?.durationMs ?? 0,
    totalScore: r?.totalScore ?? 0,
    totalFindings: r?.totalFindings ?? 0,
    severityCounts: {
      KRITISCH: r?.criticalCount ?? 0,
      HOCH: r?.highCount ?? 0,
      MITTEL: r?.mediumCount ?? 0,
      NIEDRIG: r?.lowCount ?? 0,
      INFO: r?.infoCount ?? 0,
    },
    findings: ((r?.findings as any) ?? []) as ScanResultData['findings'],
    testSummary: ((r?.testSummary as any) ?? []) as ScanResultData['testSummary'],
    scanType: ((r as any)?.scanType ?? 'URL_SCAN') as ScanType,
    filesScanned: (r as any)?.filesScanned ?? 0,
    linesScanned: (r as any)?.linesScanned ?? 0,
    language: (r as any)?.language ?? null,
  }
}

function formatDate(iso: string | null | undefined): string {
  if (!iso) return '—'
  try {
    return new Date(iso).toLocaleString('de-DE', { dateStyle: 'medium', timeStyle: 'short' })
  } catch {
    return iso
  }
}

export default async function ScanDetailPage({ params }: { params: { id: string } }) {
  const id = params?.id ?? ''
  if (!id) notFound()
  const scan = await getScan(id)
  if (!scan) notFound()

  const score = scan?.totalScore ?? 0
  const scoreColor = score >= 80 ? 'text-green-400' : score >= 50 ? 'text-yellow-400' : 'text-red-400'
  const scoreBorder = score >= 80 ? 'border-green-500/40' : score >= 50 ? 'border-yellow-500/40' : 'border-red-500/40'
  const isCode = scan.scanType === 'CODE_SCAN'
  const isApi = scan.scanType === 'API_SCAN'
  const typeLabel = SCAN_TYPE_LABELS[scan.scanType] ?? 'URL-Scan'
  const TypeIconComp = isCode ? FileCode : isApi ? Network : Globe

  return (
    <div className="mx-auto w-full max-w-[1200px] px-4 sm:px-6 py-10">
      <Link href="/historie" className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground mb-4">
        <ChevronLeft className="w-4 h-4" /> Zurück zur Historie
      </Link>

      <header className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4 pb-6 border-b border-border">
        <div className="min-w-0">
          <div className="text-xs uppercase tracking-[0.2em] text-primary terminal-text mb-2 inline-flex items-center gap-2">
            <TypeIconComp className="w-3.5 h-3.5" />
            // {typeLabel}
          </div>
          <h1 className="font-display text-2xl sm:text-3xl font-semibold tracking-tight break-words">
            <span className="font-mono text-foreground/90">{scan?.url ?? '—'}</span>
          </h1>
          <div className="flex flex-wrap items-center gap-x-5 gap-y-1 mt-2 text-xs text-muted-foreground">
            <span className="flex items-center gap-1"><Clock className="w-3.5 h-3.5" /> {formatDate(scan?.createdAt ?? null)}</span>
            <span className="flex items-center gap-1"><Gauge className="w-3.5 h-3.5" /> Dauer: {Math.round((scan?.durationMs ?? 0) / 100) / 10}s</span>
            {!isCode && !isApi && (
              <a href={scan?.url ?? '#'} target="_blank" rel="noopener noreferrer" className="flex items-center gap-1 hover:text-foreground">
                <ExternalLink className="w-3.5 h-3.5" /> Ziel öffnen
              </a>
            )}
            {isCode && scan.filesScanned > 0 && (
              <span className="flex items-center gap-1 terminal-text">
                <FileType className="w-3.5 h-3.5" /> {scan.filesScanned} Datei{scan.filesScanned === 1 ? '' : 'en'}
              </span>
            )}
            {isCode && scan.linesScanned > 0 && (
              <span className="flex items-center gap-1 terminal-text">
                <Hash className="w-3.5 h-3.5" /> {scan.linesScanned.toLocaleString('de-DE')} Zeilen
              </span>
            )}
            {isCode && scan.language && (
              <span className="flex items-center gap-1 terminal-text uppercase">
                <FileCode className="w-3.5 h-3.5" /> {scan.language}
              </span>
            )}
            {isApi && scan.filesScanned > 0 && (
              <span className="flex items-center gap-1 terminal-text">
                <Network className="w-3.5 h-3.5" /> {scan.filesScanned} Endpoint{scan.filesScanned === 1 ? '' : 's'}
              </span>
            )}
          </div>
        </div>
        <ReportDownloadButtons scanId={scan?.id ?? ''} />
      </header>

      {/* Stats */}
      <section className="mt-8 grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className={`lg:col-span-1 bg-card border ${scoreBorder} rounded-xl p-6 flex flex-col items-center justify-center`}>
          <div className="text-xs uppercase tracking-[0.2em] text-muted-foreground">Security-Score</div>
          <div className={`font-display text-7xl font-bold ${scoreColor} my-2`}>{score}</div>
          <div className="text-sm text-muted-foreground">von 100 möglichen Punkten</div>
          <div className="mt-4 grid grid-cols-3 gap-3 w-full text-center text-xs">
            <div className="bg-background/40 rounded-md py-2">
              <div className="text-base font-bold">{scan?.totalFindings ?? 0}</div>
              <div className="text-muted-foreground">Befunde</div>
            </div>
            <div className="bg-background/40 rounded-md py-2">
              <div className="text-base font-bold">{(scan?.testSummary ?? []).length}</div>
              <div className="text-muted-foreground">Tests</div>
            </div>
            <div className="bg-background/40 rounded-md py-2">
              <div className="text-base font-bold">{scan?.severityCounts?.KRITISCH ?? 0}</div>
              <div className="text-muted-foreground">Kritisch</div>
            </div>
          </div>
        </div>

        <div className="lg:col-span-2 bg-card border border-border rounded-xl p-6">
          <div className="flex items-center justify-between mb-3">
            <div>
              <div className="text-xs uppercase tracking-[0.2em] text-muted-foreground">Schweregrad-Verteilung</div>
              <div className="font-display text-base font-semibold">Befunde nach Kritikalität</div>
            </div>
            <AlertTriangle className="w-5 h-5 text-muted-foreground" />
          </div>
          <div className="h-48">
            <SeverityChart counts={scan?.severityCounts ?? { KRITISCH: 0, HOCH: 0, MITTEL: 0, NIEDRIG: 0, INFO: 0 }} />
          </div>
          <div className="mt-4 grid grid-cols-2 sm:grid-cols-5 gap-2">
            {SEVERITY_ORDER.map(sev => (
              <div key={sev} className="bg-background/40 rounded-md p-2 text-center">
                <div className="text-base font-bold">{scan?.severityCounts?.[sev] ?? 0}</div>
                <div className="text-[10px] uppercase tracking-wider text-muted-foreground">{SEVERITY_LABELS[sev]}</div>
              </div>
            ))}
          </div>
        </div>
      </section>

      {/* Test summary */}
      <section className="mt-6 bg-card border border-border rounded-xl p-6">
        <div className="flex items-center gap-2 mb-4">
          <ListChecks className="w-5 h-5 text-primary" />
          <h2 className="font-display font-semibold text-base">
            {isCode ? 'Analysierte Regeln' : isApi ? 'Ausgeführte API-Tests' : 'Ausgeführte Tests'}
          </h2>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
          {(scan?.testSummary ?? []).map((t: any, i: number) => (
            <div key={i} className="bg-background/40 border border-border rounded-lg p-4">
              <div className="flex items-center justify-between gap-2 mb-1">
                <h3 className="font-medium text-sm">{t?.name ?? '—'}</h3>
                <TestStatus status={t?.status ?? 'completed'} />
              </div>
              <p className="text-xs text-muted-foreground leading-relaxed">{t?.description ?? ''}</p>
              <div className="flex items-center justify-between mt-2 text-[11px] terminal-text text-muted-foreground">
                <span>{t?.findingsCount ?? 0} Befund(e)</span>
                <span>{Math.round((t?.durationMs ?? 0) / 100) / 10}s</span>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Findings */}
      <section className="mt-8">
        <h2 className="font-display font-semibold text-xl mb-4">Detaillierte Befunde</h2>
        <FindingsList findings={scan?.findings ?? []} />
      </section>
    </div>
  )
}

function TestStatus({ status }: { status: string }) {
  const map: Record<string, { label: string; cls: string }> = {
    completed: { label: 'Abgeschlossen', cls: 'bg-green-500/15 text-green-400 border-green-500/40' },
    partial:   { label: 'Teilweise',     cls: 'bg-yellow-500/15 text-yellow-400 border-yellow-500/40' },
    error:     { label: 'Fehler',        cls: 'bg-red-500/15 text-red-400 border-red-500/40' },
    skipped:   { label: 'Übersprungen',  cls: 'bg-muted text-muted-foreground border-border' },
  }
  const v = map[status] ?? map.completed
  return (
    <span className={`text-[10px] px-1.5 py-0.5 rounded border ${v.cls} uppercase tracking-wider`}>
      {v.label}
    </span>
  )
}
