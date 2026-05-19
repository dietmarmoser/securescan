import { notFound } from 'next/navigation'
import Link from 'next/link'
import { prisma } from '@/lib/db'
import { Finding, Severity, ScanType, SEVERITY_LABELS, SEVERITY_ORDER, SEVERITY_WEIGHT, SCAN_TYPE_LABELS } from '@/lib/types'
import { SeverityBadge } from '@/components/severity-badge'
import {
  ChevronLeft,
  GitCompare,
  Plus,
  Minus,
  Equal,
  Globe,
  FileCode,
  Network,
  AlertTriangle,
  TrendingUp,
  TrendingDown,
} from 'lucide-react'

export const dynamic = 'force-dynamic'

interface ScanFull {
  id: string
  url: string
  createdAt: string
  scanType: ScanType
  durationMs: number
  totalScore: number
  totalFindings: number
  severityCounts: Record<Severity, number>
  findings: Finding[]
}

async function getScan(id: string): Promise<ScanFull | null> {
  if (!id) return null
  const r = await prisma.scanResult.findUnique({ where: { id } })
  if (!r) return null
  return {
    id: r.id,
    url: r.url ?? '',
    createdAt: r.createdAt?.toISOString?.() ?? '',
    scanType: ((r as any)?.scanType ?? 'URL_SCAN') as ScanType,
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
    findings: ((r?.findings as any) ?? []) as Finding[],
  }
}

function findingKey(f: Finding): string {
  // Stable key: title + owaspCategory + (filePath|affectedUrl) + line
  const loc = f?.filePath ? `${f.filePath}:${f.lineNumber ?? 0}` : f?.affectedUrl ?? ''
  return `${f?.title ?? ''}::${f?.owaspCategory ?? ''}::${loc}::${f?.affectedParameter ?? ''}`
}

function formatDate(iso: string | null | undefined): string {
  if (!iso) return '—'
  try {
    return new Date(iso).toLocaleString('de-DE', { dateStyle: 'medium', timeStyle: 'short' })
  } catch {
    return iso ?? ''
  }
}

function TypeIcon({ scanType }: { scanType: ScanType }) {
  if (scanType === 'CODE_SCAN') return <FileCode className="w-3.5 h-3.5" />
  if (scanType === 'API_SCAN') return <Network className="w-3.5 h-3.5" />
  return <Globe className="w-3.5 h-3.5" />
}

export default async function VergleichPage({
  searchParams,
}: {
  searchParams: { a?: string; b?: string }
}) {
  const aId = searchParams?.a ?? ''
  const bId = searchParams?.b ?? ''
  if (!aId || !bId) notFound()

  const [a, b] = await Promise.all([getScan(aId), getScan(bId)])
  if (!a || !b) notFound()

  // Sort: oldest = baseline, newest = current
  const aTime = new Date(a.createdAt).getTime()
  const bTime = new Date(b.createdAt).getTime()
  const baseline = aTime <= bTime ? a : b
  const current = aTime <= bTime ? b : a

  const baseMap = new Map<string, Finding>()
  for (const f of baseline.findings ?? []) baseMap.set(findingKey(f), f)
  const curMap = new Map<string, Finding>()
  for (const f of current.findings ?? []) curMap.set(findingKey(f), f)

  const newFindings: Finding[] = []
  const resolvedFindings: Finding[] = []
  const unchangedFindings: Finding[] = []

  for (const [k, f] of curMap.entries()) {
    if (!baseMap.has(k)) newFindings.push(f)
    else unchangedFindings.push(f)
  }
  for (const [k, f] of baseMap.entries()) {
    if (!curMap.has(k)) resolvedFindings.push(f)
  }

  // Sort by severity desc
  const sevSort = (a: Finding, b: Finding) => SEVERITY_WEIGHT[b.severity] - SEVERITY_WEIGHT[a.severity]
  newFindings.sort(sevSort)
  resolvedFindings.sort(sevSort)
  unchangedFindings.sort(sevSort)

  const scoreDelta = current.totalScore - baseline.totalScore
  const findingsDelta = current.totalFindings - baseline.totalFindings

  // Severity delta breakdown
  const sevDeltas: Record<Severity, number> = {
    KRITISCH: current.severityCounts.KRITISCH - baseline.severityCounts.KRITISCH,
    HOCH: current.severityCounts.HOCH - baseline.severityCounts.HOCH,
    MITTEL: current.severityCounts.MITTEL - baseline.severityCounts.MITTEL,
    NIEDRIG: current.severityCounts.NIEDRIG - baseline.severityCounts.NIEDRIG,
    INFO: current.severityCounts.INFO - baseline.severityCounts.INFO,
  }

  return (
    <div className="mx-auto w-full max-w-[1200px] px-4 sm:px-6 py-10">
      <Link
        href="/historie"
        className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground mb-4"
      >
        <ChevronLeft className="w-4 h-4" /> Zurück zur Historie
      </Link>

      <header className="pb-6 border-b border-border">
        <div className="text-xs uppercase tracking-[0.2em] text-primary terminal-text mb-2 inline-flex items-center gap-2">
          <GitCompare className="w-3.5 h-3.5" />
          // Scan-Vergleich
        </div>
        <h1 className="font-display text-2xl sm:text-3xl font-semibold tracking-tight">Diff zweier Scans</h1>
        <p className="text-sm text-muted-foreground mt-2">
          Vergleicht den älteren Scan (<strong>Baseline</strong>) mit dem neueren Scan (<strong>Current</strong>) und zeigt neue,
          beseitigte und unveränderte Befunde.
        </p>
      </header>

      {/* Two scan headers */}
      <section className="mt-6 grid grid-cols-1 lg:grid-cols-2 gap-4">
        <ScanHeader scan={baseline} role="Baseline (älter)" />
        <ScanHeader scan={current} role="Current (neuer)" />
      </section>

      {/* Score delta */}
      <section className="mt-6 grid grid-cols-1 sm:grid-cols-3 gap-4">
        <DeltaCard
          label="Score-Differenz"
          value={scoreDelta}
          unit="Punkte"
          positiveIsGood
          baseValue={`${baseline.totalScore} → ${current.totalScore}`}
        />
        <DeltaCard
          label="Befunde-Differenz"
          value={findingsDelta}
          unit="Befund(e)"
          positiveIsGood={false}
          baseValue={`${baseline.totalFindings} → ${current.totalFindings}`}
        />
        <div className="bg-card border border-border rounded-xl p-5">
          <div className="text-[10px] uppercase tracking-wider text-muted-foreground mb-2">Schweregrad-Δ</div>
          <div className="flex flex-wrap gap-2">
            {SEVERITY_ORDER.map((s) => {
              const d = sevDeltas[s]
              const sign = d === 0 ? '±' : d > 0 ? '+' : ''
              const cls =
                d === 0
                  ? 'text-muted-foreground border-border'
                  : d > 0
                  ? 'text-red-300 border-red-500/40 bg-red-500/5'
                  : 'text-green-300 border-green-500/40 bg-green-500/5'
              return (
                <span
                  key={s}
                  className={`inline-flex items-center gap-1 text-[11px] px-2 py-1 rounded-md border ${cls} font-mono`}
                >
                  <span className="uppercase">{SEVERITY_LABELS[s]}</span>
                  <span>
                    {sign}
                    {d}
                  </span>
                </span>
              )
            })}
          </div>
        </div>
      </section>

      {/* Findings sections */}
      <section className="mt-8 space-y-6">
        <DiffSection
          title="Neue Befunde"
          subtitle="Im neueren Scan dazugekommen"
          findings={newFindings}
          icon={<Plus className="w-4 h-4 text-red-400" />}
          accent="border-red-500/40 bg-red-500/5"
          emptyText="Keine neuen Befunde – gut so."
        />

        <DiffSection
          title="Beseitigte Befunde"
          subtitle="Nur im älteren Scan vorhanden"
          findings={resolvedFindings}
          icon={<Minus className="w-4 h-4 text-green-400" />}
          accent="border-green-500/40 bg-green-500/5"
          emptyText="Keine Befunde wurden beseitigt."
        />

        <DiffSection
          title="Unveränderte Befunde"
          subtitle="In beiden Scans vorhanden"
          findings={unchangedFindings}
          icon={<Equal className="w-4 h-4 text-muted-foreground" />}
          accent="border-border"
          emptyText="Keine überlappenden Befunde."
          collapsedByDefault
        />
      </section>
    </div>
  )
}

function ScanHeader({ scan, role }: { scan: ScanFull; role: string }) {
  const score = scan.totalScore
  const scoreColor = score >= 80 ? 'text-green-400' : score >= 50 ? 'text-yellow-400' : 'text-red-400'
  const typeLabel = SCAN_TYPE_LABELS[scan.scanType] ?? 'URL-Scan'
  return (
    <Link
      href={`/scan/${scan.id}`}
      className="block bg-card border border-border rounded-xl p-5 hover:border-primary/50 transition-colors"
    >
      <div className="flex items-center justify-between gap-3 mb-2">
        <span className="text-[10px] uppercase tracking-wider text-primary terminal-text">{role}</span>
        <span className="inline-flex items-center gap-1 text-[10px] uppercase tracking-wider px-1.5 py-0.5 rounded border border-border text-muted-foreground">
          <TypeIcon scanType={scan.scanType} />
          {typeLabel}
        </span>
      </div>
      <div className="font-mono text-sm break-words">{scan.url}</div>
      <div className="flex items-center gap-3 mt-3 text-xs text-muted-foreground">
        <span>{formatDate(scan.createdAt)}</span>
        <span>{scan.totalFindings} Befund(e)</span>
      </div>
      <div className={`mt-3 text-3xl font-bold ${scoreColor}`}>{score}</div>
    </Link>
  )
}

function DeltaCard({
  label,
  value,
  unit,
  positiveIsGood,
  baseValue,
}: {
  label: string
  value: number
  unit: string
  positiveIsGood: boolean
  baseValue: string
}) {
  const isPositive = value > 0
  const isNegative = value < 0
  const isGood = (isPositive && positiveIsGood) || (isNegative && !positiveIsGood)
  const isBad = (isPositive && !positiveIsGood) || (isNegative && positiveIsGood)
  const cls = isGood ? 'text-green-400 border-green-500/40 bg-green-500/5' : isBad ? 'text-red-400 border-red-500/40 bg-red-500/5' : 'text-muted-foreground border-border'
  const Icon = isPositive ? TrendingUp : isNegative ? TrendingDown : AlertTriangle
  const sign = value > 0 ? '+' : ''
  return (
    <div className={`bg-card border rounded-xl p-5 ${cls}`}>
      <div className="flex items-center justify-between text-[10px] uppercase tracking-wider mb-1">
        <span>{label}</span>
        <Icon className="w-3.5 h-3.5" />
      </div>
      <div className="font-mono text-3xl font-bold leading-none mt-2">
        {sign}
        {value}
      </div>
      <div className="text-[11px] text-muted-foreground mt-1 terminal-text">
        {unit} · {baseValue}
      </div>
    </div>
  )
}

function DiffSection({
  title,
  subtitle,
  findings,
  icon,
  accent,
  emptyText,
  collapsedByDefault,
}: {
  title: string
  subtitle: string
  findings: Finding[]
  icon: React.ReactNode
  accent: string
  emptyText: string
  collapsedByDefault?: boolean
}) {
  return (
    <details open={!collapsedByDefault} className="bg-card border border-border rounded-xl overflow-hidden">
      <summary className={`cursor-pointer list-none px-5 py-4 border-l-4 ${accent} flex items-center justify-between`}>
        <div className="flex items-center gap-2">
          {icon}
          <span className="font-display font-semibold text-base">{title}</span>
          <span className="text-xs text-muted-foreground">({findings.length})</span>
        </div>
        <span className="text-xs text-muted-foreground">{subtitle}</span>
      </summary>
      <div className="border-t border-border p-4">
        {findings.length === 0 ? (
          <p className="text-sm text-muted-foreground italic">{emptyText}</p>
        ) : (
          <ul className="space-y-2">
            {findings.map((f) => (
              <li key={f.id} className="flex items-start gap-3 p-3 rounded-lg bg-background/40 border border-border">
                <SeverityBadge severity={f.severity} />
                <div className="flex-1 min-w-0">
                  <div className="font-medium text-sm">{f.title}</div>
                  <div className="text-xs text-muted-foreground mt-1 break-words">
                    <span className="terminal-text">{f.owaspCategory}</span>
                    {f.filePath ? (
                      <>
                        {' · '}
                        <span className="font-mono">
                          {f.filePath}
                          {typeof f.lineNumber === 'number' ? `:${f.lineNumber}` : ''}
                        </span>
                      </>
                    ) : f.affectedUrl ? (
                      <>
                        {' · '}
                        <span className="font-mono">{f.affectedUrl}</span>
                      </>
                    ) : null}
                  </div>
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </details>
  )
}
