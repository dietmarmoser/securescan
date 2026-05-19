import { ScanHistoryList } from '@/components/scan-history-list'
import { History, Database } from 'lucide-react'

export const dynamic = 'force-dynamic'

export default function HistoriePage() {
  return (
    <div className="mx-auto w-full max-w-[1200px] px-4 sm:px-6 py-12">
      <div className="mb-8">
        <div className="inline-flex items-center gap-2 bg-primary/10 border border-primary/30 px-3 py-1 rounded-full text-xs uppercase tracking-wider text-primary terminal-text mb-4">
          <History className="w-3.5 h-3.5" />
          Scan-Historie
        </div>
        <h1 className="font-display text-3xl font-semibold tracking-tight">Letzte Scans</h1>
        <p className="text-muted-foreground mt-2 max-w-2xl">
          Persönlich gesicherte Audit-Ergebnisse, sortiert nach Datum. Nutze die Filter zur gezielten Suche, exportiere die
          gesamte Historie als CSV oder vergleiche zwei Scans im Diff-Modus. Ältere Scans werden automatisch nach 10 Einträgen entfernt.
        </p>
      </div>

      <div className="flex items-center gap-2 text-xs text-muted-foreground terminal-text mb-4">
        <Database className="w-3.5 h-3.5" />
        <span>Daten aus PostgreSQL · max. 10 Einträge · Suche, Filter, CSV-Export & Diff-Modus</span>
      </div>

      <ScanHistoryList showFilters />
    </div>
  )
}
