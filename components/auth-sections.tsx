'use client'

import { useSession } from 'next-auth/react'
import { ScanTabs } from '@/components/scan-tabs'
import { ScanHistoryList } from '@/components/scan-history-list'
import Link from 'next/link'
import { ChevronRight, LogIn } from 'lucide-react'

export function AuthSections() {
  const { data: session, status } = useSession()
  const isAuth = status === 'authenticated'

  if (!isAuth) {
    return (
      <section id="scanner" className="pb-12">
        <div className="bg-card border border-border rounded-xl p-8 text-center">
          <LogIn className="w-8 h-8 text-primary mx-auto mb-3" />
          <h3 className="font-display text-xl font-semibold mb-2">Jetzt anmelden &amp; scannen</h3>
          <p className="text-sm text-muted-foreground mb-5 max-w-md mx-auto">
            Melde dich kostenlos an, um Security-Scans durchzufuehren, Reports zu erstellen und deine Scan-Historie einzusehen.
          </p>
          <div className="flex items-center justify-center gap-3">
            <Link
              href="/login"
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-md bg-primary text-primary-foreground font-medium text-sm hover:bg-primary/90 transition-colors"
            >
              Anmelden
            </Link>
            <Link
              href="/registrieren"
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-md bg-secondary text-secondary-foreground font-medium text-sm hover:bg-accent transition-colors"
            >
              Registrieren
            </Link>
          </div>
        </div>
      </section>
    )
  }

  return (
    <>
      <section id="scanner" className="pb-12">
        <ScanTabs />
      </section>

      <section className="pb-14">
        <div className="flex items-end justify-between mb-5">
          <div>
            <span className="text-xs uppercase tracking-[0.2em] text-primary terminal-text">// Letzte Scans</span>
            <h2 className="font-display text-2xl font-semibold tracking-tight mt-1">Aus deiner Scan-Historie</h2>
          </div>
          <Link href="/historie" className="flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground">
            Alle anzeigen <ChevronRight className="w-4 h-4" />
          </Link>
        </div>
        <ScanHistoryList limit={3} compact />
      </section>
    </>
  )
}
