import Link from 'next/link'
import { Shield } from 'lucide-react'

export function SiteFooter() {
  return (
    <footer className="mt-16 border-t border-border bg-card/30">
      <div className="mx-auto w-full max-w-[1200px] px-4 sm:px-6 py-8 flex flex-col sm:flex-row items-center justify-between gap-4 text-xs text-muted-foreground">
        <div className="flex items-center gap-2">
          <Shield className="w-4 h-4 text-primary" />
          <span className="terminal-text">SecureScan &middot; Nur fuer autorisierte Sicherheitspruefungen</span>
        </div>
        <div className="flex items-center gap-4 terminal-text">
          <Link href="/impressum" className="hover:text-foreground transition-colors">Impressum</Link>
          <span className="opacity-50">|</span>
          <Link href="/datenschutz" className="hover:text-foreground transition-colors">Datenschutz</Link>
          <span className="opacity-50">|</span>
          <span>Passive Tests &middot; Keine Exploits</span>
        </div>
      </div>
    </footer>
  )
}
