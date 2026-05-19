'use client'

import Link from 'next/link'
import { Shield, History, Home, ScanLine, LogOut, LogIn } from 'lucide-react'
import { useSession, signOut } from 'next-auth/react'
import { ThemeToggle } from '@/components/theme-toggle'
import { Button } from '@/components/ui/button'

export function SiteHeader() {
  const { data: session, status } = useSession() || {}
  const isAuth = status === 'authenticated'

  return (
    <header className="sticky top-0 z-40 w-full backdrop-blur-md bg-background/70 border-b border-border">
      <div className="mx-auto w-full max-w-[1200px] px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
        <Link href="/" className="flex items-center gap-2.5 group">
          <div className="w-9 h-9 rounded-lg bg-primary/15 border border-primary/40 flex items-center justify-center group-hover:bg-primary/25 transition-colors">
            <Shield className="w-5 h-5 text-primary" />
          </div>
          <div className="flex flex-col leading-none">
            <span className="font-display font-semibold text-base tracking-tight">SecureScan</span>
            <span className="text-[10px] text-muted-foreground uppercase tracking-[0.18em] terminal-text">Security Audit Tool</span>
          </div>
        </Link>

        <nav className="flex items-center gap-1">
          {isAuth && (
            <>
              <Link href="/" className="flex items-center gap-1.5 px-3 py-2 rounded-md text-sm text-muted-foreground hover:text-foreground hover:bg-accent transition-colors">
                <Home className="w-4 h-4" /> <span className="hidden sm:inline">Start</span>
              </Link>
              <Link href="/#scanner" className="flex items-center gap-1.5 px-3 py-2 rounded-md text-sm text-muted-foreground hover:text-foreground hover:bg-accent transition-colors">
                <ScanLine className="w-4 h-4" /> <span className="hidden sm:inline">Scanner</span>
              </Link>
              <Link href="/historie" className="flex items-center gap-1.5 px-3 py-2 rounded-md text-sm text-muted-foreground hover:text-foreground hover:bg-accent transition-colors">
                <History className="w-4 h-4" /> <span className="hidden sm:inline">Historie</span>
              </Link>
            </>
          )}
          <div className="ml-1 border-l border-border pl-1 flex items-center gap-1">
            <ThemeToggle />
            {isAuth ? (
              <button
                onClick={() => signOut({ callbackUrl: '/login' })}
                className="flex items-center gap-1.5 px-2.5 py-2 rounded-md text-sm text-muted-foreground hover:text-foreground hover:bg-accent transition-colors"
                title={`Abmelden (${session?.user?.email || ''})`}
              >
                <LogOut className="w-4 h-4" />
                <span className="hidden md:inline text-xs">{session?.user?.name || session?.user?.email?.split('@')[0] || 'Abmelden'}</span>
              </button>
            ) : status === 'unauthenticated' ? (
              <Link
                href="/login"
                className="flex items-center gap-1.5 px-2.5 py-2 rounded-md text-sm text-muted-foreground hover:text-foreground hover:bg-accent transition-colors"
              >
                <LogIn className="w-4 h-4" />
                <span className="hidden sm:inline text-xs">Anmelden</span>
              </Link>
            ) : null}
          </div>
        </nav>
      </div>
    </header>
  )
}
