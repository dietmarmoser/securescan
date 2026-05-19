'use client'

import { useState, useEffect, useRef } from 'react'
import { useRouter } from 'next/navigation'
import { ScanLine, Lock, AlertTriangle, Loader2, Globe } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Checkbox } from '@/components/ui/checkbox'
import { Progress } from '@/components/ui/progress'
import { toast } from 'sonner'

const SCAN_STEPS = [
  { label: 'Verbindung zur Ziel-URL aufbauen', percent: 8 },
  { label: 'HTTP-Header & SSL/TLS analysieren', percent: 18 },
  { label: 'SQL-Injection-Probes ausführen', percent: 30 },
  { label: 'XSS-Reflection-Tests durchführen', percent: 42 },
  { label: 'Authentifizierung & Cookies prüfen', percent: 52 },
  { label: 'CSRF-Schutz analysieren', percent: 62 },
  { label: 'Path-Traversal-Probes ausführen', percent: 72 },
  { label: 'Sensitive Data Exposure prüfen', percent: 82 },
  { label: 'Security Misconfiguration & Info-Disclosure', percent: 92 },
  { label: 'Befunde zusammenstellen', percent: 98 },
]

export function ScannerForm() {
  const router = useRouter()
  const [url, setUrl] = useState('')
  const [authorized, setAuthorized] = useState(false)
  const [loading, setLoading] = useState(false)
  const [progress, setProgress] = useState(0)
  const [stepIndex, setStepIndex] = useState(0)
  const intervalRef = useRef<ReturnType<typeof setInterval> | null>(null)

  useEffect(() => {
    return () => {
      if (intervalRef.current) clearInterval(intervalRef.current)
    }
  }, [])

  function startProgress() {
    setProgress(0)
    setStepIndex(0)
    let i = 0
    intervalRef.current = setInterval(() => {
      i = Math.min(i + 1, SCAN_STEPS.length - 1)
      const target = SCAN_STEPS[i]?.percent ?? 95
      setStepIndex(i)
      setProgress(target)
    }, 1100)
  }

  function stopProgress() {
    if (intervalRef.current) {
      clearInterval(intervalRef.current)
      intervalRef.current = null
    }
  }

  async function handleScan(e: React.FormEvent) {
    e?.preventDefault?.()
    if (!authorized) {
      toast.error('Bitte bestätige zuerst die Autorisierung.')
      return
    }
    if (!url.trim()) {
      toast.error('Bitte gib eine Ziel-URL ein.')
      return
    }
    setLoading(true)
    startProgress()
    try {
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: url.trim(), authorized: true }),
      })
      const data = await res.json().catch(() => ({}))
      if (!res.ok) {
        throw new Error(data?.error ?? `Fehler ${res.status}`)
      }
      setProgress(100)
      toast.success('Scan abgeschlossen')
      const id = data?.id
      if (id) {
        router.push(`/scan/${id}`)
      } else {
        toast.error('Scan-ID nicht erhalten')
        setLoading(false)
      }
    } catch (err: any) {
      toast.error(err?.message ?? 'Scan fehlgeschlagen')
      setLoading(false)
    } finally {
      stopProgress()
    }
  }

  const currentStep = SCAN_STEPS[stepIndex] ?? SCAN_STEPS[0]

  return (
    <form onSubmit={handleScan} id="scanner" className="relative bg-card border border-border rounded-xl p-6 sm:p-8 shadow-[0_8px_30px_-12px_rgba(0,0,0,0.5)]">
      <div className="flex items-center gap-3 mb-5">
        <div className="w-10 h-10 rounded-lg bg-primary/15 border border-primary/40 flex items-center justify-center">
          <ScanLine className="w-5 h-5 text-primary" />
        </div>
        <div>
          <h2 className="font-display font-semibold text-xl tracking-tight">Neuen Scan starten</h2>
          <p className="text-sm text-muted-foreground">Führt 10 OWASP Detection-Tests gegen die Ziel-URL aus.</p>
        </div>
      </div>

      <div className="space-y-2">
        <label htmlFor="target-url" className="text-xs uppercase tracking-wider text-muted-foreground font-semibold">
          Ziel-URL
        </label>
        <div className="relative">
          <Globe className="w-4 h-4 text-muted-foreground absolute left-3.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <Input
            id="target-url"
            type="text"
            inputMode="url"
            placeholder="https://beispiel-anwendung.de/seite?id=1"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            disabled={loading}
            className="pl-10 h-11 font-mono text-sm bg-background/60"
            autoComplete="off"
            spellCheck={false}
          />
        </div>
        <p className="text-xs text-muted-foreground pl-1">
          Für SQL-Injection- und XSS-Tests sollte die URL Parameter enthalten (z. B. <span className="terminal-text">?id=1</span>).
        </p>
      </div>

      <div className="mt-6 rounded-lg bg-amber-500/5 border border-amber-500/30 p-4">
        <div className="flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
          <div className="flex-1">
            <label className="flex items-start gap-3 cursor-pointer select-none">
              <Checkbox
                checked={authorized}
                onCheckedChange={(v) => setAuthorized(Boolean(v))}
                disabled={loading}
                className="mt-0.5"
              />
              <span className="text-sm leading-relaxed">
                <span className="font-semibold text-amber-700 dark:text-amber-200">Autorisierungs-Bestätigung (Pflicht):</span>{' '}
                Ich bestätige, dass ich die ausdrückliche Erlaubnis habe, dieses System zu testen.
                Ich verstehe, dass nicht autorisierte Sicherheitstests rechtswidrig sind.
              </span>
            </label>
          </div>
        </div>
      </div>

      <div className="mt-6 flex items-center justify-between gap-4">
        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          <Lock className="w-3.5 h-3.5" />
          <span className="terminal-text">Passive Detection · keine Exploits</span>
        </div>
        <Button
          type="submit"
          size="lg"
          disabled={!authorized || loading || !url.trim()}
          className="min-w-[180px]"
        >
          {loading ? (
            <>
              <Loader2 className="w-4 h-4 mr-2 animate-spin" /> Scan läuft …
            </>
          ) : (
            <>
              <ScanLine className="w-4 h-4 mr-2" /> Scan starten
            </>
          )}
        </Button>
      </div>

      {loading && (
        <div className="mt-6 rounded-lg bg-background/60 border border-border p-4 space-y-3 animate-fade-in">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium">{currentStep?.label ?? 'Scan läuft …'}</span>
            <span className="text-xs text-muted-foreground terminal-text">{progress}%</span>
          </div>
          <Progress value={progress} className="h-2" />
          <ul className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-1.5 mt-2">
            {SCAN_STEPS.map((s, i) => (
              <li key={s.label} className="flex items-center gap-2 text-xs">
                <span
                  className={
                    'w-1.5 h-1.5 rounded-full ' +
                    (i < stepIndex ? 'bg-primary' : i === stepIndex ? 'bg-primary animate-pulse' : 'bg-muted')
                  }
                />
                <span className={i <= stepIndex ? 'text-foreground' : 'text-muted-foreground'}>
                  {s.label}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </form>
  )
}
