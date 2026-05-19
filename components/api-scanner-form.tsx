'use client'

import { useState, useEffect, useRef } from 'react'
import { useRouter } from 'next/navigation'
import {
  Network,
  Lock,
  AlertTriangle,
  Loader2,
  Plus,
  Trash2,
  FileJson,
  KeyRound,
  Gauge,
  ExternalLink,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Checkbox } from '@/components/ui/checkbox'
import { Progress } from '@/components/ui/progress'
import { Textarea } from '@/components/ui/textarea'
import { Tabs, TabsList, TabsTrigger, TabsContent } from '@/components/ui/tabs'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { toast } from 'sonner'
import { cn } from '@/lib/utils'

const SCAN_STEPS = [
  { label: 'Endpoints vorbereiten & validieren', percent: 8 },
  { label: 'Auth-Bypass-Tests durchführen', percent: 22 },
  { label: 'HTTP-Methoden & Allow-Header prüfen', percent: 35 },
  { label: 'CORS-Konfiguration analysieren', percent: 48 },
  { label: 'Sensitive Data in Responses suchen', percent: 60 },
  { label: 'Verbose-Error-Probes ausführen', percent: 72 },
  { label: 'Security-Header & Rate-Limiting prüfen', percent: 85 },
  { label: 'HTTPS-Prüfung & Befunde zusammenstellen', percent: 95 },
]

const HTTP_METHODS = ['GET', 'POST', 'PUT', 'DELETE', 'PATCH']

type AuthMode = 'none' | 'bearer' | 'apikey' | 'basic'
type RateLimitMode = 'standard' | 'aggressive'

interface EndpointRow {
  url: string
  method: string
  body: string
  proxiesExternalApi: boolean
}

const BURST_SIZES = [10, 25, 50] as const

export function ApiScannerForm() {
  const router = useRouter()
  const [mode, setMode] = useState<'manual' | 'openapi'>('manual')
  const [label, setLabel] = useState('')
  const [authorized, setAuthorized] = useState(false)
  const [loading, setLoading] = useState(false)
  const [progress, setProgress] = useState(0)
  const [stepIndex, setStepIndex] = useState(0)

  // shared auth
  const [authMode, setAuthMode] = useState<AuthMode>('none')
  const [authValue, setAuthValue] = useState('')
  const [authHeaderName, setAuthHeaderName] = useState('X-API-Key')

  // Manual endpoints
  const [endpoints, setEndpoints] = useState<EndpointRow[]>([
    { url: '', method: 'GET', body: '', proxiesExternalApi: false },
  ])

  // OpenAPI
  const [openApiUrl, setOpenApiUrl] = useState('')
  const [openApiContent, setOpenApiContent] = useState('')
  const [baseUrl, setBaseUrl] = useState('')

  // Rate-limit test options
  const [rateLimitMode, setRateLimitMode] = useState<RateLimitMode>('standard')
  const [rateLimitBurstSize, setRateLimitBurstSize] = useState<(typeof BURST_SIZES)[number]>(25)
  const [externalKeywordsRaw, setExternalKeywordsRaw] = useState('')
  const [aggressiveAck, setAggressiveAck] = useState(false)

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

  function addEndpoint() {
    if (endpoints.length >= 25) {
      toast.error('Maximal 25 Endpoints pro Scan.')
      return
    }
    setEndpoints([...endpoints, { url: '', method: 'GET', body: '', proxiesExternalApi: false }])
  }

  function removeEndpoint(idx: number) {
    setEndpoints(endpoints.filter((_, i) => i !== idx))
  }

  function updateEndpoint(idx: number, patch: Partial<EndpointRow>) {
    setEndpoints(endpoints.map((e, i) => (i === idx ? { ...e, ...patch } : e)))
  }

  async function handleScan(e: React.FormEvent) {
    e?.preventDefault?.()
    if (!authorized) {
      toast.error('Bitte bestätige zuerst die Autorisierung.')
      return
    }
    if (rateLimitMode === 'aggressive' && !aggressiveAck) {
      toast.error('Bitte bestätige den aggressiven Rate-Limit-Modus zusätzlich.')
      return
    }

    const externalApiKeywords = externalKeywordsRaw
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.length > 0)
      .slice(0, 20)

    const payload: any = {
      authorized: true,
      label: label.trim() || undefined,
      authMode,
      authValue: authValue.trim() || undefined,
      authHeaderName: authHeaderName.trim() || undefined,
      rateLimitMode,
      rateLimitBurstSize: rateLimitMode === 'aggressive' ? rateLimitBurstSize : undefined,
      externalApiKeywords: externalApiKeywords.length > 0 ? externalApiKeywords : undefined,
    }

    if (mode === 'manual') {
      const valid = endpoints
        .map((e) => ({
          url: e.url.trim(),
          method: (e.method || 'GET').toUpperCase(),
          body: e.body?.trim() || undefined,
          authMode,
          authValue: authValue.trim() || undefined,
          authHeaderName: authHeaderName.trim() || undefined,
          contentType: e.body?.trim() ? 'application/json' : undefined,
          proxiesExternalApi: e.proxiesExternalApi || undefined,
        }))
        .filter((e) => e.url.length > 0)
      if (valid.length === 0) {
        toast.error('Bitte gib mindestens eine gültige URL an.')
        return
      }
      payload.endpoints = valid
    } else {
      const u = openApiUrl.trim()
      const c = openApiContent.trim()
      if (!u && !c) {
        toast.error('Bitte OpenAPI-URL oder JSON-Inhalt angeben.')
        return
      }
      if (u) payload.openApiUrl = u
      if (c) payload.openApiContent = c
      if (baseUrl.trim()) payload.baseUrl = baseUrl.trim()
    }

    setLoading(true)
    startProgress()
    try {
      const res = await fetch('/api/scan/api', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      })
      const data = await res.json().catch(() => ({}))
      if (!res.ok) throw new Error(data?.error ?? `Fehler ${res.status}`)
      setProgress(100)
      toast.success('API-Scan abgeschlossen')
      const id = data?.id
      if (id) {
        router.push(`/scan/${id}`)
      } else {
        toast.error('Scan-ID nicht erhalten')
        setLoading(false)
      }
    } catch (err: any) {
      toast.error(err?.message ?? 'API-Scan fehlgeschlagen')
      setLoading(false)
    } finally {
      stopProgress()
    }
  }

  const currentStep = SCAN_STEPS[stepIndex] ?? SCAN_STEPS[0]

  return (
    <form
      onSubmit={handleScan}
      id="api-scanner"
      className="relative bg-card border border-border rounded-xl p-6 sm:p-8 shadow-[0_8px_30px_-12px_rgba(0,0,0,0.5)]"
    >
      <div className="flex items-center gap-3 mb-5">
        <div className="w-10 h-10 rounded-lg bg-primary/15 border border-primary/40 flex items-center justify-center">
          <Network className="w-5 h-5 text-primary" />
        </div>
        <div>
          <h2 className="font-display font-semibold text-xl tracking-tight">API-Endpoint-Scan starten</h2>
          <p className="text-sm text-muted-foreground">
            8 Tests pro Endpoint: Auth-Bypass, HTTP-Methoden, CORS, Sensitive Data, Verbose Errors, Security-Header, Rate-Limiting, HTTPS.
          </p>
        </div>
      </div>

      {/* Optional label */}
      <div className="space-y-2 mb-5">
        <label htmlFor="api-label" className="text-xs uppercase tracking-wider text-muted-foreground font-semibold">
          Bezeichnung <span className="normal-case font-normal">(optional)</span>
        </label>
        <Input
          id="api-label"
          type="text"
          placeholder="z. B. Backend-API v2 (staging)"
          value={label}
          onChange={(e) => setLabel(e.target.value)}
          disabled={loading}
          className="h-11 bg-background/60"
          autoComplete="off"
          maxLength={120}
        />
      </div>

      {/* Auth section */}
      <div className="mb-6 rounded-lg border border-border bg-background/40 p-4">
        <div className="flex items-center gap-2 mb-3">
          <KeyRound className="w-4 h-4 text-primary" />
          <h3 className="text-sm font-semibold">Authentifizierung (gilt für alle Endpoints)</h3>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="md:col-span-1">
            <label className="text-xs uppercase tracking-wider text-muted-foreground font-semibold">Modus</label>
            <Select value={authMode} onValueChange={(v) => setAuthMode(v as AuthMode)} disabled={loading}>
              <SelectTrigger className="mt-1 h-10 bg-background/60">
                <SelectValue placeholder="Auth-Modus" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="none">Keine Auth</SelectItem>
                <SelectItem value="bearer">Bearer-Token</SelectItem>
                <SelectItem value="apikey">API-Key (Header)</SelectItem>
                <SelectItem value="basic">Basic Auth</SelectItem>
              </SelectContent>
            </Select>
          </div>
          {authMode !== 'none' && (
            <div className={authMode === 'apikey' ? 'md:col-span-1' : 'md:col-span-2'}>
              <label className="text-xs uppercase tracking-wider text-muted-foreground font-semibold">
                {authMode === 'bearer' && 'Token'}
                {authMode === 'apikey' && 'API-Key-Wert'}
                {authMode === 'basic' && 'user:password'}
              </label>
              <Input
                type="text"
                value={authValue}
                onChange={(e) => setAuthValue(e.target.value)}
                disabled={loading}
                placeholder={
                  authMode === 'bearer'
                    ? 'eyJhbGciOi...'
                    : authMode === 'apikey'
                    ? 'sk_live_xxx'
                    : 'admin:s3cret'
                }
                className="mt-1 h-10 bg-background/60 font-mono text-xs"
                autoComplete="off"
                spellCheck={false}
              />
            </div>
          )}
          {authMode === 'apikey' && (
            <div className="md:col-span-1">
              <label className="text-xs uppercase tracking-wider text-muted-foreground font-semibold">Header-Name</label>
              <Input
                type="text"
                value={authHeaderName}
                onChange={(e) => setAuthHeaderName(e.target.value)}
                disabled={loading}
                placeholder="X-API-Key"
                className="mt-1 h-10 bg-background/60 font-mono text-xs"
                autoComplete="off"
              />
            </div>
          )}
        </div>
        {authMode !== 'none' && (
          <p className="text-[11px] text-muted-foreground mt-2 terminal-text">
            Der Token wird ausschließlich an die angegebenen Endpoints gesendet und nicht persistiert.
          </p>
        )}
      </div>

      {/* Mode tabs */}
      <Tabs value={mode} onValueChange={(v) => setMode(v as 'manual' | 'openapi')}>
        <TabsList className="grid grid-cols-2 max-w-sm h-10 mb-4">
          <TabsTrigger value="manual" className="gap-2 text-sm">
            <Network className="w-4 h-4" />
            Endpoints manuell
          </TabsTrigger>
          <TabsTrigger value="openapi" className="gap-2 text-sm">
            <FileJson className="w-4 h-4" />
            OpenAPI / Swagger
          </TabsTrigger>
        </TabsList>

        <TabsContent value="manual" className="mt-0 space-y-3">
          <label className="text-xs uppercase tracking-wider text-muted-foreground font-semibold">
            Endpoints (max. 25)
          </label>
          <div className="space-y-3">
            {endpoints.map((ep, i) => (
              <div key={i} className="rounded-lg border border-border bg-background/40 p-3">
                <div className="flex flex-col md:flex-row gap-2 md:items-start">
                  <Select
                    value={ep.method}
                    onValueChange={(v) => updateEndpoint(i, { method: v })}
                    disabled={loading}
                  >
                    <SelectTrigger className="h-10 md:w-[110px] bg-background/60 font-mono text-xs">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {HTTP_METHODS.map((m) => (
                        <SelectItem key={m} value={m} className="font-mono text-xs">
                          {m}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                  <Input
                    type="text"
                    inputMode="url"
                    placeholder="https://api.beispiel.de/v1/users"
                    value={ep.url}
                    onChange={(e) => updateEndpoint(i, { url: e.target.value })}
                    disabled={loading}
                    className="flex-1 h-10 font-mono text-xs bg-background/60"
                    autoComplete="off"
                    spellCheck={false}
                  />
                  {endpoints.length > 1 && (
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon"
                      onClick={() => removeEndpoint(i)}
                      disabled={loading}
                      className="h-10 w-10 text-muted-foreground hover:text-red-400"
                      aria-label="Endpoint entfernen"
                    >
                      <Trash2 className="w-4 h-4" />
                    </Button>
                  )}
                </div>
                {(ep.method === 'POST' || ep.method === 'PUT' || ep.method === 'PATCH') && (
                  <div className="mt-2">
                    <label className="text-[11px] uppercase tracking-wider text-muted-foreground font-semibold">
                      Body (JSON, optional)
                    </label>
                    <Textarea
                      value={ep.body}
                      onChange={(e) => updateEndpoint(i, { body: e.target.value })}
                      disabled={loading}
                      placeholder='{"name": "test"}'
                      className="mt-1 min-h-[80px] font-mono text-xs bg-background/60"
                      maxLength={20000}
                    />
                  </div>
                )}
                <label className="mt-2 flex items-center gap-2 cursor-pointer select-none text-[11px] text-muted-foreground hover:text-foreground transition-colors">
                  <Checkbox
                    checked={ep.proxiesExternalApi}
                    onCheckedChange={(v) => updateEndpoint(i, { proxiesExternalApi: Boolean(v) })}
                    disabled={loading}
                    className="h-3.5 w-3.5"
                  />
                  <ExternalLink className="w-3 h-3" />
                  <span>
                    Endpoint proxied auf eine externe API (z.&nbsp;B. Amazon, eBay) – Rate-Limit-Befund wird auf <span className="text-amber-600 dark:text-amber-300 font-semibold">HOCH</span> gestuft.
                  </span>
                </label>
              </div>
            ))}
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={addEndpoint}
            disabled={loading || endpoints.length >= 25}
            className="gap-2"
          >
            <Plus className="w-4 h-4" />
            Endpoint hinzufügen
          </Button>
        </TabsContent>

        <TabsContent value="openapi" className="mt-0 space-y-4">
          <div className="space-y-2">
            <label className="text-xs uppercase tracking-wider text-muted-foreground font-semibold">
              OpenAPI-URL (JSON)
            </label>
            <Input
              type="text"
              inputMode="url"
              placeholder="https://api.beispiel.de/openapi.json"
              value={openApiUrl}
              onChange={(e) => setOpenApiUrl(e.target.value)}
              disabled={loading}
              className="h-11 font-mono text-xs bg-background/60"
              autoComplete="off"
              spellCheck={false}
            />
            <p className="text-[11px] text-muted-foreground terminal-text">
              OpenAPI 3.x oder Swagger 2.0 im JSON-Format. Server-seitiger Fetch – keine CORS-Probleme.
            </p>
          </div>

          <div className="space-y-2">
            <label className="text-xs uppercase tracking-wider text-muted-foreground font-semibold">
              … oder Spec direkt einfügen (JSON)
            </label>
            <Textarea
              value={openApiContent}
              onChange={(e) => setOpenApiContent(e.target.value)}
              disabled={loading}
              placeholder='{"openapi": "3.0.0", "paths": { ... }}'
              className="min-h-[140px] font-mono text-xs bg-background/60"
              maxLength={500_000}
            />
          </div>

          <div className="space-y-2">
            <label className="text-xs uppercase tracking-wider text-muted-foreground font-semibold">
              Base-URL <span className="normal-case font-normal">(optional, falls Spec keine „servers“ angibt)</span>
            </label>
            <Input
              type="text"
              inputMode="url"
              placeholder="https://api.beispiel.de/v1"
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              disabled={loading}
              className="h-11 font-mono text-xs bg-background/60"
              autoComplete="off"
              spellCheck={false}
            />
          </div>

          <div className="text-[11px] text-muted-foreground terminal-text border-l-2 border-primary/40 pl-3 py-1">
            Pfad-Parameter wie <span className="text-foreground">{'{id}'}</span> werden automatisch durch <span className="text-foreground">1</span> ersetzt. Maximal 25 Endpoints pro Scan.
          </div>
        </TabsContent>
      </Tabs>

      {/* Rate-Limit Test Options */}
      <div className="mt-6 rounded-lg border border-border bg-background/40 p-4">
        <div className="flex items-center gap-2 mb-3">
          <Gauge className="w-4 h-4 text-primary" />
          <h3 className="text-sm font-semibold">Rate-Limit-Test Einstellungen</h3>
        </div>

        {/* Mode toggle */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 mb-3">
          <button
            type="button"
            disabled={loading}
            onClick={() => setRateLimitMode('standard')}
            className={cn(
              'rounded-md border px-3 py-3 text-left transition-colors',
              rateLimitMode === 'standard'
                ? 'border-primary/60 bg-primary/10 text-foreground'
                : 'border-border bg-background/40 text-muted-foreground hover:text-foreground hover:border-foreground/30',
              loading && 'opacity-60 cursor-not-allowed',
            )}
          >
            <div className="flex items-center gap-2 text-sm font-semibold">
              <span
                className={cn(
                  'inline-block w-2 h-2 rounded-full',
                  rateLimitMode === 'standard' ? 'bg-primary' : 'bg-muted',
                )}
              />
              Standard <span className="text-[10px] font-normal text-muted-foreground">· 5 Req</span>
            </div>
            <p className="text-[11px] text-muted-foreground mt-1 leading-snug">
              Schonende Prüfung mit 5 Requests pro Endpoint. Erkennt nur explizite Indikatoren (429, Header).
            </p>
          </button>
          <button
            type="button"
            disabled={loading}
            onClick={() => setRateLimitMode('aggressive')}
            className={cn(
              'rounded-md border px-3 py-3 text-left transition-colors',
              rateLimitMode === 'aggressive'
                ? 'border-amber-500/60 bg-amber-500/10 text-foreground'
                : 'border-border bg-background/40 text-muted-foreground hover:text-foreground hover:border-foreground/30',
              loading && 'opacity-60 cursor-not-allowed',
            )}
          >
            <div className="flex items-center gap-2 text-sm font-semibold">
              <span
                className={cn(
                  'inline-block w-2 h-2 rounded-full',
                  rateLimitMode === 'aggressive' ? 'bg-amber-400' : 'bg-muted',
                )}
              />
              Realistisch <span className="text-[10px] font-normal text-muted-foreground">· 10–50 Req</span>
            </div>
            <p className="text-[11px] text-muted-foreground mt-1 leading-snug">
              Größerer Burst, Response-Time-Spike-Detection und 5xx-Cluster-Erkennung – auch ohne Header.
            </p>
          </button>
        </div>

        {/* Burst-size selector (aggressive only) */}
        {rateLimitMode === 'aggressive' && (
          <div className="mb-3">
            <label className="text-xs uppercase tracking-wider text-muted-foreground font-semibold">
              Burst-Größe (Requests pro Endpoint)
            </label>
            <div className="mt-2 inline-flex rounded-md border border-border overflow-hidden bg-background/60">
              {BURST_SIZES.map((n) => (
                <button
                  type="button"
                  key={n}
                  disabled={loading}
                  onClick={() => setRateLimitBurstSize(n)}
                  className={cn(
                    'px-4 py-2 text-sm font-mono transition-colors border-r last:border-r-0 border-border',
                    rateLimitBurstSize === n
                      ? 'bg-amber-500/15 text-amber-700 dark:text-amber-200'
                      : 'text-muted-foreground hover:text-foreground hover:bg-background/40',
                    loading && 'opacity-60 cursor-not-allowed',
                  )}
                >
                  {n}
                </button>
              ))}
            </div>
            <p className="text-[11px] text-muted-foreground mt-2 terminal-text leading-snug">
              Bei 25 Endpoints und Burst {rateLimitBurstSize} werden insgesamt bis zu{' '}
              <span className="text-foreground">{25 * rateLimitBurstSize} Requests</span> gesendet.
              Tests laufen pro Endpoint mit max. 25 s Budget; nutze diese Option ausschließlich gegen
              <span className="text-amber-600 dark:text-amber-300"> Staging-/Dev-Umgebungen</span>.
            </p>
          </div>
        )}

        {/* External API keywords */}
        <div className="mt-2">
          <label className="text-xs uppercase tracking-wider text-muted-foreground font-semibold">
            Externe-API-Keywords <span className="normal-case font-normal">(optional, kommagetrennt)</span>
          </label>
          <Input
            type="text"
            placeholder="amazon, ebay, booklooker, kaufstdu, shopify, paypal"
            value={externalKeywordsRaw}
            onChange={(e) => setExternalKeywordsRaw(e.target.value)}
            disabled={loading}
            className="mt-1 h-10 font-mono text-xs bg-background/60"
            autoComplete="off"
            spellCheck={false}
            maxLength={500}
          />
          <p className="text-[11px] text-muted-foreground mt-1 terminal-text leading-snug">
            Endpoints, deren URL eines dieser Wörter enthält, werden als Proxy zu einer externen
            (potenziell kostenpflichtigen) API gewertet – ein fehlendes Rate-Limit wird dann als{' '}
            <span className="text-amber-600 dark:text-amber-300 font-semibold">HOCH</span> klassifiziert (sonst NIEDRIG/MITTEL).
          </p>
        </div>

        {/* Aggressive-mode acknowledgement */}
        {rateLimitMode === 'aggressive' && (
          <div className="mt-3 rounded-md bg-amber-500/5 border border-amber-500/40 p-3">
            <label className="flex items-start gap-2 cursor-pointer select-none">
              <Checkbox
                checked={aggressiveAck}
                onCheckedChange={(v) => setAggressiveAck(Boolean(v))}
                disabled={loading}
                className="mt-0.5"
              />
              <span className="text-xs leading-relaxed">
                <span className="font-semibold text-amber-700 dark:text-amber-200">Bestätigung Aggressiv-Modus:</span>{' '}
                Mir ist bewusst, dass bis zu {rateLimitBurstSize} Requests pro Endpoint in schneller
                Folge gesendet werden. Ich teste gegen eine Umgebung, die kurzzeitige Last
                aushält (Staging/Dev) und bin berechtigt, das WAF/Rate-Limit auszulösen.
              </span>
            </label>
          </div>
        )}
      </div>

      {/* Authorization */}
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
                Ich bestätige, dass ich die ausdrückliche Erlaubnis habe, diese API-Endpoints zu testen.
                Es werden je Endpoint mehrere Probe-Requests gesendet (inkl. Tests ohne Auth, ungültige Token, ungültige Methoden).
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
          disabled={!authorized || loading}
          className="min-w-[180px]"
        >
          {loading ? (
            <>
              <Loader2 className="w-4 h-4 mr-2 animate-spin" /> API-Scan läuft …
            </>
          ) : (
            <>
              <Network className="w-4 h-4 mr-2" /> API-Scan starten
            </>
          )}
        </Button>
      </div>

      {loading && (
        <div className="mt-6 rounded-lg bg-background/60 border border-border p-4 space-y-3 animate-fade-in">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium">{currentStep?.label ?? 'API-Scan läuft …'}</span>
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