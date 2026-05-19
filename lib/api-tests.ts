import { Finding, Severity, TestSummary, ScanResultData, SEVERITY_WEIGHT } from './types'

export type AuthMode = 'none' | 'bearer' | 'apikey' | 'basic'

export type RateLimitMode = 'standard' | 'aggressive'

export interface RateLimitOptions {
  mode: RateLimitMode
  burstSize: number // 3..50
  externalApiKeywords?: string[]
}

export interface ApiEndpointInput {
  url: string
  method: string // GET, POST, PUT, DELETE, PATCH
  description?: string
  authMode?: AuthMode
  authValue?: string // Token, API-Key, or basic credentials
  authHeaderName?: string // for apikey, default 'X-API-Key'
  body?: string // raw JSON
  contentType?: string
  // Marks endpoint as proxy to a (potentially paid) external API. Increases
  // the severity of a missing rate-limit finding to HOCH.
  proxiesExternalApi?: boolean
}

export interface ApiScanInput {
  label: string
  endpoints: ApiEndpointInput[]
  rateLimitOptions?: RateLimitOptions
}

const DEFAULT_RATE_LIMIT_OPTIONS: RateLimitOptions = {
  mode: 'standard',
  burstSize: 5,
  externalApiKeywords: [],
}

const REQ_TIMEOUT = 8000

async function fetchWithTimeout(url: string, init: RequestInit = {}, timeoutMs = REQ_TIMEOUT): Promise<Response | null> {
  try {
    const ctrl = new AbortController()
    const t = setTimeout(() => ctrl.abort(), timeoutMs)
    const res = await fetch(url, { ...init, signal: ctrl.signal, redirect: 'manual' })
    clearTimeout(t)
    return res
  } catch {
    return null
  }
}

async function safeText(res: Response | null, maxBytes = 200_000): Promise<string> {
  if (!res) return ''
  try {
    const text = await res.text()
    return text.slice(0, maxBytes)
  } catch {
    return ''
  }
}

function makeId(prefix: string) {
  return `${prefix}_${Math.random().toString(36).slice(2, 10)}`
}

function buildAuthHeader(ep: ApiEndpointInput): Record<string, string> {
  const h: Record<string, string> = {}
  const mode = ep?.authMode ?? 'none'
  const v = (ep?.authValue ?? '').trim()
  if (!v) return h
  if (mode === 'bearer') h['Authorization'] = `Bearer ${v}`
  else if (mode === 'basic') h['Authorization'] = `Basic ${v.includes(':') ? Buffer.from(v).toString('base64') : v}`
  else if (mode === 'apikey') {
    const name = (ep?.authHeaderName ?? '').trim() || 'X-API-Key'
    h[name] = v
  }
  return h
}

function buildBaseHeaders(ep: ApiEndpointInput, includeAuth = true): Record<string, string> {
  const h: Record<string, string> = {
    'User-Agent': 'SecureScan/1.0 (+authorized-audit)',
    Accept: 'application/json, */*;q=0.5',
  }
  if (ep?.body && ep.body.trim().length > 0) {
    h['Content-Type'] = ep?.contentType?.trim() || 'application/json'
  }
  if (includeAuth) {
    Object.assign(h, buildAuthHeader(ep))
  }
  return h
}

async function doRequest(ep: ApiEndpointInput, opts: { includeAuth?: boolean; method?: string; bodyOverride?: string } = {}) {
  const method = (opts.method ?? ep.method ?? 'GET').toUpperCase()
  const includeAuth = opts.includeAuth !== false
  const headers = buildBaseHeaders(ep, includeAuth)
  const init: RequestInit = { method, headers }
  const body = opts.bodyOverride !== undefined ? opts.bodyOverride : ep.body
  if (body && method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
    init.body = body
  }
  return await fetchWithTimeout(ep.url, init)
}

function findingFromTemplate(
  ep: ApiEndpointInput,
  base: Omit<Finding, 'id' | 'affectedUrl'>,
): Finding {
  return {
    id: makeId('apf'),
    affectedUrl: `${ep.method.toUpperCase()} ${ep.url}`,
    affectedParameter: null,
    ...base,
  }
}

async function testAuthBypass(ep: ApiEndpointInput): Promise<Finding[]> {
  if (!ep.authMode || ep.authMode === 'none') return []
  const findings: Finding[] = []

  // 1. Without auth
  const noAuth = await doRequest(ep, { includeAuth: false })
  if (noAuth && noAuth.status >= 200 && noAuth.status < 300) {
    findings.push(
      findingFromTemplate(ep, {
        title: 'Authentifizierung kann umgangen werden',
        severity: 'KRITISCH',
        owaspCategory: 'A01:2021 – Broken Access Control',
        description: `Der Endpoint ${ep.method.toUpperCase()} ${ep.url} liefert auch ohne Auth-Header (${ep.authMode}) den Status ${noAuth.status}. Damit ist der konfigurierte Schutz wirkungslos.`,
        proofOfConcept: `Anfrage ohne Authorization-Header lieferte HTTP ${noAuth.status} – die Authentifizierung wird offensichtlich nicht erzwungen.`,
        remediation: 'Den Endpoint server-seitig auf einen gültigen Token / Schlüssel prüfen. Token-Validierung darf nicht nur im Client passieren, und ein fehlender Header muss zu 401 führen.',
        evidence: `HTTP ${noAuth.status}`,
      }),
    )
  }

  // 2. With invalid token
  const fake = ep.authMode === 'basic' ? 'aW52YWxpZDppbnZhbGlk' : 'invalid_token_12345_abc_def'
  const invalid = await doRequest({ ...ep, authValue: fake })
  if (invalid && invalid.status >= 200 && invalid.status < 300) {
    findings.push(
      findingFromTemplate(ep, {
        title: 'Ungültiger Token wird akzeptiert',
        severity: 'KRITISCH',
        owaspCategory: 'A07:2021 – Identification and Authentication Failures',
        description: 'Ein offensichtlich ungültiger Token führt zu einer erfolgreichen Antwort. Die Token-Validierung greift nicht (oder es wird kein Token geprüft).',
        proofOfConcept: `Header mit ungültigem Wert (${fake.slice(0, 16)}…) lieferte HTTP ${invalid.status}.`,
        remediation: 'Tokens kryptographisch verifizieren (Signatur, Ablaufdatum, Audience), unbekannte Tokens müssen 401 oder 403 auslösen.',
        evidence: `HTTP ${invalid.status}`,
      }),
    )
  }

  return findings
}

async function testHttpMethods(ep: ApiEndpointInput): Promise<Finding[]> {
  const dangerous = ['TRACE', 'CONNECT']
  const findings: Finding[] = []
  for (const m of dangerous) {
    const r = await doRequest(ep, { method: m })
    if (r && r.status >= 200 && r.status < 300) {
      findings.push(
        findingFromTemplate(ep, {
          title: `Unsichere HTTP-Methode aktiviert: ${m}`,
          severity: 'MITTEL',
          owaspCategory: 'A05:2021 – Security Misconfiguration',
          description: `Die HTTP-Methode ${m} ist auf dem Endpoint aktiviert und wird mit einem 2xx-Status beantwortet. ${m} kann sensible Header reflektieren bzw. einen Tunneling-Versuch erlauben.`,
          proofOfConcept: `${m} ${ep.url} → HTTP ${r.status}`,
          remediation: `${m} im Webserver/API-Gateway deaktivieren. Nur benötigte Methoden (GET/POST/PUT/PATCH/DELETE) erlauben.`,
          evidence: `HTTP ${r.status}`,
        }),
      )
    }
  }

  // OPTIONS should reveal allowed methods
  const opts = await doRequest(ep, { method: 'OPTIONS' })
  const allow = opts?.headers?.get?.('allow') ?? opts?.headers?.get?.('access-control-allow-methods') ?? ''
  if (allow && /TRACE|CONNECT/i.test(allow)) {
    findings.push(
      findingFromTemplate(ep, {
        title: 'TRACE/CONNECT-Methode in Allow-Header sichtbar',
        severity: 'NIEDRIG',
        owaspCategory: 'A05:2021 – Security Misconfiguration',
        description: 'Der OPTIONS-Response listet potenziell unsichere HTTP-Methoden in dem Allow- bzw. Access-Control-Allow-Methods-Header auf.',
        proofOfConcept: `OPTIONS ${ep.url} → Allow: ${allow}`,
        remediation: 'Allow-Liste auf erforderliche Methoden reduzieren.',
        evidence: `Allow: ${allow}`,
      }),
    )
  }
  return findings
}

async function testCors(ep: ApiEndpointInput): Promise<Finding[]> {
  const findings: Finding[] = []
  const headers = buildBaseHeaders(ep)
  headers['Origin'] = 'https://attacker.example'
  const r = await fetchWithTimeout(ep.url, { method: ep.method.toUpperCase(), headers, redirect: 'manual' })
  if (!r) return []
  const allowOrigin = r.headers.get('access-control-allow-origin') ?? ''
  const allowCreds = (r.headers.get('access-control-allow-credentials') ?? '').toLowerCase()
  if (allowOrigin === '*') {
    if (allowCreds === 'true') {
      findings.push(
        findingFromTemplate(ep, {
          title: 'Gefährliche CORS-Konfiguration: Wildcard mit Credentials',
          severity: 'KRITISCH',
          owaspCategory: 'A05:2021 – Security Misconfiguration',
          description: 'Access-Control-Allow-Origin: * in Kombination mit Access-Control-Allow-Credentials: true ist gemäß Spezifikation unzulässig und führt in Browsern zu inkonsistentem Verhalten. Sollte ein Browser dies dennoch akzeptieren, können beliebige Origins authentifizierte Requests stellen.',
          proofOfConcept: 'Access-Control-Allow-Origin: *  +  Access-Control-Allow-Credentials: true',
          remediation: 'Origins explizit auf eine Whitelist beschränken und entweder die Wildcard ODER Credentials nutzen – niemals beides.',
          evidence: `ACAO: *, ACAC: ${allowCreds}`,
        }),
      )
    } else {
      findings.push(
        findingFromTemplate(ep, {
          title: 'CORS Wildcard erlaubt jede Origin',
          severity: 'MITTEL',
          owaspCategory: 'A05:2021 – Security Misconfiguration',
          description: 'Access-Control-Allow-Origin: * erlaubt cross-origin Lese-Zugriffe von beliebigen Drittseiten.',
          proofOfConcept: 'Access-Control-Allow-Origin: *',
          remediation: 'Falls das API von beliebigen Origins genutzt werden soll: nur unauthentifizierte, öffentliche Daten freigeben. Sonst Origin-Whitelist verwenden.',
          evidence: `ACAO: ${allowOrigin}`,
        }),
      )
    }
  } else if (allowOrigin === 'https://attacker.example') {
    findings.push(
      findingFromTemplate(ep, {
        title: 'CORS-Origin wird ungeprüft reflektiert',
        severity: 'HOCH',
        owaspCategory: 'A05:2021 – Security Misconfiguration',
        description: 'Der Server reflektiert die Origin der Anfrage 1:1 in Access-Control-Allow-Origin. In Kombination mit Credentials ermöglicht dies klassische CORS-Bypass-Angriffe.',
        proofOfConcept: `Origin: https://attacker.example → ACAO: https://attacker.example${allowCreds === 'true' ? '  + ACAC: true' : ''}`,
        remediation: 'Origin gegen eine statische Whitelist prüfen, niemals einfach reflektieren.',
        evidence: `ACAO: ${allowOrigin} | ACAC: ${allowCreds || 'n/a'}`,
      }),
    )
  }
  return findings
}

async function testSensitiveData(ep: ApiEndpointInput, body: string): Promise<Finding[]> {
  if (!body) return []
  const findings: Finding[] = []
  const checks: Array<{ re: RegExp; title: string; sev: Severity; desc: string }> = [
    {
      re: /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i,
      title: 'E-Mail-Adressen in API-Antwort',
      sev: 'NIEDRIG',
      desc: 'Die API-Antwort enthält mindestens eine E-Mail-Adresse – prüfen, ob diese für den Aufrufer zwingend benötigt wird.',
    },
    {
      re: /(eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,})/,
      title: 'Wahrscheinlicher JWT in Antwort',
      sev: 'HOCH',
      desc: 'Der Antwort-Body enthält einen Token im JWT-Format. Falls dieser eine andere Identität / längerlaufende Berechtigung repräsentiert, ist das eine Datenfreigabe.',
    },
    {
      re: /\b(AKIA|ASIA)[A-Z0-9]{12,}/,
      title: 'AWS-Access-Key in Antwort',
      sev: 'KRITISCH',
      desc: 'Im Response-Body ist ein AWS-Access-Key zu sehen. Solche Schlüssel dürfen niemals an Clients herausgegeben werden.',
    },
    {
      re: /\"password\"\s*:\s*\"[^\"]{4,}\"/i,
      title: 'Passwort-Feld in API-Antwort',
      sev: 'HOCH',
      desc: 'Die API liefert ein Feld "password" mit einem Wert zurück. Passwörter – auch Hashes – sollten niemals zurückgegeben werden.',
    },
    {
      re: /\b(\$2[aby]\$\d{2}\$[A-Za-z0-9./]{53})\b/,
      title: 'Bcrypt-Hash in API-Antwort',
      sev: 'HOCH',
      desc: 'Die Antwort enthält einen bcrypt-Hash, was auf eine ungewollte Offenlegung des Datenbankschemas hindeutet.',
    },
  ]
  for (const c of checks) {
    const m = body.match(c.re)
    if (m) {
      findings.push(
        findingFromTemplate(ep, {
          title: c.title,
          severity: c.sev,
          owaspCategory: 'A02:2021 – Cryptographic Failures',
          description: c.desc,
          proofOfConcept: `Beispiel-Treffer: ${m[0].slice(0, 60)}`,
          remediation: 'API-Antworten auf das Notwendige beschränken (z. B. über DTOs/Serializer). Sensitive Felder strikt entfernen.',
          evidence: m[0].slice(0, 120),
        }),
      )
    }
  }
  return findings
}

async function testVerboseError(ep: ApiEndpointInput): Promise<Finding[]> {
  const findings: Finding[] = []
  // Provoke an error: non-existent path / invalid body
  const url = ep.url + (ep.url.includes('?') ? '&' : '?') + '__securescan_invalid=1'
  const r = await fetchWithTimeout(url, { method: ep.method.toUpperCase(), headers: buildBaseHeaders(ep), redirect: 'manual' })
  const t = await safeText(r)
  if (!t) return findings
  const stackPatterns = [
    /Traceback \(most recent call last\)/i,
    /at [a-zA-Z0-9_]+ \(.*\.(java|kt):[0-9]+\)/i,
    /Exception in thread \"/i,
    /Error: [^\n]+\n\s+at [a-zA-Z0-9_<>]+ \(/i, // Node stacktrace
    /<title>.{0,80}(Error|Exception).{0,80}<\/title>/i,
    /Whitelabel Error Page/i,
    /Symfony.*?\\Exception/i,
  ]
  for (const p of stackPatterns) {
    if (p.test(t)) {
      findings.push(
        findingFromTemplate(ep, {
          title: 'Verbose Fehlermeldung / Stacktrace zurückgegeben',
          severity: 'MITTEL',
          owaspCategory: 'A05:2021 – Security Misconfiguration',
          description: 'Die API liefert bei einem invaliden Parameter eine verbose Fehlermeldung mit internen Details (Stacktrace, Framework-Info). Das verrät Architektur und Versionen.',
          proofOfConcept: `URL ${url} liefert eine Fehlermeldung mit internen Details.`,
          remediation: 'Production-Mode aktivieren. Ausnahmen abfangen und nur generische Fehler-Codes ("Bad Request", "Internal Error") sowie eine korrelierende Error-ID zurückgeben.',
          evidence: t.slice(0, 200),
        }),
      )
      break
    }
  }
  return findings
}

async function testSecurityHeaders(ep: ApiEndpointInput, res: Response | null): Promise<Finding[]> {
  if (!res) return []
  const findings: Finding[] = []
  const h = res.headers
  const wanted: Array<{ name: string; sev: Severity; desc: string; remediation: string }> = [
    {
      name: 'X-Content-Type-Options',
      sev: 'NIEDRIG',
      desc: 'Header X-Content-Type-Options: nosniff fehlt. MIME-Sniffing kann zu Content-Type-Confusion-Angriffen führen.',
      remediation: 'X-Content-Type-Options: nosniff im API-Gateway/Server setzen.',
    },
    {
      name: 'Strict-Transport-Security',
      sev: 'MITTEL',
      desc: 'HSTS-Header fehlt. Browser können damit per Downgrade-Attack auf HTTP gezwungen werden.',
      remediation: 'Strict-Transport-Security: max-age=31536000; includeSubDomains setzen (HTTPS vorausgesetzt).',
    },
  ]
  for (const w of wanted) {
    if (!h.get(w.name)) {
      findings.push(
        findingFromTemplate(ep, {
          title: `Security-Header fehlt: ${w.name}`,
          severity: w.sev,
          owaspCategory: 'A05:2021 – Security Misconfiguration',
          description: w.desc,
          proofOfConcept: `Response-Header zeigen kein ${w.name}.`,
          remediation: w.remediation,
        }),
      )
    }
  }

  // Server / X-Powered-By disclosure
  const server = h.get('server')
  const xpb = h.get('x-powered-by')
  if (server && /[\d.]+/.test(server)) {
    findings.push(
      findingFromTemplate(ep, {
        title: 'Server-Header gibt Versionsinformation preis',
        severity: 'NIEDRIG',
        owaspCategory: 'A05:2021 – Security Misconfiguration',
        description: 'Der Server-Header enthält eine konkrete Versionsangabe und erleichtert damit gezielte Exploit-Auswahl.',
        proofOfConcept: `Server: ${server}`,
        remediation: 'Server-Header in der Reverse-Proxy-Config (z. B. Nginx server_tokens off) entfernen oder generisch halten.',
        evidence: `Server: ${server}`,
      }),
    )
  }
  if (xpb) {
    findings.push(
      findingFromTemplate(ep, {
        title: 'X-Powered-By offen',
        severity: 'INFO',
        owaspCategory: 'A05:2021 – Security Misconfiguration',
        description: 'X-Powered-By verrät die genutzte Plattform.',
        proofOfConcept: `X-Powered-By: ${xpb}`,
        remediation: 'Header in der Anwendungs- oder Proxy-Config entfernen (z. B. Express: app.disable("x-powered-by")).',
        evidence: `X-Powered-By: ${xpb}`,
      }),
    )
  }
  return findings
}

// =====================
// Rate-Limit detection
// =====================

interface RateLimitProbe {
  status: number
  ms: number
  retryAfter: string | null
  rateLimitHeaders: Record<string, string>
}

const RATE_LIMIT_HEADER_NAMES = [
  'x-ratelimit-limit',
  'x-ratelimit-remaining',
  'x-ratelimit-reset',
  'x-rate-limit-limit',
  'x-rate-limit-remaining',
  'x-rate-limit-reset',
  'ratelimit-limit',
  'ratelimit-remaining',
  'ratelimit-reset',
  'retry-after',
]

async function probeOnce(ep: ApiEndpointInput, timeoutMs: number): Promise<RateLimitProbe | null> {
  const start = Date.now()
  const headers = buildBaseHeaders(ep)
  const res = await fetchWithTimeout(
    ep.url,
    { method: ep.method.toUpperCase(), headers, redirect: 'manual' },
    timeoutMs,
  )
  const ms = Date.now() - start
  if (!res) return null
  const rlh: Record<string, string> = {}
  for (const k of RATE_LIMIT_HEADER_NAMES) {
    const v = res.headers.get(k)
    if (v) rlh[k] = v
  }
  // drain body so the underlying connection can be reused / closed cleanly
  try {
    await res.text()
  } catch {
    /* ignore */
  }
  return {
    status: res.status,
    ms,
    retryAfter: res.headers.get('retry-after'),
    rateLimitHeaders: rlh,
  }
}

function median(xs: number[]): number {
  if (xs.length === 0) return 0
  const s = [...xs].sort((a, b) => a - b)
  const mid = Math.floor(s.length / 2)
  return s.length % 2 === 0 ? (s[mid - 1] + s[mid]) / 2 : s[mid]
}

type RateLimitMechanism =
  | '429'
  | 'retry-after'
  | 'headers'
  | '503-burst'
  | 'time-spike'
  | 'connection-error'
  | 'none'

interface RateLimitEvaluation {
  detected: boolean
  mechanism: RateLimitMechanism
  evidence: string
  totalRequests: number
  successCount: number
  rejectedCount: number
  errorCount: number
  medianFirstMs: number
  medianLastMs: number
  spikeFactor: number
}

function buildEvaluation(
  probes: RateLimitProbe[],
  nullCount: number,
  mechanism: RateLimitMechanism,
  evidence: string,
): RateLimitEvaluation {
  const window = probes.length >= 6 ? Math.max(2, Math.floor(probes.length / 3)) : 0
  const firstMs = window > 0 ? median(probes.slice(0, window).map((p) => p.ms)) : 0
  const lastMs = window > 0 ? median(probes.slice(probes.length - window).map((p) => p.ms)) : 0
  const factor = firstMs > 0 ? lastMs / firstMs : 1
  return {
    detected: mechanism !== 'none',
    mechanism,
    evidence,
    totalRequests: probes.length + nullCount,
    successCount: probes.filter((p) => p.status >= 200 && p.status < 300).length,
    rejectedCount: probes.filter((p) => p.status === 429 || p.status === 503).length,
    errorCount: nullCount,
    medianFirstMs: firstMs,
    medianLastMs: lastMs,
    spikeFactor: factor,
  }
}

async function evaluateRateLimit(
  ep: ApiEndpointInput,
  baseline: Response | null,
  opts: RateLimitOptions,
): Promise<RateLimitEvaluation> {
  // 1) If baseline already shows rate-limit headers, no probing needed
  if (baseline) {
    const h = baseline.headers
    const baselineHeader =
      h.get('x-ratelimit-limit') ||
      h.get('ratelimit-limit') ||
      h.get('x-rate-limit-limit')
    if (baselineHeader) {
      return buildEvaluation(
        [],
        0,
        'headers',
        `Baseline-Response liefert bereits Rate-Limit-Header (${baselineHeader}).`,
      )
    }
  }

  const burstSize = Math.max(3, Math.min(50, Math.floor(opts.burstSize ?? 5)))
  const probeTimeout = 3500
  const overallBudgetMs = 25_000
  const startedAt = Date.now()
  const probes: RateLimitProbe[] = []
  let nullCount = 0

  // First 3 requests strictly sequential to establish a clean timing baseline.
  // Remaining requests in batches of 5 in parallel for faster execution and
  // higher chance of triggering server-side throttling.
  let earlyExit = false
  const sequentialCount = Math.min(3, burstSize)
  for (let i = 0; i < sequentialCount; i++) {
    if (Date.now() - startedAt > overallBudgetMs) break
    const p = await probeOnce(ep, probeTimeout)
    if (!p) {
      nullCount++
      continue
    }
    probes.push(p)
    if (p.status === 429 || p.retryAfter) {
      earlyExit = true
      break
    }
  }

  if (!earlyExit && burstSize > sequentialCount) {
    const remaining = burstSize - sequentialCount
    const batchSize = 5
    for (let i = 0; i < remaining; i += batchSize) {
      if (Date.now() - startedAt > overallBudgetMs) break
      const batchN = Math.min(batchSize, remaining - i)
      const tasks = Array.from({ length: batchN }, () => probeOnce(ep, probeTimeout))
      const results = await Promise.all(tasks)
      for (const r of results) {
        if (!r) nullCount++
        else probes.push(r)
      }
      if (results.some((r) => r && (r.status === 429 || !!r.retryAfter))) break
    }
  }

  // ----- Mechanism evaluation (in priority order) -----

  // 1) Direct 429 anywhere
  const has429 = probes.find((p) => p.status === 429)
  if (has429) {
    return buildEvaluation(
      probes,
      nullCount,
      '429',
      `HTTP 429 erhalten nach ${probes.indexOf(has429) + 1}/${probes.length} Requests.`,
    )
  }

  // 2) Retry-After header on any response
  const retryAfter = probes.find((p) => !!p.retryAfter)
  if (retryAfter) {
    return buildEvaluation(
      probes,
      nullCount,
      'retry-after',
      `Retry-After: ${retryAfter.retryAfter}`,
    )
  }

  // 3) Standard rate-limit headers in any probe response
  const rlHdr = probes.find((p) => Object.keys(p.rateLimitHeaders).length > 0)
  if (rlHdr) {
    const ev = Object.entries(rlHdr.rateLimitHeaders)
      .map(([k, v]) => `${k}: ${v}`)
      .join(', ')
    return buildEvaluation(probes, nullCount, 'headers', ev)
  }

  // 4) High proportion of connection errors (server actively dropping)
  if (nullCount >= Math.max(2, Math.floor(burstSize / 3))) {
    return buildEvaluation(
      probes,
      nullCount,
      'connection-error',
      `${nullCount} von ${burstSize} Requests ohne Antwort – möglicher Drop oder WAF-Block.`,
    )
  }

  // 5) 502/503/504 cluster in the second half of the burst
  if (probes.length >= 4) {
    const tail = probes.slice(Math.floor(probes.length / 2))
    const tailErrors = tail.filter((p) => p.status === 502 || p.status === 503 || p.status === 504)
    if (tailErrors.length >= 2) {
      return buildEvaluation(
        probes,
        nullCount,
        '503-burst',
        `${tailErrors.length}× 5xx in der zweiten Burst-Hälfte (Status: ${tailErrors.map((p) => p.status).join(', ')}).`,
      )
    }
  }

  // 6) Response-time spike — needs at least 6 probes for stable medians
  if (probes.length >= 6) {
    const window = Math.max(2, Math.floor(probes.length / 3))
    const firstMs = median(probes.slice(0, window).map((p) => p.ms))
    const lastMs = median(probes.slice(probes.length - window).map((p) => p.ms))
    const factor = firstMs > 0 ? lastMs / firstMs : 1
    if (factor >= 2.5 && lastMs - firstMs >= 200) {
      return {
        detected: true,
        mechanism: 'time-spike',
        evidence: `Response-Zeit Median ${Math.round(firstMs)} ms → ${Math.round(lastMs)} ms (×${factor.toFixed(1)}), möglicher leiser Throttle.`,
        totalRequests: probes.length + nullCount,
        successCount: probes.filter((p) => p.status >= 200 && p.status < 300).length,
        rejectedCount: 0,
        errorCount: nullCount,
        medianFirstMs: firstMs,
        medianLastMs: lastMs,
        spikeFactor: factor,
      }
    }
  }

  return buildEvaluation(
    probes,
    nullCount,
    'none',
    `${probes.length + nullCount} Requests gesendet – kein 429, kein Rate-Limit-Header, kein 5xx-Cluster, kein Response-Time-Spike.`,
  )
}

function endpointMatchesProxyKeyword(ep: ApiEndpointInput, keywords: string[]): string | null {
  if (ep.proxiesExternalApi) return 'manuell als externer Proxy markiert'
  if (!keywords || keywords.length === 0) return null
  const url = ep.url.toLowerCase()
  for (const kw of keywords) {
    const k = String(kw).trim().toLowerCase()
    if (k.length > 0 && url.includes(k)) return k
  }
  return null
}

async function testRateLimit(
  ep: ApiEndpointInput,
  baseline: Response | null,
  opts: RateLimitOptions,
): Promise<Finding[]> {
  const evaluation = await evaluateRateLimit(ep, baseline, opts)
  if (evaluation.detected) return []

  // ----- Severity determination -----
  const externalKeywords = (opts.externalApiKeywords ?? []).filter((s) => s && s.trim().length > 0)
  const proxyHit = endpointMatchesProxyKeyword(ep, externalKeywords)
  const writeMethod = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(ep.method.toUpperCase())

  let severity: Severity
  let reason: string
  if (proxyHit) {
    severity = 'HOCH'
    reason = `Endpoint proxied auf eine externe (potenziell kostenpflichtige) API (Treffer: "${proxyHit}"). Fehlendes Rate-Limit kann zu Quota-Erschöpfung, Cost-Exhaustion und Cross-Tenant-Beeinträchtigung führen.`
  } else if (writeMethod) {
    severity = 'MITTEL'
    reason = `Schreibender Endpoint (${ep.method.toUpperCase()}) ohne erkennbares Rate-Limit – erleichtert Massenanlage, Brute-Force und Spam.`
  } else {
    severity = 'NIEDRIG'
    reason = 'Lese-Endpoint ohne erkennbares Rate-Limit – erleichtert Scraping und Brute-Force.'
  }

  const burstInfo = `${evaluation.totalRequests} Requests gesendet (${evaluation.successCount}× 2xx, ${evaluation.rejectedCount}× 429/503, ${evaluation.errorCount}× ohne Antwort).`
  const timingInfo =
    evaluation.medianFirstMs > 0
      ? ` Response-Zeit Median: ${Math.round(evaluation.medianFirstMs)} ms → ${Math.round(evaluation.medianLastMs)} ms (×${evaluation.spikeFactor.toFixed(1)}).`
      : ''
  const modeInfo = opts.mode === 'aggressive'
    ? `Aggressiver Modus mit ${opts.burstSize} Requests pro Endpoint.`
    : 'Standard-Burst (5 Requests pro Endpoint).'

  const remediation = proxyHit
    ? 'Pro Tenant ein striktes Limit setzen (z. B. 10–30 Req/min) und Antworten mit 429 + X-RateLimit-* Headern + Retry-After liefern. Externe API-Quota durch eigenen Cache und Throttling schützen.'
    : 'Rate-Limiting im API-Gateway oder per Middleware (z. B. Token-Bucket / Sliding-Window mit Upstash, Redis oder Cloudflare-Rules) konfigurieren. Header X-RateLimit-Limit/Remaining/Reset und HTTP 429 + Retry-After zurückgeben. Limit pro Tenant, nicht nur pro IP, setzen.'

  return [
    findingFromTemplate(ep, {
      title: 'Kein erkennbares Rate-Limiting',
      severity,
      owaspCategory: 'A04:2021 – Insecure Design',
      description: `${reason} Es konnten weder 429-Status, noch Rate-Limit-Header (X-RateLimit-*, RateLimit-*, Retry-After) noch ein signifikanter Response-Time-Spike beobachtet werden.${timingInfo}`,
      proofOfConcept: `${burstInfo} ${modeInfo} Kein Hinweis auf Throttling.`,
      remediation,
      evidence: evaluation.evidence,
    }),
  ]
}

async function testHttps(ep: ApiEndpointInput): Promise<Finding[]> {
  if (ep.url.startsWith('https://')) return []
  return [
    findingFromTemplate(ep, {
      title: 'API wird über HTTP statt HTTPS angesprochen',
      severity: 'HOCH',
      owaspCategory: 'A02:2021 – Cryptographic Failures',
      description: 'Der Endpoint wird mit http:// adressiert. Dadurch werden Tokens, Anfragen und Antworten unverschlüsselt übertragen.',
      proofOfConcept: `Endpoint URL: ${ep.url}`,
      remediation: 'API ausschließlich über HTTPS bereitstellen, http:// auf https:// umleiten und HSTS aktivieren.',
    }),
  ]
}

export async function scanEndpoint(
  ep: ApiEndpointInput,
  scanOpts: { rateLimitOptions: RateLimitOptions } = { rateLimitOptions: DEFAULT_RATE_LIMIT_OPTIONS },
): Promise<{ findings: Finding[]; status: number | null }> {
  const findings: Finding[] = []

  // Baseline request (with auth)
  const baseline = await doRequest(ep, { includeAuth: true })
  const status = baseline?.status ?? null
  const baselineBody = await safeText(baseline)

  findings.push(...(await testHttps(ep)))
  findings.push(...(await testAuthBypass(ep)))
  findings.push(...(await testSecurityHeaders(ep, baseline)))
  findings.push(...(await testCors(ep)))
  findings.push(...(await testHttpMethods(ep)))
  findings.push(...(await testSensitiveData(ep, baselineBody)))
  findings.push(...(await testVerboseError(ep)))
  findings.push(...(await testRateLimit(ep, baseline, scanOpts.rateLimitOptions)))

  return { findings, status }
}

function computeApiScore(findings: Finding[]): { totalScore: number; severityCounts: Record<Severity, number> } {
  const severityCounts: Record<Severity, number> = { KRITISCH: 0, HOCH: 0, MITTEL: 0, NIEDRIG: 0, INFO: 0 }
  let penalty = 0
  for (const f of findings) {
    severityCounts[f.severity] = (severityCounts[f.severity] ?? 0) + 1
    penalty += SEVERITY_WEIGHT[f.severity] ?? 0
  }
  return { totalScore: Math.max(0, 100 - penalty), severityCounts }
}

export async function runApiScan(input: ApiScanInput): Promise<ScanResultData> {
  const start = Date.now()
  const allFindings: Finding[] = []
  const perEndpointFindings: Array<{ ep: ApiEndpointInput; status: number | null; count: number }> = []

  // Normalize / validate rate-limit options
  const rlIn = input.rateLimitOptions
  const rateLimitOptions: RateLimitOptions = {
    mode: rlIn?.mode === 'aggressive' ? 'aggressive' : 'standard',
    burstSize:
      rlIn?.mode === 'aggressive'
        ? Math.max(10, Math.min(50, Math.floor(rlIn?.burstSize ?? 25)))
        : 5,
    externalApiKeywords: Array.isArray(rlIn?.externalApiKeywords)
      ? rlIn!.externalApiKeywords!.map((s) => String(s).trim()).filter((s) => s.length > 0).slice(0, 20)
      : [],
  }

  for (const ep of input.endpoints) {
    const result = await scanEndpoint(ep, { rateLimitOptions })
    allFindings.push(...result.findings)
    perEndpointFindings.push({ ep, status: result.status, count: result.findings.length })
  }

  const { totalScore, severityCounts } = computeApiScore(allFindings)

  const rlSummaryDesc = rateLimitOptions.mode === 'aggressive'
    ? `Aggressiv-Modus: ${rateLimitOptions.burstSize} Requests/Endpoint. Geprüft: 429-Status, Rate-Limit-Header, Retry-After, 5xx-Cluster, Connection-Drops, Response-Time-Spike.`
    : 'Standard-Modus: 5 Requests/Endpoint. Geprüft: 429-Status, Rate-Limit-Header, Retry-After.'

  const summaries: TestSummary[] = [
    {
      name: 'API-Endpoints geprüft',
      status: 'completed',
      description: `${input.endpoints.length} Endpoint(s) analysiert.`,
      findingsCount: allFindings.length,
      durationMs: Date.now() - start,
    },
    {
      name: 'Authentifizierung & Autorisierung',
      status: 'completed',
      description: 'Anfragen ohne / mit ungültigem Token geprüft.',
      findingsCount: allFindings.filter((f) => f.title.toLowerCase().includes('token') || f.title.toLowerCase().includes('authent')).length,
    },
    {
      name: 'CORS-Konfiguration',
      status: 'completed',
      description: 'Origin-Whitelisting und Credential-Handling überprüft.',
      findingsCount: allFindings.filter((f) => f.title.toUpperCase().includes('CORS')).length,
    },
    {
      name: 'HTTP-Methoden & Header',
      status: 'completed',
      description: 'Aktivierte Methoden (TRACE/CONNECT) und Security-Header geprüft.',
      findingsCount: allFindings.filter((f) => f.title.includes('HTTP-Methode') || f.title.startsWith('Security-Header')).length,
    },
    {
      name: 'Datenfreigabe & Fehlermeldungen',
      status: 'completed',
      description: 'Sensible Felder, Stacktraces und Versionsangaben in Antworten.',
      findingsCount: allFindings.filter((f) =>
        f.title.toLowerCase().includes('antwort') ||
        f.title.toLowerCase().includes('stacktrace') ||
        f.title.toLowerCase().includes('verbose') ||
        f.title.includes('Server-Header') ||
        f.title.includes('X-Powered-By'),
      ).length,
    },
    {
      name: 'Rate-Limiting',
      status: 'completed',
      description: rlSummaryDesc,
      findingsCount: allFindings.filter((f) => f.title.toLowerCase().includes('rate-limit')).length,
    },
  ]

  return {
    scanType: 'API_SCAN',
    url: input.label || `API-Scan (${input.endpoints.length} Endpoint(s))`,
    durationMs: Date.now() - start,
    totalScore,
    totalFindings: allFindings.length,
    severityCounts,
    findings: allFindings,
    testSummary: summaries,
    filesScanned: input.endpoints.length,
    linesScanned: 0,
    language: null,
  }
}

// =====================
// OpenAPI/Swagger parser
// =====================

export interface ParsedOpenApi {
  endpoints: Array<{ url: string; method: string; description?: string }>
  baseUrl: string
  title?: string
}

export function parseOpenApiSpec(spec: any, fallbackBase?: string): ParsedOpenApi {
  if (!spec || typeof spec !== 'object') return { endpoints: [], baseUrl: fallbackBase ?? '', title: undefined }
  const title: string | undefined = spec?.info?.title
  let baseUrl = fallbackBase ?? ''
  // OpenAPI 3.x
  if (Array.isArray(spec?.servers) && spec.servers.length > 0) {
    const u = String(spec.servers[0]?.url ?? '').trim()
    if (u) baseUrl = u
  } else if (spec?.host) {
    // Swagger 2.0
    const scheme = Array.isArray(spec?.schemes) && spec.schemes.length > 0 ? spec.schemes[0] : 'https'
    const basePath = String(spec?.basePath ?? '')
    baseUrl = `${scheme}://${spec.host}${basePath}`
  }
  baseUrl = baseUrl.replace(/\/+$/, '')

  const allowedMethods = ['get', 'post', 'put', 'delete', 'patch']
  const endpoints: ParsedOpenApi['endpoints'] = []
  const paths = spec?.paths ?? {}
  for (const [pathKey, pathObj] of Object.entries<any>(paths)) {
    if (!pathObj || typeof pathObj !== 'object') continue
    for (const m of allowedMethods) {
      if (pathObj[m]) {
        const desc = pathObj[m]?.summary || pathObj[m]?.operationId || pathObj[m]?.description
        const fullPath = pathKey.replace(/\{[^}]+\}/g, '1') // replace path-params with placeholder
        const url = baseUrl + (fullPath.startsWith('/') ? fullPath : '/' + fullPath)
        endpoints.push({ url, method: m.toUpperCase(), description: typeof desc === 'string' ? desc.slice(0, 160) : undefined })
      }
    }
  }
  return { endpoints, baseUrl, title }
}
