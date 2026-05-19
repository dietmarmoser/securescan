import { Finding, Severity, TestSummary, ScanResultData, SEVERITY_WEIGHT } from './types'
import {
  testCsrf,
  testDirectoryTraversal,
  testSensitiveData,
  testMisconfiguration,
  testInformationDisclosure,
} from './security-tests-extended'

const FETCH_TIMEOUT_MS = 8000
const SCAN_USER_AGENT = 'SecureScan-Auditor/1.0 (+authorized scan)'

function makeId(prefix: string): string {
  return `${prefix}-${Math.random().toString(36).slice(2, 10)}`
}

async function fetchWithTimeout(url: string, init?: RequestInit, timeoutMs = FETCH_TIMEOUT_MS): Promise<Response> {
  const controller = new AbortController()
  const t = setTimeout(() => controller.abort(), timeoutMs)
  try {
    return await fetch(url, {
      ...(init ?? {}),
      signal: controller.signal,
      headers: {
        'User-Agent': SCAN_USER_AGENT,
        ...((init?.headers as Record<string, string>) ?? {}),
      },
      redirect: 'manual',
    })
  } finally {
    clearTimeout(t)
  }
}

async function safeText(res: Response, maxBytes = 200_000): Promise<string> {
  try {
    const reader = res.body?.getReader?.()
    if (!reader) return await res.text().catch(() => '')
    const chunks: Uint8Array[] = []
    let received = 0
    while (true) {
      const { value, done } = await reader.read()
      if (done) break
      if (value) {
        chunks.push(value)
        received += value.byteLength
        if (received >= maxBytes) {
          try { await reader.cancel() } catch {}
          break
        }
      }
    }
    const merged = new Uint8Array(received)
    let offset = 0
    for (const c of chunks) { merged.set(c, offset); offset += c.byteLength }
    return new TextDecoder('utf-8', { fatal: false }).decode(merged)
  } catch {
    return ''
  }
}

export function normalizeUrl(input: string): string {
  let s = (input ?? '').trim()
  if (!s) throw new Error('Leere URL')
  if (!/^https?:\/\//i.test(s)) s = 'https://' + s
  const parsed = new URL(s)
  if (!['http:', 'https:'].includes(parsed.protocol)) {
    throw new Error('Nur HTTP/HTTPS-URLs werden unterstützt')
  }
  return parsed.toString()
}

// ---------------- Test 1: Security Headers ----------------

interface HeaderCheck {
  name: string
  expected: string
  severity: Severity
  description: string
  fix: string
  fixCode: string
}

const HEADER_CHECKS: HeaderCheck[] = [
  {
    name: 'Content-Security-Policy',
    expected: 'present',
    severity: 'HOCH',
    description: 'Eine Content Security Policy (CSP) verhindert Cross-Site-Scripting und Code-Injection durch Definition vertrauenswürdiger Quellen für Skripte, Styles und Inhalte.',
    fix: 'Setze einen restriktiven CSP-Header und vermeide \'unsafe-inline\' und \'unsafe-eval\'.',
    fixCode: "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; object-src 'none'; base-uri 'self'",
  },
  {
    name: 'Strict-Transport-Security',
    expected: 'present',
    severity: 'HOCH',
    description: 'HSTS zwingt den Browser, die Seite ausschließlich über HTTPS zu laden, und verhindert SSL-Stripping-Angriffe.',
    fix: 'Aktiviere HSTS mit langer max-age, includeSubDomains und preload.',
    fixCode: 'Strict-Transport-Security: max-age=63072000; includeSubDomains; preload',
  },
  {
    name: 'X-Frame-Options',
    expected: 'DENY|SAMEORIGIN',
    severity: 'MITTEL',
    description: 'Ohne X-Frame-Options (oder CSP frame-ancestors) kann die Seite in einem iFrame eingebettet und für Clickjacking-Angriffe genutzt werden.',
    fix: 'Setze X-Frame-Options auf DENY oder SAMEORIGIN. Alternativ frame-ancestors in der CSP definieren.',
    fixCode: 'X-Frame-Options: SAMEORIGIN',
  },
  {
    name: 'X-Content-Type-Options',
    expected: 'nosniff',
    severity: 'NIEDRIG',
    description: 'Ohne nosniff können Browser MIME-Types raten und z.B. ein hochgeladenes Bild als Skript interpretieren.',
    fix: 'Setze X-Content-Type-Options auf nosniff.',
    fixCode: 'X-Content-Type-Options: nosniff',
  },
  {
    name: 'Referrer-Policy',
    expected: 'present',
    severity: 'NIEDRIG',
    description: 'Eine fehlende Referrer-Policy kann sensible URL-Pfade an Drittanbieter weiterleiten.',
    fix: 'Setze Referrer-Policy z. B. auf strict-origin-when-cross-origin.',
    fixCode: 'Referrer-Policy: strict-origin-when-cross-origin',
  },
  {
    name: 'Permissions-Policy',
    expected: 'present',
    severity: 'INFO',
    description: 'Eine Permissions-Policy schränkt Browser-Features (Kamera, Mikrofon, Geolocation, …) ein.',
    fix: 'Schränke nicht benötigte Browser-APIs explizit ein.',
    fixCode: 'Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()',
  },
]

export async function testSecurityHeaders(targetUrl: string): Promise<{ findings: Finding[]; summary: TestSummary; response?: Response; bodyText?: string }> {
  const start = Date.now()
  const findings: Finding[] = []
  let response: Response | undefined
  let bodyText = ''
  try {
    response = await fetchWithTimeout(targetUrl, { method: 'GET' })
    bodyText = await safeText(response)
    const headers = response.headers
    for (const check of HEADER_CHECKS) {
      const value = headers.get(check.name) ?? ''
      const present = value.length > 0
      if (!present) {
        findings.push({
          id: makeId('hdr'),
          title: `Sicherheits-Header fehlt: ${check.name}`,
          severity: check.severity,
          owaspCategory: 'A05:2021 – Security Misconfiguration',
          affectedUrl: targetUrl,
          affectedParameter: null,
          description: check.description,
          proofOfConcept: `Der HTTP-Response-Header "${check.name}" wurde im Antwort-Set des Servers nicht gefunden. Damit fehlt ein zentraler Hardening-Mechanismus, was den Angriffsvektor passiv vergrößert.`,
          remediation: check.fix,
          remediationCode: check.fixCode,
          evidence: 'Header nicht im Response vorhanden.',
        })
      } else if (check.name === 'X-Frame-Options' && !/^(DENY|SAMEORIGIN)$/i.test(value.trim())) {
        findings.push({
          id: makeId('hdr'),
          title: 'X-Frame-Options mit unsicherem Wert',
          severity: 'NIEDRIG',
          owaspCategory: 'A05:2021 – Security Misconfiguration',
          affectedUrl: targetUrl,
          affectedParameter: null,
          description: 'X-Frame-Options ist gesetzt, hat aber keinen wirksamen Wert (DENY oder SAMEORIGIN).',
          proofOfConcept: `Der Header lieferte den Wert "${value}".`,
          remediation: 'Setze einen klaren DENY- oder SAMEORIGIN-Wert.',
          remediationCode: 'X-Frame-Options: DENY',
          evidence: `X-Frame-Options: ${value}`,
        })
      } else if (check.name === 'X-Content-Type-Options' && !/nosniff/i.test(value)) {
        findings.push({
          id: makeId('hdr'),
          title: 'X-Content-Type-Options ohne nosniff',
          severity: 'NIEDRIG',
          owaspCategory: 'A05:2021 – Security Misconfiguration',
          affectedUrl: targetUrl,
          affectedParameter: null,
          description: 'X-Content-Type-Options sollte exakt den Wert "nosniff" haben.',
          proofOfConcept: `Aktueller Wert: "${value}".`,
          remediation: 'Setze den Wert auf nosniff.',
          remediationCode: 'X-Content-Type-Options: nosniff',
          evidence: value,
        })
      } else if (check.name === 'Strict-Transport-Security') {
        const m = /max-age=(\d+)/i.exec(value)
        const maxAge = m ? parseInt(m[1] ?? '0', 10) : 0
        if (maxAge < 15552000) {
          findings.push({
            id: makeId('hdr'),
            title: 'HSTS max-age zu niedrig',
            severity: 'MITTEL',
            owaspCategory: 'A02:2021 – Cryptographic Failures',
            affectedUrl: targetUrl,
            affectedParameter: null,
            description: 'HSTS ist gesetzt, aber max-age ist niedriger als 6 Monate (15552000 Sekunden). Dadurch sind die Schutzwirkungen reduziert.',
            proofOfConcept: `HSTS-Header: "${value}".`,
            remediation: 'Erhöhe max-age auf mindestens 1 Jahr und ergänze includeSubDomains/preload.',
            remediationCode: 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
            evidence: value,
          })
        }
      }
    }
    // Server / X-Powered-By disclosure
    const server = headers.get('server') ?? ''
    const xpb = headers.get('x-powered-by') ?? ''
    const disclosures: string[] = []
    if (server && /\d/.test(server)) disclosures.push(`Server: ${server}`)
    if (xpb) disclosures.push(`X-Powered-By: ${xpb}`)
    if (disclosures.length > 0) {
      findings.push({
        id: makeId('hdr'),
        title: 'Software-Versionen werden offengelegt',
        severity: 'NIEDRIG',
        owaspCategory: 'A05:2021 – Security Misconfiguration',
        affectedUrl: targetUrl,
        affectedParameter: null,
        description: 'Header wie Server und X-Powered-By verraten die eingesetzte Software-Version. Angreifer können dadurch gezielt nach bekannten Schwachstellen suchen.',
        proofOfConcept: disclosures.join(' | '),
        remediation: 'Entferne oder anonymisiere identifizierende Header in der Web-Server-/Framework-Konfiguration.',
        remediationCode: '# nginx\nserver_tokens off;\n# Express\napp.disable("x-powered-by");',
        evidence: disclosures.join(' | '),
      })
    }
  } catch (err: any) {
    return {
      findings,
      summary: {
        name: 'Security-Header-Analyse',
        status: 'error',
        description: `Fehler beim Abruf: ${err?.message ?? 'unbekannt'}`,
        findingsCount: 0,
        durationMs: Date.now() - start,
      },
    }
  }
  return {
    findings,
    summary: {
      name: 'Security-Header-Analyse',
      status: 'completed',
      description: `${HEADER_CHECKS.length} Standard-Header geprüft, ${findings.length} Auffälligkeiten gefunden.`,
      findingsCount: findings.length,
      durationMs: Date.now() - start,
    },
    response,
    bodyText,
  }
}

// ---------------- Test 2: SSL/TLS ----------------

export async function testSslTls(targetUrl: string): Promise<{ findings: Finding[]; summary: TestSummary }> {
  const start = Date.now()
  const findings: Finding[] = []
  try {
    const parsed = new URL(targetUrl)
    if (parsed.protocol !== 'https:') {
      findings.push({
        id: makeId('tls'),
        title: 'Ziel verwendet kein HTTPS',
        severity: 'KRITISCH',
        owaspCategory: 'A02:2021 – Cryptographic Failures',
        affectedUrl: targetUrl,
        affectedParameter: null,
        description: 'Die Verbindung erfolgt unverschlüsselt über HTTP. Sämtlicher Datenverkehr (Anmeldedaten, Sessions, Tokens) kann mitgelesen oder manipuliert werden.',
        proofOfConcept: 'Die URL beginnt mit http:// statt https://. Ein passiver Angreifer im selben Netzwerk kann den Traffic mit Tools wie Wireshark oder mitmproxy lesen.',
        remediation: 'Verwende ausschließlich HTTPS mit einem gültigen, vertrauenswürdigen Zertifikat (z.B. Let\'s Encrypt) und erzwinge eine Weiterleitung von HTTP nach HTTPS.',
        remediationCode: '# nginx\nserver {\n  listen 80;\n  server_name example.com;\n  return 301 https://$host$request_uri;\n}',
        evidence: `Protokoll: ${parsed.protocol}`,
      })
    }

    // HTTP -> HTTPS Redirect prüfen
    if (parsed.protocol === 'https:') {
      const httpUrl = `http://${parsed.host}${parsed.pathname}`
      try {
        const r = await fetchWithTimeout(httpUrl, { method: 'GET' }, 5000)
        const loc = r.headers.get('location') ?? ''
        const ok = (r.status >= 300 && r.status < 400) && /^https:\/\//i.test(loc)
        if (!ok) {
          findings.push({
            id: makeId('tls'),
            title: 'Keine erzwungene HTTPS-Weiterleitung',
            severity: 'HOCH',
            owaspCategory: 'A02:2021 – Cryptographic Failures',
            affectedUrl: httpUrl,
            affectedParameter: null,
            description: 'Eine Anfrage über HTTP wird nicht zwingend auf HTTPS umgeleitet. Damit ist SSL-Stripping möglich, bei dem ein Angreifer die unverschlüsselte Verbindung aktiv hält.',
            proofOfConcept: `HTTP-Anfrage an ${httpUrl} antwortete mit Status ${r.status}${loc ? ' und Location ' + loc : ''}.`,
            remediation: 'Konfiguriere für Port 80 einen 301-Redirect auf die HTTPS-Variante und ergänze HSTS.',
            remediationCode: 'Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
            evidence: `Status: ${r.status}, Location: ${loc || '-'}`,
          })
        }
      } catch {
        // HTTP nicht erreichbar – vermutlich gut.
      }
    }

    // TLS-Verbindung prüfen über fetch (HTTPS)
    if (parsed.protocol === 'https:') {
      try {
        const r = await fetchWithTimeout(targetUrl, { method: 'HEAD' }, 6000)
        if (!r.ok && r.status === 0) {
          findings.push({
            id: makeId('tls'),
            title: 'TLS-Handshake nicht erfolgreich',
            severity: 'HOCH',
            owaspCategory: 'A02:2021 – Cryptographic Failures',
            affectedUrl: targetUrl,
            affectedParameter: null,
            description: 'Der TLS-Handshake schlug fehl. Das deutet auf ein abgelaufenes oder ungültiges Zertifikat oder veraltete Cipher-Suites hin.',
            proofOfConcept: 'Eine HEAD-Anfrage konnte keine valide TLS-Antwort erzeugen.',
            remediation: 'Erneuere das TLS-Zertifikat, deaktiviere TLS 1.0/1.1 und beschränke Cipher-Suites auf moderne Vorgaben (Mozilla Modern Profile).',
            remediationCode: 'ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:...;\nssl_prefer_server_ciphers off;',
            evidence: `HTTP-Status der HEAD-Anfrage: ${r.status}`,
          })
        }
      } catch (err: any) {
        const msg = String(err?.message ?? '')
        if (/certificate|self.signed|unable to verify|expired|tls/i.test(msg)) {
          findings.push({
            id: makeId('tls'),
            title: 'TLS-Zertifikat ist nicht vertrauenswürdig',
            severity: 'KRITISCH',
            owaspCategory: 'A02:2021 – Cryptographic Failures',
            affectedUrl: targetUrl,
            affectedParameter: null,
            description: 'Das vom Server präsentierte Zertifikat konnte nicht validiert werden (selbstsigniert, abgelaufen oder von keiner anerkannten CA ausgestellt).',
            proofOfConcept: `Fehlermeldung beim TLS-Handshake: ${msg}`,
            remediation: 'Verwende ein gültiges Zertifikat einer öffentlich vertrauenswürdigen CA und erneuere es vor Ablauf automatisch (z. B. via Certbot).',
            remediationCode: 'certbot --nginx -d example.com -d www.example.com',
            evidence: msg,
          })
        }
      }
    }
  } catch (err: any) {
    return {
      findings,
      summary: {
        name: 'SSL/TLS-Konfiguration',
        status: 'error',
        description: `Fehler: ${err?.message ?? 'unbekannt'}`,
        findingsCount: 0,
        durationMs: Date.now() - start,
      },
    }
  }
  return {
    findings,
    summary: {
      name: 'SSL/TLS-Konfiguration',
      status: 'completed',
      description: `HTTPS-Erzwingung und Zertifikatsvalidität geprüft. ${findings.length} Auffälligkeiten gefunden.`,
      findingsCount: findings.length,
      durationMs: Date.now() - start,
    },
  }
}

// ---------------- Test 3: SQL Injection ----------------

const SQL_ERROR_PATTERNS: { pattern: RegExp; engine: string }[] = [
  { pattern: /you have an error in your sql syntax/i, engine: 'MySQL' },
  { pattern: /warning:\s*mysql_/i, engine: 'MySQL (php-mysql)' },
  { pattern: /unclosed quotation mark after the character string/i, engine: 'MSSQL' },
  { pattern: /microsoft ole db provider for/i, engine: 'MSSQL/OLE DB' },
  { pattern: /pg_query\(\)|postgresql.*?error|invalid input syntax for type/i, engine: 'PostgreSQL' },
  { pattern: /sqlite_error|sqlite3::|sqlite_exception/i, engine: 'SQLite' },
  { pattern: /ora-\d{5}/i, engine: 'Oracle' },
  { pattern: /odbc.*?driver/i, engine: 'ODBC' },
  { pattern: /jdbc.*?sqlexception/i, engine: 'JDBC' },
]

const SQLI_PROBES = ["'", '"', "''", "' OR '1'='1", "' OR 1=1--", "');"]

export async function testSqlInjection(targetUrl: string, baselineBody?: string): Promise<{ findings: Finding[]; summary: TestSummary }> {
  const start = Date.now()
  const findings: Finding[] = []
  try {
    const u = new URL(targetUrl)
    const params = Array.from(u.searchParams.keys())
    if (params.length === 0) {
      // Heuristik: kein URL-Parameter -> Test grundsätzlich übersprungen, dafür ein Info-Hinweis
      return {
        findings,
        summary: {
          name: 'SQL-Injection-Erkennung',
          status: 'partial',
          description: 'Keine URL-Parameter zum Testen vorhanden. Für eine umfassende Prüfung dynamische Endpunkte mit Parametern angeben.',
          findingsCount: 0,
          durationMs: Date.now() - start,
        },
      }
    }

    const seen = new Set<string>()
    for (const param of params) {
      for (const probe of SQLI_PROBES) {
        const probedUrl = new URL(targetUrl)
        probedUrl.searchParams.set(param, probe)
        let body = ''
        try {
          const res = await fetchWithTimeout(probedUrl.toString(), { method: 'GET' }, 6000)
          body = await safeText(res, 100_000)
        } catch {
          continue
        }
        for (const { pattern, engine } of SQL_ERROR_PATTERNS) {
          if (pattern.test(body) && !(baselineBody && pattern.test(baselineBody))) {
            const key = `${param}::${engine}`
            if (seen.has(key)) continue
            seen.add(key)
            findings.push({
              id: makeId('sqli'),
              title: `Mögliche SQL-Injection im Parameter "${param}"`,
              severity: 'KRITISCH',
              owaspCategory: 'A03:2021 – Injection',
              affectedUrl: probedUrl.toString(),
              affectedParameter: param,
              description: `Die Antwort auf einen manipulierten Parameter enthält eine typische Datenbank-Fehlermeldung (${engine}). Das deutet darauf hin, dass Eingaben ungeprüft in eine SQL-Abfrage einfließen.`,
              proofOfConcept: `Anfrage: GET ${probedUrl.toString()}\nDie Antwort enthielt eine Fehlermeldung des Typs "${engine}". Ein Angreifer könnte den Fehler nutzen, um die Datenbankstruktur zu erkunden und Daten zu exfiltrieren (theoretisch – kein Exploit ausgeführt).`,
              remediation: 'Verwende ausschließlich Prepared Statements / parametrisierte Queries und validierte Eingaben. Vermeide String-Konkatenation in SQL.',
              remediationCode: "// Node.js mit pg\nconst result = await pool.query(\n  'SELECT * FROM users WHERE id = $1',\n  [req.query.id]\n);",
              evidence: 'Erkanntes Fehlermuster: ' + engine,
            })
            break
          }
        }
      }
    }
  } catch (err: any) {
    return {
      findings,
      summary: {
        name: 'SQL-Injection-Erkennung',
        status: 'error',
        description: `Fehler: ${err?.message ?? 'unbekannt'}`,
        findingsCount: 0,
        durationMs: Date.now() - start,
      },
    }
  }
  return {
    findings,
    summary: {
      name: 'SQL-Injection-Erkennung',
      status: 'completed',
      description: `URL-Parameter wurden mit ${SQLI_PROBES.length} Probe-Werten getestet. ${findings.length} potenzielle Schwachstellen gefunden.`,
      findingsCount: findings.length,
      durationMs: Date.now() - start,
    },
  }
}

// ---------------- Test 4: Reflected XSS ----------------

export async function testXss(targetUrl: string, baselineBody?: string): Promise<{ findings: Finding[]; summary: TestSummary }> {
  const start = Date.now()
  const findings: Finding[] = []
  try {
    const u = new URL(targetUrl)
    const params = Array.from(u.searchParams.keys())
    if (params.length === 0) {
      return {
        findings,
        summary: {
          name: 'XSS-Erkennung (Reflected)',
          status: 'partial',
          description: 'Keine URL-Parameter zum Testen vorhanden. Für eine umfassende Prüfung dynamische Endpunkte mit Parametern angeben.',
          findingsCount: 0,
          durationMs: Date.now() - start,
        },
      }
    }

    const marker = `xssprobe${Math.random().toString(36).slice(2, 8)}`
    const probes = [
      `${marker}<svg/onload=1>`,
      `"><${marker}>`,
      `${marker}'"<>`,
    ]

    for (const param of params) {
      let reportedForParam = false
      for (const probe of probes) {
        if (reportedForParam) break
        const probedUrl = new URL(targetUrl)
        probedUrl.searchParams.set(param, probe)
        let body = ''
        try {
          const res = await fetchWithTimeout(probedUrl.toString(), { method: 'GET' }, 6000)
          body = await safeText(res, 200_000)
        } catch {
          continue
        }
        // Reflektion ohne sichtbares Encoding
        const reflectedRaw = body.includes(probe)
        const reflectedMarker = body.includes(marker)
        if (reflectedRaw) {
          findings.push({
            id: makeId('xss'),
            title: `Reflektiertes XSS möglich im Parameter "${param}"`,
            severity: 'HOCH',
            owaspCategory: 'A03:2021 – Injection',
            affectedUrl: probedUrl.toString(),
            affectedParameter: param,
            description: 'Eine harmlose Test-Zeichenkette mit HTML-Sonderzeichen wurde unverändert (ohne Encoding) in der Antwort reflektiert. Damit ist Cross-Site-Scripting wahrscheinlich.',
            proofOfConcept: `Eingabe "${probe}" wurde 1:1 in der HTML-Antwort wiedergegeben. Theoretisch könnte ein Angreifer JavaScript-Code einschleusen, der im Kontext anderer Besucher ausgeführt wird (kein realer Exploit ausgeführt).`,
            remediation: 'Validiere Eingaben streng und kontextabhängig encodieren (HTML-Escape, Attribut-Escape, JS-Escape). Setze zusätzlich eine restriktive CSP.',
            remediationCode: "// Beispiel: HTML-Escape\nfunction escapeHtml(s) {\n  return String(s)\n    .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')\n    .replace(/\"/g,'&quot;').replace(/'/g,'&#39;');\n}",
            evidence: 'Probe-String wurde unverändert reflektiert.',
          })
          reportedForParam = true
        } else if (reflectedMarker && baselineBody !== undefined && !baselineBody.includes(marker)) {
          findings.push({
            id: makeId('xss'),
            title: `Parameter "${param}" wird in der Antwort reflektiert`,
            severity: 'NIEDRIG',
            owaspCategory: 'A03:2021 – Injection',
            affectedUrl: probedUrl.toString(),
            affectedParameter: param,
            description: 'Der Inhalt eines URL-Parameters taucht in der HTML-Antwort auf. Ohne strikte Output-Encoding kann das ein Vorbote für XSS sein.',
            proofOfConcept: `Marker "${marker}" tauchte in der Antwort auf, Sonderzeichen wurden jedoch encodiert. Eine erweiterte Prüfung mit komplexeren Payloads wird empfohlen.`,
            remediation: 'Stelle sicher, dass jeglicher in HTML eingebettete Benutzer-Input kontextkorrekt encodiert wird, und ergänze eine CSP.',
            remediationCode: "// React/Next.js encodieren standardmäßig.\n// Vermeide dangerouslySetInnerHTML mit ungeprüftem Input.",
            evidence: 'Marker reflektiert, Encoding aktiv.',
          })
          reportedForParam = true
        }
      }
    }
  } catch (err: any) {
    return {
      findings,
      summary: {
        name: 'XSS-Erkennung (Reflected)',
        status: 'error',
        description: `Fehler: ${err?.message ?? 'unbekannt'}`,
        findingsCount: 0,
        durationMs: Date.now() - start,
      },
    }
  }
  return {
    findings,
    summary: {
      name: 'XSS-Erkennung (Reflected)',
      status: 'completed',
      description: `URL-Parameter mit benignen XSS-Markern getestet. ${findings.length} Auffälligkeiten gefunden.`,
      findingsCount: findings.length,
      durationMs: Date.now() - start,
    },
  }
}

// ---------------- Test 5: Broken Authentication / Session ----------------

export async function testBrokenAuth(targetUrl: string, response?: Response, bodyText?: string): Promise<{ findings: Finding[]; summary: TestSummary }> {
  const start = Date.now()
  const findings: Finding[] = []
  try {
    let res = response
    if (!res) {
      res = await fetchWithTimeout(targetUrl, { method: 'GET' })
    }
    const setCookies = res.headers.get('set-cookie') ?? ''
    if (setCookies) {
      const cookieParts = setCookies.split(/,(?=[^;]*=)/g)
      for (const c of cookieParts) {
        const cookieName = (c.split('=')[0] ?? '').trim()
        const lower = c.toLowerCase()
        const looksSession = /(session|sid|sess|jsessionid|phpsessid|asp\.net_sessionid|connect\.sid|auth|token)/i.test(cookieName)
        const isHttps = new URL(targetUrl).protocol === 'https:'
        const missing: string[] = []
        if (!/;\s*httponly/i.test(lower)) missing.push('HttpOnly')
        if (isHttps && !/;\s*secure/i.test(lower)) missing.push('Secure')
        if (!/;\s*samesite=/i.test(lower)) missing.push('SameSite')
        if (missing.length > 0) {
          findings.push({
            id: makeId('auth'),
            title: `Cookie "${cookieName}" ohne Schutz-Flags${looksSession ? ' (Session-Cookie)' : ''}`,
            severity: looksSession ? 'HOCH' : 'MITTEL',
            owaspCategory: 'A07:2021 – Identification and Authentication Failures',
            affectedUrl: targetUrl,
            affectedParameter: cookieName,
            description: `Das Cookie "${cookieName}" wurde ohne folgende empfohlene Flags gesetzt: ${missing.join(', ')}. Damit kann es potenziell per JavaScript ausgelesen, über HTTP versendet oder in CSRF-Angriffen mitgeschickt werden.`,
            proofOfConcept: `Set-Cookie-Header: ${c.trim()}`,
            remediation: 'Setze Cookies, insbesondere Session-Cookies, immer mit HttpOnly, Secure und SameSite=Lax oder Strict.',
            remediationCode: 'Set-Cookie: sessionId=...; HttpOnly; Secure; SameSite=Strict; Path=/',
            evidence: c.trim(),
          })
        }
      }
    }

    // WWW-Authenticate via Basic Auth über HTTP
    const wwwAuth = res.headers.get('www-authenticate') ?? ''
    if (/basic/i.test(wwwAuth) && new URL(targetUrl).protocol !== 'https:') {
      findings.push({
        id: makeId('auth'),
        title: 'HTTP Basic Auth über unverschlüsselten Kanal',
        severity: 'KRITISCH',
        owaspCategory: 'A07:2021 – Identification and Authentication Failures',
        affectedUrl: targetUrl,
        affectedParameter: null,
        description: 'Der Server verlangt HTTP Basic Authentication über eine unverschlüsselte HTTP-Verbindung. Anmeldedaten werden Base64-kodiert übertragen und können trivial abgefangen werden.',
        proofOfConcept: `WWW-Authenticate: ${wwwAuth}`,
        remediation: 'Verwende ausschließlich TLS und ersetze Basic Auth durch ein modernes Verfahren (OAuth2, OpenID Connect, Session-Cookies mit HttpOnly/Secure).',
        remediationCode: '# Mindestens TLS erzwingen; besser: starkes SSO-Verfahren einsetzen.',
        evidence: wwwAuth,
      })
    }

    // Heuristik: typische Login-Formulare ohne CSRF
    const body = bodyText ?? ''
    const hasLoginForm = /<form[^>]*>[\s\S]*?type=["']password["'][\s\S]*?<\/form>/i.test(body)
    if (hasLoginForm) {
      const hasCsrfHidden = /<input[^>]*type=["']hidden["'][^>]*name=["'](_csrf|csrf_token|csrfmiddlewaretoken|authenticity_token|__requestverificationtoken)["']/i.test(body)
      if (!hasCsrfHidden) {
        findings.push({
          id: makeId('auth'),
          title: 'Login-Formular ohne erkennbares CSRF-Token',
          severity: 'MITTEL',
          owaspCategory: 'A07:2021 – Identification and Authentication Failures',
          affectedUrl: targetUrl,
          affectedParameter: null,
          description: 'Auf der Seite wurde ein Login-Formular gefunden, ohne dass ein typisches CSRF-Token-Feld erkennbar ist. Damit kann das Formular Ziel von CSRF-Angriffen sein.',
          proofOfConcept: 'Im HTML-Quelltext ist ein <form> mit Passwort-Feld vorhanden, aber kein verstecktes CSRF-Token-Feld (_csrf, csrf_token, csrfmiddlewaretoken, ...).',
          remediation: 'Implementiere ein synchronisiertes CSRF-Token (z. B. mit dem Double-Submit-Pattern) oder nutze SameSite=Strict für Auth-Cookies.',
          remediationCode: '<input type="hidden" name="_csrf" value="{{csrfToken}}">',
          evidence: 'Login-Formular vorhanden, kein CSRF-Token-Feld erkannt.',
        })
      }
      if (new URL(targetUrl).protocol !== 'https:') {
        findings.push({
          id: makeId('auth'),
          title: 'Login-Formular über HTTP',
          severity: 'KRITISCH',
          owaspCategory: 'A07:2021 – Identification and Authentication Failures',
          affectedUrl: targetUrl,
          affectedParameter: null,
          description: 'Ein Login-Formular wird über eine unverschlüsselte HTTP-Verbindung ausgeliefert. Anmeldedaten können von jedem Netzwerk-Mitschneider gelesen werden.',
          proofOfConcept: 'Die Seite enthält ein Passwort-Feld, wird aber nicht über HTTPS ausgeliefert.',
          remediation: 'Liefere alle Login-Seiten ausschließlich über HTTPS aus und ergänze HSTS.',
          remediationCode: 'Strict-Transport-Security: max-age=31536000; includeSubDomains',
          evidence: 'http:// + Passwort-Feld erkannt.',
        })
      }
    }
  } catch (err: any) {
    return {
      findings,
      summary: {
        name: 'Broken Authentication',
        status: 'error',
        description: `Fehler: ${err?.message ?? 'unbekannt'}`,
        findingsCount: 0,
        durationMs: Date.now() - start,
      },
    }
  }
  return {
    findings,
    summary: {
      name: 'Broken Authentication',
      status: 'completed',
      description: `Cookie-Flags, WWW-Authenticate und Login-Formulare analysiert. ${findings.length} Auffälligkeiten gefunden.`,
      findingsCount: findings.length,
      durationMs: Date.now() - start,
    },
  }
}

// ---------------- Aggregation ----------------

export function computeScore(findings: Finding[]): { totalScore: number; severityCounts: Record<Severity, number> } {
  const severityCounts: Record<Severity, number> = {
    KRITISCH: 0, HOCH: 0, MITTEL: 0, NIEDRIG: 0, INFO: 0,
  }
  let penalty = 0
  for (const f of findings) {
    severityCounts[f.severity] = (severityCounts[f.severity] ?? 0) + 1
    penalty += SEVERITY_WEIGHT[f.severity] ?? 0
  }
  const totalScore = Math.max(0, 100 - penalty)
  return { totalScore, severityCounts }
}

export async function runFullScan(rawUrl: string): Promise<ScanResultData> {
  const start = Date.now()
  const url = normalizeUrl(rawUrl)
  const findings: Finding[] = []
  const summaries: TestSummary[] = []

  // 1. Headers (auch Baseline-Body)
  const headerResult = await testSecurityHeaders(url)
  findings.push(...headerResult.findings)
  summaries.push(headerResult.summary)

  // 2. SSL/TLS
  const tlsResult = await testSslTls(url)
  findings.push(...tlsResult.findings)
  summaries.push(tlsResult.summary)

  // 3. SQL Injection
  const sqliResult = await testSqlInjection(url, headerResult.bodyText)
  findings.push(...sqliResult.findings)
  summaries.push(sqliResult.summary)

  // 4. XSS
  const xssResult = await testXss(url, headerResult.bodyText)
  findings.push(...xssResult.findings)
  summaries.push(xssResult.summary)

  // 5. Broken Auth
  const authResult = await testBrokenAuth(url, headerResult.response, headerResult.bodyText)
  findings.push(...authResult.findings)
  summaries.push(authResult.summary)

  // 6. CSRF
  const csrfResult = await testCsrf(url, headerResult.bodyText)
  findings.push(...csrfResult.findings)
  summaries.push(csrfResult.summary)

  // 7. Directory Traversal
  const travResult = await testDirectoryTraversal(url, headerResult.bodyText)
  findings.push(...travResult.findings)
  summaries.push(travResult.summary)

  // 8. Sensitive Data Exposure
  const sensResult = await testSensitiveData(url, headerResult.bodyText)
  findings.push(...sensResult.findings)
  summaries.push(sensResult.summary)

  // 9. Security Misconfiguration
  const miscResult = await testMisconfiguration(url, headerResult.bodyText)
  findings.push(...miscResult.findings)
  summaries.push(miscResult.summary)

  // 10. Information Disclosure
  const infoResult = await testInformationDisclosure(url)
  findings.push(...infoResult.findings)
  summaries.push(infoResult.summary)

  const { totalScore, severityCounts } = computeScore(findings)
  return {
    scanType: 'URL_SCAN',
    url,
    durationMs: Date.now() - start,
    totalScore,
    totalFindings: findings.length,
    severityCounts,
    findings,
    testSummary: summaries,
  }
}
