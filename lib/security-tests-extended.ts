import { Finding, TestSummary } from './types'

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

// ---------------- Test: CSRF-Token-Detection (erweitert) ----------------

export async function testCsrf(targetUrl: string, bodyText?: string): Promise<{ findings: Finding[]; summary: TestSummary }> {
  const start = Date.now()
  const findings: Finding[] = []
  try {
    const body = bodyText ?? await safeText(await fetchWithTimeout(targetUrl, { method: 'GET' }))
    // Suche alle <form>-Tags
    const formRegex = /<form\b[^>]*>([\s\S]*?)<\/form>/gi
    const matches: { tag: string; inner: string }[] = []
    let m: RegExpExecArray | null
    while ((m = formRegex.exec(body)) !== null) {
      matches.push({ tag: m[0] ?? '', inner: m[1] ?? '' })
    }
    if (matches.length === 0) {
      return {
        findings,
        summary: {
          name: 'CSRF-Token-Erkennung',
          status: 'partial',
          description: 'Keine HTML-Forms auf der Seite gefunden.',
          findingsCount: 0,
          durationMs: Date.now() - start,
        },
      }
    }
    const csrfFieldNames = /(?:_csrf|csrf_token|csrfmiddlewaretoken|authenticity_token|__requestverificationtoken|csrf|xsrf)/i
    const stateChangingMethod = /method\s*=\s*["']?(?:post|put|delete|patch)["']?/i
    let analysed = 0
    let withCsrf = 0
    for (const f of matches) {
      // Standard ist GET in HTML-Forms; nur state-changing Methoden sind CSRF-relevant
      if (!stateChangingMethod.test(f.tag)) continue
      analysed++
      const hasCsrf = csrfFieldNames.test(f.inner) || /name=["']?_token["']?/i.test(f.inner)
      if (hasCsrf) {
        withCsrf++
        continue
      }
      findings.push({
        id: makeId('csrf'),
        title: 'POST/PUT-Formular ohne erkennbares CSRF-Token',
        severity: 'MITTEL',
        owaspCategory: 'A01:2021 – Broken Access Control',
        affectedUrl: targetUrl,
        affectedParameter: null,
        description: 'Ein Formular mit zustandsändernder HTTP-Methode (POST/PUT/DELETE/PATCH) enthält kein versteckes CSRF-Token-Feld. Damit kann ein Angreifer per CSRF Aktionen im Namen eingeloggter Nutzer auslösen.',
        proofOfConcept: 'Im HTML wurde ein <form method="POST"> ohne ein CSRF-Token-Feld (z. B. _csrf, csrfmiddlewaretoken, authenticity_token) gefunden.',
        remediation: 'Implementiere ein synchronisiertes oder Double-Submit-CSRF-Token. Setze zusätzlich SameSite=Strict bzw. SameSite=Lax für Auth-Cookies.',
        remediationCode: '<input type="hidden" name="_csrf" value="{{csrfToken}}">',
        evidence: f.tag.slice(0, 240),
      })
    }
    return {
      findings,
      summary: {
        name: 'CSRF-Token-Erkennung',
        status: 'completed',
        description: `${matches.length} Formular(e) gefunden, davon ${analysed} state-changing. ${withCsrf} mit CSRF-Token, ${findings.length} Auffälligkeiten.`,
        findingsCount: findings.length,
        durationMs: Date.now() - start,
      },
    }
  } catch (err: any) {
    return {
      findings,
      summary: {
        name: 'CSRF-Token-Erkennung',
        status: 'error',
        description: `Fehler: ${err?.message ?? 'unbekannt'}`,
        findingsCount: 0,
        durationMs: Date.now() - start,
      },
    }
  }
}

// ---------------- Test: Directory Traversal (passiv) ----------------

const TRAVERSAL_PROBES = ['../../../../../../etc/passwd', '..\\..\\..\\..\\..\\..\\windows\\win.ini', '%2e%2e/%2e%2e/etc/passwd']
const TRAVERSAL_INDICATORS = [
  /root:[xX*]:0:0:/,
  /\[fonts\][\s\S]*?\[extensions\]/i,
  /\[mail\][\s\S]*?\[extensions\]/i,
  /daemon:.*:\/usr\/sbin/,
]

export async function testDirectoryTraversal(targetUrl: string, baselineBody?: string): Promise<{ findings: Finding[]; summary: TestSummary }> {
  const start = Date.now()
  const findings: Finding[] = []
  try {
    const u = new URL(targetUrl)
    const params = Array.from(u.searchParams.keys())
    if (params.length === 0) {
      return {
        findings,
        summary: {
          name: 'Directory Traversal',
          status: 'partial',
          description: 'Keine URL-Parameter zum Testen vorhanden.',
          findingsCount: 0,
          durationMs: Date.now() - start,
        },
      }
    }
    const seen = new Set<string>()
    for (const param of params) {
      // Heuristik: nur Parameter, die wie Datei-/Pfadnamen aussehen, intensiv testen
      const looksLikePath = /(file|path|page|template|view|inc|name|doc|image)/i.test(param)
      const probesToUse = looksLikePath ? TRAVERSAL_PROBES : TRAVERSAL_PROBES.slice(0, 1)
      for (const probe of probesToUse) {
        const probedUrl = new URL(targetUrl)
        probedUrl.searchParams.set(param, probe)
        let body = ''
        try {
          const res = await fetchWithTimeout(probedUrl.toString(), { method: 'GET' }, 6000)
          body = await safeText(res, 100_000)
        } catch {
          continue
        }
        for (const ind of TRAVERSAL_INDICATORS) {
          if (ind.test(body) && !(baselineBody && ind.test(baselineBody))) {
            const key = `${param}::${ind.source}`
            if (seen.has(key)) continue
            seen.add(key)
            findings.push({
              id: makeId('trav'),
              title: `Directory Traversal möglich im Parameter "${param}"`,
              severity: 'KRITISCH',
              owaspCategory: 'A01:2021 – Broken Access Control',
              affectedUrl: probedUrl.toString(),
              affectedParameter: param,
              description: 'Eine manipulierte Eingabe mit ../-Sequenzen führte zu einer Antwort, die Inhalte einer Systemdatei (z. B. /etc/passwd oder win.ini) zu enthalten scheint. Damit ist Directory Traversal hochwahrscheinlich.',
              proofOfConcept: `Anfrage: GET ${probedUrl.toString()}\nDie Antwort enthält charakteristische Inhalte einer Systemdatei. Theoretisch lassen sich beliebige les-/lesbare Dateien des Hosts auslesen.`,
              remediation: 'Validiere Pfade gegen ein Basis-Verzeichnis (path.resolve / realpath) und nutze eine Allow-List erlaubter Dateinamen.',
              remediationCode: "const base = path.resolve('./public');\nconst target = path.resolve(base, req.query.file);\nif (!target.startsWith(base + path.sep)) return res.status(403).end();",
              evidence: 'Indikator: ' + ind.source,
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
        name: 'Directory Traversal',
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
      name: 'Directory Traversal',
      status: 'completed',
      description: `URL-Parameter mit Pfad-Traversal-Mustern geprüft. ${findings.length} Auffälligkeiten gefunden.`,
      findingsCount: findings.length,
      durationMs: Date.now() - start,
    },
  }
}

// ---------------- Test: Sensitive Data Exposure ----------------

const SENSITIVE_PATTERNS: { name: string; pattern: RegExp; severity: 'KRITISCH' | 'HOCH' | 'MITTEL' | 'NIEDRIG' | 'INFO' }[] = [
  { name: 'AWS Access Key in Response', pattern: /AKIA[0-9A-Z]{16}/, severity: 'KRITISCH' },
  { name: 'PEM Private Key in Response', pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/, severity: 'KRITISCH' },
  { name: 'JWT-Token im Body', pattern: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, severity: 'HOCH' },
  { name: 'Kreditkarten-Nummer-Muster (Visa/Master)', pattern: /\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14})\b/, severity: 'HOCH' },
  { name: 'IBAN-Muster', pattern: /\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b/, severity: 'MITTEL' },
  { name: 'E-Mail-Adresse(n) im Body', pattern: /\b[\w.+-]+@[\w-]+\.[\w.-]+\b/, severity: 'NIEDRIG' },
  { name: 'Stack-Trace im Response', pattern: /(?:Traceback \(most recent call last\)|at\s+[A-Za-z0-9_$.]+\s*\(.*?:\d+:\d+\)|Exception in thread "main")/i, severity: 'MITTEL' },
]

export async function testSensitiveData(targetUrl: string, bodyText?: string): Promise<{ findings: Finding[]; summary: TestSummary }> {
  const start = Date.now()
  const findings: Finding[] = []
  try {
    const body = bodyText ?? await safeText(await fetchWithTimeout(targetUrl, { method: 'GET' }))
    for (const sp of SENSITIVE_PATTERNS) {
      const matches = body.match(sp.pattern)
      if (!matches) continue
      // E-Mails: nur ungewöhnliche Häufung melden, sonst INFO-Ebene
      if (sp.name.startsWith('E-Mail-Adresse')) {
        const all = body.match(/\b[\w.+-]+@[\w-]+\.[\w.-]+\b/g) ?? []
        if (all.length < 3) continue
        findings.push({
          id: makeId('sens'),
          title: `${all.length} E-Mail-Adressen im HTML-Response`,
          severity: 'NIEDRIG',
          owaspCategory: 'A02:2021 – Cryptographic Failures',
          affectedUrl: targetUrl,
          affectedParameter: null,
          description: 'Auf der Seite sind mehrere E-Mail-Adressen im Klartext sichtbar. Das begünstigt automatisierte Spam- und Phishing-Angriffe.',
          proofOfConcept: `Die Antwort enthält ${all.length} E-Mail-Adressen, davon u. a. ${all.slice(0, 3).join(', ')}.`,
          remediation: 'Wenn möglich, E-Mail-Adressen über Kontaktformulare anbieten oder mit JS-Obfuskierung darstellen.',
          remediationCode: '// React-Beispiel\n<a href="mailto:info@example.com">{obfuscate("info@example.com")}</a>',
          evidence: all.slice(0, 3).join(', '),
        })
        continue
      }
      const example = String(matches[0] ?? '').slice(0, 80)
      findings.push({
        id: makeId('sens'),
        title: `Sensible Daten gefunden: ${sp.name}`,
        severity: sp.severity,
        owaspCategory: sp.name.includes('Stack-Trace') ? 'A05:2021 – Security Misconfiguration' : 'A02:2021 – Cryptographic Failures',
        affectedUrl: targetUrl,
        affectedParameter: null,
        description: `Die HTTP-Antwort enthält ein Muster, das auf ${sp.name} hindeutet.`,
        proofOfConcept: `Erkanntes Muster: ${example}${matches[0] && matches[0].length > 80 ? '…' : ''} – das Auftauchen solcher Daten im Klartext-Response ist potenziell gefährlich.`,
        remediation: 'Stelle sicher, dass keine Secrets, Tokens, Stack-Traces oder personenbezogenen Daten im Klartext ausgeliefert werden. Konfiguriere Production-Logging, sodass interne Fehler keine Details an Clients leaken.',
        remediationCode: '// Production-Error-Handler\napp.use((err, req, res, next) => {\n  console.error(err);\n  res.status(500).send("Internal Server Error");\n});',
        evidence: example,
      })
    }
  } catch (err: any) {
    return {
      findings,
      summary: {
        name: 'Sensitive Data Exposure',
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
      name: 'Sensitive Data Exposure',
      status: 'completed',
      description: `${SENSITIVE_PATTERNS.length} Muster im Body geprüft. ${findings.length} Auffälligkeiten gefunden.`,
      findingsCount: findings.length,
      durationMs: Date.now() - start,
    },
  }
}

// ---------------- Test: Security Misconfiguration ----------------

const MISCONFIG_PATTERNS: { name: string; pattern: RegExp; severity: 'KRITISCH' | 'HOCH' | 'MITTEL' | 'NIEDRIG' | 'INFO'; description: string }[] = [
  { name: 'PHP Notice/Warning', pattern: /(?:PHP (?:Notice|Warning|Fatal error|Parse error)|Stack trace:)/i, severity: 'MITTEL', description: 'Detaillierte PHP-Fehlermeldungen werden an Clients ausgeliefert.' },
  { name: 'Django Debug Page', pattern: /You're seeing this error because you have <code>DEBUG = True<\/code>|DjangoUnicodeDecodeError|DEBUG = True/, severity: 'HOCH', description: 'Django-Debug-Modus liefert sensible Innenansicht der Anwendung.' },
  { name: 'Flask Debugger Active', pattern: /Werkzeug Debugger|werkzeug\.debug\.tbtools/i, severity: 'KRITISCH', description: 'Werkzeug-Debugger ist aktiv und erlaubt potentielle Code-Execution.' },
  { name: 'ASP.NET Yellow Screen of Death', pattern: /Server Error in '\/' Application|Runtime Error: <\/strong>|ASP\.NET (?:Trace|Debug)/i, severity: 'MITTEL', description: 'ASP.NET-Fehlerseite mit Stacktrace ist sichtbar.' },
  { name: 'Apache/IIS Default-Page', pattern: /<title>(?:Apache2 (?:Ubuntu|Debian) Default Page|Welcome to nginx!|IIS Windows Server)<\/title>/i, severity: 'NIEDRIG', description: 'Standardseite eines Webservers wird ausgeliefert – deutet auf eine ungenutzte/ungehärtete Installation hin.' },
  { name: 'Directory Listing', pattern: /<title>Index of \//i, severity: 'MITTEL', description: 'Verzeichnislisting ist aktiviert, Dateiinhalte werden offengelegt.' },
  { name: 'phpinfo()-Seite', pattern: /<title>phpinfo\(\)<\/title>|PHP Version =&gt;/i, severity: 'HOCH', description: 'phpinfo() ist öffentlich erreichbar und legt Konfiguration & Pfade offen.' },
]

export async function testMisconfiguration(targetUrl: string, bodyText?: string): Promise<{ findings: Finding[]; summary: TestSummary }> {
  const start = Date.now()
  const findings: Finding[] = []
  try {
    const body = bodyText ?? await safeText(await fetchWithTimeout(targetUrl, { method: 'GET' }))
    for (const m of MISCONFIG_PATTERNS) {
      if (!m.pattern.test(body)) continue
      findings.push({
        id: makeId('misc'),
        title: `Security Misconfiguration: ${m.name}`,
        severity: m.severity,
        owaspCategory: 'A05:2021 – Security Misconfiguration',
        affectedUrl: targetUrl,
        affectedParameter: null,
        description: m.description,
        proofOfConcept: `Die Antwort enthält das Muster "${m.name}". Damit liefert der Server interne/Default-Inhalte aus.`,
        remediation: 'Aktiviere generische Fehlerseiten in Produktion. Entferne Debug-Schalter und Default-Pages aus dem produktiven Deployment.',
        remediationCode: '# z. B. Django\nDEBUG = False\nALLOWED_HOSTS = ["example.com"]',
        evidence: m.name,
      })
    }
  } catch (err: any) {
    return {
      findings,
      summary: {
        name: 'Security Misconfiguration',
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
      name: 'Security Misconfiguration',
      status: 'completed',
      description: `${MISCONFIG_PATTERNS.length} Muster im Body geprüft. ${findings.length} Auffälligkeiten gefunden.`,
      findingsCount: findings.length,
      durationMs: Date.now() - start,
    },
  }
}

// ---------------- Test: Information Disclosure ----------------

interface ExposedPath {
  path: string
  severity: 'KRITISCH' | 'HOCH' | 'MITTEL' | 'NIEDRIG' | 'INFO'
  title: string
  description: string
  remediation: string
  match?: RegExp
}

const INFO_PATHS: ExposedPath[] = [
  {
    path: '/.git/config',
    severity: 'KRITISCH',
    title: '.git-Verzeichnis öffentlich erreichbar',
    description: 'Das interne .git-Verzeichnis ist erreichbar. Damit kann der gesamte Quelltext (inkl. Historie und ggf. Secrets) heruntergeladen werden.',
    remediation: 'Verbiete den Zugriff auf .git/, .svn/ und ähnliche Versionierungs-Verzeichnisse im Webserver.',
    match: /\[core\]|\[remote\b/,
  },
  {
    path: '/.env',
    severity: 'KRITISCH',
    title: '.env-Datei öffentlich erreichbar',
    description: 'Eine .env-Datei ist abrufbar und gibt typischerweise Secrets, API-Keys und Datenbank-Zugangsdaten preis.',
    remediation: 'Verschiebe die .env-Datei aus dem Web-Root und verbiete den Zugriff per Webserver-Regel.',
    match: /^[A-Z][A-Z0-9_]+=.+$/m,
  },
  {
    path: '/phpinfo.php',
    severity: 'HOCH',
    title: 'phpinfo.php verfügbar',
    description: 'Eine phpinfo()-Seite ist öffentlich erreichbar und legt detaillierte PHP-Konfiguration offen.',
    remediation: 'Entferne Diagnose-Skripte (phpinfo, info.php) aus produktiven Deployments.',
    match: /<title>phpinfo\(\)<\/title>|PHP Version =&gt;/i,
  },
  {
    path: '/server-status',
    severity: 'HOCH',
    title: 'Apache mod_status erreichbar',
    description: 'Die Apache-Statusseite verrät laufende Requests, Performance- und IP-Daten.',
    remediation: 'Schränke mod_status auf Localhost oder authentifizierte Admin-Bereiche ein.',
    match: /Apache Server Status/i,
  },
  {
    path: '/.DS_Store',
    severity: 'NIEDRIG',
    title: '.DS_Store-Datei vorhanden',
    description: '.DS_Store kann interne Verzeichnisstrukturen (Dateinamen) preisgeben.',
    remediation: 'Füge .DS_Store zu .gitignore und Webserver-Filtern hinzu.',
  },
  {
    path: '/robots.txt',
    severity: 'INFO',
    title: 'robots.txt vorhanden',
    description: 'robots.txt ist erreichbar. Manche Disallow-Einträge legen versehentlich interne Pfade offen.',
    remediation: 'Überprüfe robots.txt regelmäßig und vermeide "Disallow: /admin"-Hints, die Angreifer auf interessante Endpunkte lenken.',
  },
]

export async function testInformationDisclosure(targetUrl: string): Promise<{ findings: Finding[]; summary: TestSummary }> {
  const start = Date.now()
  const findings: Finding[] = []
  let attempted = 0
  try {
    const u = new URL(targetUrl)
    const base = `${u.protocol}//${u.host}`
    for (const cfg of INFO_PATHS) {
      attempted++
      const target = base + cfg.path
      try {
        const r = await fetchWithTimeout(target, { method: 'GET' }, 5000)
        if (r.status >= 200 && r.status < 300) {
          let bodyHit = true
          if (cfg.match) {
            const text = await safeText(r, 80_000)
            bodyHit = cfg.match.test(text)
          }
          if (bodyHit) {
            findings.push({
              id: makeId('info'),
              title: cfg.title,
              severity: cfg.severity,
              owaspCategory: 'A05:2021 – Security Misconfiguration',
              affectedUrl: target,
              affectedParameter: null,
              description: cfg.description,
              proofOfConcept: `GET ${target} antwortete mit Status ${r.status} und einem Inhalt, der den erwarteten Charakteristika der Datei entspricht.`,
              remediation: cfg.remediation,
              remediationCode: '# nginx\nlocation ~ /\\.(?:git|env|svn|hg) { deny all; return 404; }',
              evidence: `HTTP ${r.status} für ${cfg.path}`,
            })
          }
        }
      } catch {
        // nächste
      }
    }
  } catch (err: any) {
    return {
      findings,
      summary: {
        name: 'Information Disclosure',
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
      name: 'Information Disclosure',
      status: 'completed',
      description: `${attempted} bekannte Pfade geprüft. ${findings.length} Auffälligkeiten gefunden.`,
      findingsCount: findings.length,
      durationMs: Date.now() - start,
    },
  }
}
