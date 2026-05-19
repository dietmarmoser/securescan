import { AuthSections } from '@/components/auth-sections'
import Link from 'next/link'
import {
  Shield,
  FileSearch,
  ScanLine,
  History,
  Lock,
  KeyRound,
  ShieldAlert,
  FileText,
  FileCode,
  Bug,
  EyeOff,
  AlertTriangle,
  FileWarning,
  Network,
  ServerCrash,
  Globe,
  Zap,
  BadgeCheck,
  BarChart3,
  Users,
  Gift,
  Clock,
} from 'lucide-react'

const URL_FEATURES = [
  { icon: ScanLine, title: 'SQL-Injection-Erkennung', desc: 'Probes gegen URL-Parameter mit Erkennung typischer DB-Fehlermuster (MySQL, PostgreSQL, MSSQL, SQLite, Oracle).' },
  { icon: FileSearch, title: 'XSS Detection', desc: 'Reflektierte Marker-Payloads erkennen unencodierte Eingaben in HTML-Antworten.' },
  { icon: KeyRound, title: 'Broken Authentication', desc: 'Cookie-Flags (HttpOnly, Secure, SameSite), CSRF-Token-Heuristik und unsichere Auth-Schemata.' },
  { icon: ShieldAlert, title: 'Security Headers', desc: 'CSP, HSTS, X-Frame-Options, X-Content-Type-Options, Referrer- und Permissions-Policy.' },
  { icon: Lock, title: 'SSL/TLS-Konfiguration', desc: 'HTTPS-Erzwingung, Redirect-Verhalten und Validierung des Server-Zertifikats.' },
  { icon: Shield, title: 'CSRF-Pruefung', desc: 'State-changing Endpunkte ohne CSRF-Token, fehlende SameSite-Attribute und Origin-/Referer-Pruefung.' },
  { icon: FileWarning, title: 'Path Traversal & LFI', desc: 'Pruefung auf Directory-Traversal-Muster und versehentlich freigelegte Server-Pfade.' },
  { icon: EyeOff, title: 'Sensitive Data Exposure', desc: 'Identifiziert offen uebertragene Tokens, Schluessel oder personenbezogene Daten in Antworten.' },
  { icon: AlertTriangle, title: 'Security Misconfiguration', desc: 'Stack-Traces, Debug-Endpunkte, Default-Pages und freigelegte Admin-Routen.' },
  { icon: Bug, title: 'Information Disclosure', desc: 'Versionsangaben, Server-Banner, sensible Kommentare und ungewollte Metadaten.' },
]

const CODE_FEATURES = [
  { icon: KeyRound, title: 'Hardcodierte Secrets', desc: 'Erkennt AWS-Keys, private RSA/PEM-Keys, JWT-Secrets und API-Tokens im Quellcode.' },
  { icon: ScanLine, title: 'SQL-Injection-Muster', desc: 'String-Konkatenation in SQL-Queries fuer Node.js, Python und PHP.' },
  { icon: Bug, title: 'Eval/Exec & Code-Execution', desc: 'eval(), exec(), child_process, shell=True – typische Code-Execution-Risiken.' },
  { icon: FileWarning, title: 'Path Traversal', desc: 'Datei-Operationen mit unvalidierten User-Inputs und gefaehrliche Deserialisierung.' },
  { icon: Lock, title: 'Schwache Crypto', desc: 'MD5, SHA-1, DES, RC4 sowie unsichere Zufallsgeneratoren fuer sicherheitsrelevante Zwecke.' },
  { icon: FileText, title: 'PDF & HTML Reports', desc: 'Audit-Reports als HTML oder PDF – inklusive Datei-Pfaden, Zeilen und Code-Snippets.' },
]

const API_FEATURES = [
  { icon: KeyRound, title: 'Auth-Bypass', desc: 'Probes ohne Token sowie mit ungueltigem Token erkennen unzureichend geschuetzte Endpoints.' },
  { icon: Globe, title: 'CORS-Analyse', desc: 'Wildcard-Origin, Origin-Reflection und Wildcard + Credentials werden gezielt geprueft.' },
  { icon: ServerCrash, title: 'HTTP-Methoden', desc: 'TRACE, CONNECT und unsichere Allow-Header werden auf jeden Endpoint angewendet.' },
  { icon: EyeOff, title: 'Sensitive Data in Responses', desc: 'JWTs, AWS-Keys, bcrypt-Hashes und Passwort-Felder in API-Antworten werden erkannt.' },
  { icon: AlertTriangle, title: 'Verbose-Errors & Header', desc: 'Stack-Traces, fehlende Security-Header sowie Server-/X-Powered-By-Disclosure.' },
  { icon: Network, title: 'OpenAPI-Import', desc: 'Spec via URL oder JSON einfuegen – bis zu 25 Endpoints automatisch ableiten und scannen.' },
]

const EXAMPLE_FINDINGS = [
  { severity: 'HOCH', title: 'Fehlender Content-Security-Policy Header', owasp: 'Security Misconfiguration', color: 'text-orange-400 bg-orange-500/10 border-orange-500/30' },
  { severity: 'MITTEL', title: 'HTTP Strict-Transport-Security fehlt', owasp: 'SSL/TLS', color: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/30' },
  { severity: 'NIEDRIG', title: 'X-Powered-By Header exponiert Server-Version', owasp: 'Information Disclosure', color: 'text-green-400 bg-green-500/10 border-green-500/30' },
  { severity: 'INFO', title: 'Referrer-Policy auf "no-referrer-when-downgrade"', owasp: 'Security Headers', color: 'text-blue-400 bg-blue-500/10 border-blue-500/30' },
]

export default function HomePage() {
  return (
    <div className="mx-auto w-full max-w-[1200px] px-4 sm:px-6">
      {/* Hero */}
      <section className="relative overflow-hidden pt-12 pb-16">
        <div className="absolute inset-0 grid-bg opacity-[0.18] pointer-events-none" aria-hidden />
        <div className="relative z-10 grid grid-cols-1 lg:grid-cols-5 gap-10 items-start">
          <div className="lg:col-span-3">
            <div className="inline-flex items-center gap-2 bg-primary/10 border border-primary/30 px-3 py-1 rounded-full text-xs uppercase tracking-wider text-primary terminal-text mb-5">
              <Shield className="w-3.5 h-3.5" />
              Authorisiertes Security-Audit-Tool
            </div>
            <h1 className="font-display text-3xl sm:text-4xl md:text-5xl font-semibold tracking-tight leading-[1.1]">
              Schwachstellen finden,{' '}
              <span className="text-primary">bevor</span>{' '}
              es Angreifer tun.
            </h1>
            <p className="mt-5 text-base text-muted-foreground max-w-xl leading-relaxed">
              SecureScan kombiniert dynamische OWASP-Top-10-Detection-Tests gegen autorisierte Webanwendungen mit
              statischer Quellcode-Analyse fuer Node.js, Python &amp; PHP und API-Endpoint-Scanning – inklusive PDF-Audit-Report.
            </p>
            <div className="mt-7 flex items-center gap-3 flex-wrap">
              <a
                href="#scanner"
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-md bg-primary text-primary-foreground font-medium text-sm hover:bg-primary/90 transition-colors"
              >
                <ScanLine className="w-4 h-4" /> Scan starten
              </a>
              <Link
                href="/historie"
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-md bg-secondary text-secondary-foreground font-medium text-sm hover:bg-accent transition-colors"
              >
                <History className="w-4 h-4" /> Historie ansehen
              </Link>
            </div>
          </div>

          <div className="lg:col-span-2">
            <div className="bg-card border border-border rounded-xl p-5 shadow-[0_8px_30px_-12px_rgba(0,0,0,0.5)]">
              <div className="flex items-center gap-2 text-xs text-muted-foreground terminal-text mb-3">
                <span className="w-2 h-2 rounded-full bg-red-500" />
                <span className="w-2 h-2 rounded-full bg-yellow-500" />
                <span className="w-2 h-2 rounded-full bg-green-500" />
                <span className="ml-2">securescan-cli</span>
              </div>
              <div className="font-mono text-xs space-y-1.5">
                <Line cmd="$ securescan --target https://example.com" />
                <Line>[+] HTTP-Verbindung etabliert</Line>
                <Line>[+] Security-Header analysieren …</Line>
                <Line>[+] SQL-Injection / XSS-Probes …</Line>
                <Line>[+] CSRF / Path-Traversal pruefen …</Line>
                <Line>[+] Sensitive Data &amp; Misconfig …</Line>
                <Line>[+] Information Disclosure …</Line>
                <Line className="text-primary">[✓] 10 Tests abgeschlossen</Line>
                <Line className="text-primary">[✓] Report bereit (HTML &amp; PDF)</Line>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Kostenlos & Highlights */}
      <section className="pb-14">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <HighlightCard
            Icon={Gift}
            title="100 % kostenlos"
            desc="Alle Scans, Reports und Funktionen sind vollstaendig kostenlos nutzbar – ohne versteckte Kosten oder Limits."
            accent
          />
          <HighlightCard
            Icon={Zap}
            title="3 Scan-Typen"
            desc="URL-Scan (10 OWASP-Tests), statische Code-Analyse und API-Endpoint-Scan – alles in einem Tool."
          />
          <HighlightCard
            Icon={BarChart3}
            title="Detaillierte Reports"
            desc="Schweregrad-Dashboard, PDF-Export, CSV-Historie und Diff-Vergleich zwischen zwei Scans."
          />
          <HighlightCard
            Icon={Users}
            title="Persoenliche Historie"
            desc="Jeder User hat seine eigene, geschuetzte Scan-Historie – andere Nutzer sehen deine Ergebnisse nicht."
          />
        </div>
      </section>

      {/* So funktioniert's */}
      <section className="pb-14">
        <div className="mb-6">
          <span className="text-xs uppercase tracking-[0.2em] text-primary terminal-text">// So funktioniert&apos;s</span>
          <h2 className="font-display text-2xl font-semibold tracking-tight mt-1">In 3 Schritten zum Audit-Report</h2>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          <StepCard step={1} title="Ziel eingeben" desc="URL eingeben, Code-Dateien hochladen oder API-Endpoints konfigurieren (manuell oder via OpenAPI-Spec)." />
          <StepCard step={2} title="Scan ausfuehren" desc="SecureScan fuehrt bis zu 10 Tests pro Ziel durch – passiv, ohne exploitative Payloads. Dauer: typisch 5–20 Sekunden." />
          <StepCard step={3} title="Report analysieren" desc="Interaktives Dashboard mit Score, Schweregrad-Verteilung und allen Befunden. Export als HTML oder PDF." />
        </div>
      </section>

      {/* Beispiel-Scan */}
      <section className="pb-14">
        <div className="mb-6">
          <span className="text-xs uppercase tracking-[0.2em] text-primary terminal-text">// Beispiel-Ergebnis</span>
          <h2 className="font-display text-2xl font-semibold tracking-tight mt-1">Was ein typischer Scan findet</h2>
          <p className="text-sm text-muted-foreground mt-2 max-w-2xl">
            Das folgende Beispiel zeigt typische Befunde eines URL-Scans gegen eine Standard-Webanwendung.
            Jeder Befund enthaelt Schweregrad, OWASP-Kategorie und konkrete Handlungsempfehlungen.
          </p>
        </div>
        <div className="bg-card border border-border rounded-xl overflow-hidden">
          {/* Example header */}
          <div className="border-b border-border px-5 py-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div>
              <div className="flex items-center gap-2">
                <Globe className="w-4 h-4 text-primary" />
                <span className="terminal-text text-sm font-semibold">https://shop.beispiel.de</span>
              </div>
              <div className="flex items-center gap-3 mt-1 text-xs text-muted-foreground">
                <span className="flex items-center gap-1"><Clock className="w-3 h-3" /> 12,4 s</span>
                <span>URL-Scan</span>
                <span>10 Tests</span>
              </div>
            </div>
            <div className="flex items-center gap-4">
              <div className="text-center">
                <div className="text-2xl font-bold font-display text-orange-400">68</div>
                <div className="text-[10px] uppercase tracking-wider text-muted-foreground">Score</div>
              </div>
              <div className="text-center">
                <div className="text-2xl font-bold font-display">4</div>
                <div className="text-[10px] uppercase tracking-wider text-muted-foreground">Befunde</div>
              </div>
            </div>
          </div>
          {/* Example findings */}
          <div className="divide-y divide-border">
            {EXAMPLE_FINDINGS.map((f) => (
              <div key={f.title} className="px-5 py-3 flex items-start gap-3">
                <span className={`shrink-0 mt-0.5 text-[10px] font-bold uppercase tracking-wider px-2 py-0.5 rounded border ${f.color}`}>
                  {f.severity}
                </span>
                <div className="min-w-0">
                  <div className="text-sm font-medium">{f.title}</div>
                  <div className="text-xs text-muted-foreground mt-0.5">OWASP: {f.owasp}</div>
                </div>
              </div>
            ))}
          </div>
          <div className="border-t border-border px-5 py-3 text-xs text-muted-foreground terminal-text flex items-center gap-2">
            <BadgeCheck className="w-3.5 h-3.5 text-primary" />
            Beispielhafte Darstellung – deine Ergebnisse koennen abweichen.
          </div>
        </div>
      </section>

      {/* Scanner + History (auth-gated) */}
      <AuthSections />

      {/* URL Features */}
      <section className="pb-14">
        <div className="mb-6">
          <span className="text-xs uppercase tracking-[0.2em] text-primary terminal-text">// URL-Scan</span>
          <h2 className="font-display text-2xl font-semibold tracking-tight mt-1">10 OWASP-Tests in einem Durchlauf</h2>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {URL_FEATURES.map(({ icon: Icon, title, desc }) => (
            <FeatureCard key={title} Icon={Icon} title={title} desc={desc} />
          ))}
        </div>
      </section>

      {/* Code Features */}
      <section className="pb-14">
        <div className="mb-6">
          <span className="text-xs uppercase tracking-[0.2em] text-primary terminal-text">// Code-Analyse</span>
          <h2 className="font-display text-2xl font-semibold tracking-tight mt-1">Statische Analyse fuer Source-Code</h2>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {CODE_FEATURES.map(({ icon: Icon, title, desc }) => (
            <FeatureCard key={title} Icon={Icon} title={title} desc={desc} />
          ))}
        </div>
      </section>

      {/* API Features */}
      <section className="pb-16">
        <div className="mb-6">
          <span className="text-xs uppercase tracking-[0.2em] text-primary terminal-text">// API-Endpoint-Scan</span>
          <h2 className="font-display text-2xl font-semibold tracking-tight mt-1">REST-APIs auf Schwachstellen pruefen</h2>
          <p className="text-sm text-muted-foreground mt-2 max-w-2xl">
            8 Tests pro Endpoint &ndash; manuell konfiguriert oder automatisch aus OpenAPI/Swagger-Spec importiert.
            Unterstuetzt Bearer-Tokens, API-Keys und Basic Auth.
          </p>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {API_FEATURES.map(({ icon: Icon, title, desc }) => (
            <FeatureCard key={title} Icon={Icon} title={title} desc={desc} />
          ))}
        </div>
      </section>

      {/* Spacer at bottom */}
      <div className="pb-20" />
    </div>
  )
}

function HighlightCard({
  Icon,
  title,
  desc,
  accent,
}: {
  Icon: React.ComponentType<{ className?: string }>
  title: string
  desc: string
  accent?: boolean
}) {
  return (
    <div className={`rounded-xl border p-5 transition-all ${
      accent
        ? 'bg-primary/5 border-primary/30 hover:border-primary/50'
        : 'bg-card border-border hover:border-primary/30'
    }`}>
      <div className={`w-10 h-10 rounded-lg flex items-center justify-center mb-3 ${
        accent ? 'bg-primary/15 border border-primary/40' : 'bg-secondary border border-border'
      }`}>
        <Icon className={`w-5 h-5 ${accent ? 'text-primary' : 'text-muted-foreground'}`} />
      </div>
      <h3 className="font-display font-semibold text-base mb-1">{title}</h3>
      <p className="text-sm text-muted-foreground leading-relaxed">{desc}</p>
    </div>
  )
}

function StepCard({ step, title, desc }: { step: number; title: string; desc: string }) {
  return (
    <div className="relative bg-card border border-border rounded-xl p-5">
      <div className="absolute -top-3 -left-1 w-7 h-7 rounded-full bg-primary text-primary-foreground flex items-center justify-center text-xs font-bold">
        {step}
      </div>
      <h3 className="font-display font-semibold text-base mb-1 mt-1">{title}</h3>
      <p className="text-sm text-muted-foreground leading-relaxed">{desc}</p>
    </div>
  )
}

function FeatureCard({
  Icon,
  title,
  desc,
}: {
  Icon: React.ComponentType<{ className?: string }>
  title: string
  desc: string
}) {
  return (
    <div className="bg-card border border-border rounded-xl p-5 hover:border-primary/40 hover:shadow-[0_8px_24px_-12px_rgba(16,185,129,0.3)] transition-all">
      <div className="w-10 h-10 rounded-lg bg-primary/10 border border-primary/30 flex items-center justify-center mb-3">
        <Icon className="w-5 h-5 text-primary" />
      </div>
      <h3 className="font-display font-semibold text-base mb-1">{title}</h3>
      <p className="text-sm text-muted-foreground leading-relaxed">{desc}</p>
    </div>
  )
}

function Line({ children, cmd, className = '' }: { children?: React.ReactNode; cmd?: string; className?: string }) {
  if (cmd) {
    return <div className={`text-foreground/90 ${className}`}>{cmd}</div>
  }
  return <div className={`text-muted-foreground ${className}`}>{children}</div>
}
