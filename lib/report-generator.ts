import { ScanResultData, SEVERITY_LABELS, SEVERITY_ORDER, Severity } from './types'

function esc(input: unknown): string {
  return String(input ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
}

const SEVERITY_COLORS: Record<Severity, string> = {
  KRITISCH: '#ef4444',
  HOCH: '#f97316',
  MITTEL: '#eab308',
  NIEDRIG: '#22c55e',
  INFO: '#3b82f6',
}

export function generateHtmlReport(scan: ScanResultData): string {
  const findings = scan?.findings ?? []
  const summaries = scan?.testSummary ?? []
  const severityCounts = scan?.severityCounts ?? { KRITISCH: 0, HOCH: 0, MITTEL: 0, NIEDRIG: 0, INFO: 0 }
  const generatedAt = new Date().toLocaleString('de-DE', { dateStyle: 'full', timeStyle: 'medium' })

  const findingsBySev = SEVERITY_ORDER
    .map(sev => ({ sev, items: findings.filter(f => f?.severity === sev) }))
    .filter(g => g.items.length > 0)

  const findingsHtml = findingsBySev.map(group => `
    <section class="sev-group">
      <h2 style="border-left: 6px solid ${SEVERITY_COLORS[group.sev]};">
        <span class="sev-pill" style="background:${SEVERITY_COLORS[group.sev]}">${esc(SEVERITY_LABELS[group.sev])}</span>
        <span class="sev-count">${group.items.length} Befund(e)</span>
      </h2>
      ${group.items.map(f => `
        <article class="finding">
          <header>
            <h3>${esc(f?.title)}</h3>
            <div class="meta">
              <span class="badge" style="background:${SEVERITY_COLORS[f?.severity ?? 'INFO']}">${esc(SEVERITY_LABELS[f?.severity ?? 'INFO'])}</span>
              <span class="owasp">${esc(f?.owaspCategory)}</span>
            </div>
          </header>
          <dl>
            ${f?.filePath ? `<dt>Datei</dt><dd><code>${esc(f.filePath)}${f?.lineNumber ? `:${f.lineNumber}` : ''}</code></dd>` : `<dt>Betroffene URL</dt><dd><code>${esc(f?.affectedUrl)}</code></dd>`}
            ${f?.affectedParameter ? `<dt>Parameter</dt><dd><code>${esc(f.affectedParameter)}</code></dd>` : ''}
            ${f?.language ? `<dt>Sprache</dt><dd>${esc(f.language)}</dd>` : ''}
            <dt>Beschreibung</dt>
            <dd>${esc(f?.description)}</dd>
            <dt>Proof of Concept (theoretisch)</dt>
            <dd><pre>${esc(f?.proofOfConcept)}</pre></dd>
            ${f?.codeSnippet ? `<dt>Code-Ausschnitt</dt><dd><pre class="code">${esc(f.codeSnippet)}</pre></dd>` : ''}
            ${f?.evidence ? `<dt>Beleg</dt><dd><pre>${esc(f.evidence)}</pre></dd>` : ''}
            <dt>Empfohlene Behebung</dt>
            <dd>${esc(f?.remediation)}</dd>
            ${f?.remediationCode ? `<dt>Beispielcode</dt><dd><pre class="code">${esc(f.remediationCode)}</pre></dd>` : ''}
          </dl>
        </article>
      `).join('')}
    </section>
  `).join('')

  const summariesHtml = summaries.map(s => `
    <tr>
      <td>${esc(s?.name)}</td>
      <td><span class="status status-${esc(s?.status)}">${esc(s?.status)}</span></td>
      <td>${esc(s?.findingsCount ?? 0)}</td>
      <td>${esc(s?.description)}</td>
    </tr>
  `).join('')

  return `<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>SecureScan Report – ${esc(scan?.url)}</title>
<style>
  :root { --bg:#0a0f1c; --panel:#10172a; --line:#1f2a44; --text:#e5e7eb; --muted:#9ca3af; --accent:#10b981; }
  *{box-sizing:border-box} html,body{margin:0;padding:0}
  body{font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; background:var(--bg); color:var(--text); line-height:1.55;}
  .wrap{max-width: 1080px; margin: 0 auto; padding: 32px 24px;}
  header.report-header{display:flex; align-items:flex-start; justify-content:space-between; gap:24px; padding-bottom: 16px; border-bottom: 1px solid var(--line);}
  header.report-header h1{font-size: 28px; margin: 0 0 4px 0; color: var(--accent); letter-spacing:-.02em;}
  header.report-header p{margin: 0; color: var(--muted); font-size: 14px;}
  .score-card{background: var(--panel); border:1px solid var(--line); border-radius:12px; padding:20px; min-width:180px; text-align:center;}
  .score-card .num{font-size: 44px; font-weight:700; color: var(--accent);}
  .score-card .lbl{color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing:.12em;}
  section.summary{display:grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin: 24px 0;}
  .sev-tile{background: var(--panel); border-radius:10px; padding:14px; text-align:center; border:1px solid var(--line);}
  .sev-tile .n{font-size: 24px; font-weight:700;}
  .sev-tile .l{font-size: 11px; color: var(--muted); text-transform:uppercase; letter-spacing:.1em; margin-top:4px;}
  table{width:100%; border-collapse: collapse; background: var(--panel); border-radius: 10px; overflow:hidden; margin:16px 0 32px 0;}
  th, td{padding: 10px 14px; text-align:left; font-size:14px; border-bottom: 1px solid var(--line);}
  th{background:#0f172a; color: var(--muted); font-weight:600; text-transform:uppercase; letter-spacing:.08em; font-size:11px;}
  tr:last-child td{border-bottom: none;}
  .status{display:inline-block; padding:2px 8px; border-radius:9999px; font-size:11px; text-transform: uppercase; letter-spacing:.08em; background:#1f2a44;}
  .status-completed{background:#065f46; color:#d1fae5;}
  .status-error{background:#7f1d1d; color:#fee2e2;}
  .status-partial{background:#78350f; color:#fef3c7;}
  .status-skipped{background:#1f2a44; color:#9ca3af;}
  section.sev-group{margin: 32px 0 0 0;}
  section.sev-group > h2{display:flex; align-items:center; gap: 12px; padding: 8px 12px; margin: 0 0 12px 0; background: var(--panel); border-radius: 6px; font-size: 18px;}
  .sev-pill{display:inline-block; padding:4px 10px; border-radius:9999px; font-size: 11px; font-weight:700; color:#0a0f1c; text-transform:uppercase; letter-spacing:.1em;}
  .sev-count{color: var(--muted); font-size: 13px;}
  article.finding{background: var(--panel); border:1px solid var(--line); border-radius: 12px; padding: 18px 20px; margin-bottom: 14px;}
  article.finding header{display:flex; align-items:flex-start; justify-content:space-between; gap: 16px;}
  article.finding h3{margin:0 0 6px 0; font-size: 17px;}
  article.finding .meta{display:flex; gap: 8px; align-items:center; flex-shrink:0;}
  .badge{display:inline-block; padding:3px 10px; border-radius:9999px; font-size: 11px; font-weight:700; color:#0a0f1c; text-transform:uppercase; letter-spacing:.1em;}
  .owasp{font-size: 12px; color: var(--muted);}
  dl{margin: 12px 0 0 0;}
  dt{font-size: 11px; color: var(--muted); text-transform:uppercase; letter-spacing:.1em; margin-top: 12px;}
  dd{margin: 4px 0 0 0; color: var(--text); font-size: 14px;}
  pre{margin: 6px 0 0 0; background:#0a0f1c; border:1px solid var(--line); border-radius: 8px; padding: 10px 12px; font-size: 12px; white-space: pre-wrap; word-break: break-word; font-family: ui-monospace, SFMono-Regular, Menlo, monospace;}
  pre.code{color:#a7f3d0;}
  code{font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background:#0a0f1c; padding: 2px 6px; border-radius: 4px; font-size: 12px;}
  footer.report-footer{margin-top: 40px; padding-top: 16px; border-top: 1px solid var(--line); color: var(--muted); font-size: 12px;}
  @media print { body{background:#fff;color:#111} .score-card,.sev-tile,table,article.finding{background:#fff;border-color:#ddd;color:#111} pre{background:#f6f6f6;color:#111} dt,.sev-count,.owasp,header.report-header p,footer.report-footer{color:#444} header.report-header h1{color:#0f766e} .score-card .num{color:#0f766e} }
</style>
</head>
<body>
<div class="wrap">
  <header class="report-header">
    <div>
      <h1>SecureScan Report</h1>
      <p>${scan?.scanType === 'CODE_SCAN' ? 'Code-Scan' : scan?.scanType === 'API_SCAN' ? 'API-Endpoint-Scan' : 'Ziel-URL'}: <code>${esc(scan?.url)}</code></p>
      <p>Erstellt am ${esc(generatedAt)} · Scan-Dauer: ${Math.round((scan?.durationMs ?? 0) / 100) / 10}s${scan?.scanType === 'CODE_SCAN' && scan?.filesScanned ? ` · ${scan.filesScanned} Datei(en), ${(scan?.linesScanned ?? 0).toLocaleString('de-DE')} Zeilen${scan?.language ? `, prim\u00e4r ${esc(scan.language)}` : ''}` : ''}${scan?.scanType === 'API_SCAN' && scan?.filesScanned ? ` · ${scan.filesScanned} Endpoint(s) gepr\u00fcft` : ''}</p>
    </div>
    <div class="score-card">
      <div class="num">${esc(scan?.totalScore ?? 0)}</div>
      <div class="lbl">Security-Score</div>
    </div>
  </header>

  <section class="summary">
    ${SEVERITY_ORDER.map(sev => `
      <div class="sev-tile">
        <div class="n" style="color:${SEVERITY_COLORS[sev]}">${severityCounts[sev] ?? 0}</div>
        <div class="l">${esc(SEVERITY_LABELS[sev])}</div>
      </div>
    `).join('')}
  </section>

  <h2 style="font-size:16px; color:var(--muted); text-transform:uppercase; letter-spacing:.12em;">Test-Übersicht</h2>
  <table>
    <thead><tr><th>Test</th><th>Status</th><th>Befunde</th><th>Beschreibung</th></tr></thead>
    <tbody>${summariesHtml}</tbody>
  </table>

  <h2 style="font-size:16px; color:var(--muted); text-transform:uppercase; letter-spacing:.12em;">Detaillierte Befunde</h2>
  ${findings.length === 0 ? '<p style="color:var(--muted)">Keine Schwachstellen gefunden.</p>' : findingsHtml}

  <footer class="report-footer">
    Dieser Bericht wurde automatisch von SecureScan erstellt. Alle Tests sind passive Detektion ohne aktive Exploits. Die Inhalte sind ausschließlich für autorisierte Sicherheitsprüfungen bestimmt.
  </footer>
</div>
</body>
</html>`
}
