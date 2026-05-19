'use client'

import { useState } from 'react'
import { Finding } from '@/lib/types'
import { SeverityBadge } from '@/components/severity-badge'
import { ChevronDown, Tag, Link2, Code2, Wrench, FileText, Search, FileCode } from 'lucide-react'
import { cn } from '@/lib/utils'

export function FindingCard({ finding, defaultOpen = false }: { finding: Finding; defaultOpen?: boolean }) {
  const [open, setOpen] = useState(defaultOpen)
  const safeUrl = finding?.affectedUrl ?? ''
  const filePath = (finding as any)?.filePath as string | undefined
  const lineNumber = (finding as any)?.lineNumber as number | undefined
  const codeSnippet = (finding as any)?.codeSnippet as string | undefined
  const language = (finding as any)?.language as string | undefined
  const isCodeFinding = Boolean(filePath)

  return (
    <div className="bg-card border border-border rounded-xl overflow-hidden transition-all hover:border-border/80 hover:shadow-[0_8px_24px_-8px_rgba(0,0,0,0.5)]">
      <button
        type="button"
        onClick={() => setOpen(o => !o)}
        className="w-full text-left p-5 flex items-start justify-between gap-4 group"
      >
        <div className="flex-1 min-w-0">
          <div className="flex items-center gap-2 flex-wrap mb-2">
            <SeverityBadge severity={finding?.severity ?? 'INFO'} size="sm" />
            <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground bg-muted px-2 py-0.5 rounded-full">
              <Tag className="w-3 h-3" />
              {finding?.owaspCategory ?? '—'}
            </span>
            {language && (
              <span className="inline-flex items-center gap-1 text-[11px] text-primary bg-primary/10 border border-primary/30 px-2 py-0.5 rounded-full uppercase tracking-wider terminal-text">
                {language}
              </span>
            )}
          </div>
          <h3 className="font-display font-semibold text-base sm:text-lg leading-snug text-foreground">
            {finding?.title ?? 'Unbekannter Befund'}
          </h3>
          {isCodeFinding ? (
            <div className="flex items-center gap-1.5 mt-1.5 text-xs text-muted-foreground min-w-0">
              <FileCode className="w-3.5 h-3.5 shrink-0" />
              <span className="truncate font-mono">
                {filePath}
                {typeof lineNumber === 'number' ? <span className="text-primary">:{lineNumber}</span> : null}
              </span>
            </div>
          ) : (
            <div className="flex items-center gap-1.5 mt-1.5 text-xs text-muted-foreground min-w-0">
              <Link2 className="w-3.5 h-3.5 shrink-0" />
              <span className="truncate font-mono">{safeUrl}</span>
            </div>
          )}
          {finding?.affectedParameter && (
            <div className="text-xs text-muted-foreground mt-1">
              Parameter: <span className="font-mono text-foreground">{finding.affectedParameter}</span>
            </div>
          )}
        </div>
        <ChevronDown className={cn('w-5 h-5 text-muted-foreground shrink-0 mt-1 transition-transform', open && 'rotate-180')} />
      </button>

      {open && (
        <div className="px-5 pb-5 pt-1 space-y-4 border-t border-border/60 animate-fade-in">
          <Section icon={FileText} title="Beschreibung">
            <p className="text-sm text-foreground/90 leading-relaxed">{finding?.description ?? '—'}</p>
          </Section>

          {codeSnippet && (
            <Section icon={FileCode} title={`Code-Auszug${typeof lineNumber === 'number' ? ` · Zeile ${lineNumber}` : ''}`}>
              <pre className="text-xs bg-background/60 border border-amber-500/30 rounded-lg p-3 overflow-x-auto whitespace-pre-wrap break-words font-mono text-amber-700 dark:text-amber-200">
                {codeSnippet}
              </pre>
            </Section>
          )}

          <Section icon={Search} title={isCodeFinding ? 'Risiko-Erläuterung' : 'Proof of Concept (theoretisch)'}>
            <pre className="text-xs bg-background/60 border border-border rounded-lg p-3 overflow-x-auto whitespace-pre-wrap break-words font-mono text-foreground/90">
              {finding?.proofOfConcept ?? '—'}
            </pre>
          </Section>

          {finding?.evidence && !codeSnippet && (
            <Section icon={Code2} title="Beleg">
              <pre className="text-xs bg-background/60 border border-border rounded-lg p-3 overflow-x-auto whitespace-pre-wrap break-words font-mono text-muted-foreground">
                {finding.evidence}
              </pre>
            </Section>
          )}

          <Section icon={Wrench} title="Empfohlene Behebung">
            <p className="text-sm text-foreground/90 leading-relaxed mb-2">{finding?.remediation ?? '—'}</p>
            {finding?.remediationCode && (
              <pre className="text-xs bg-background/60 border border-primary/30 rounded-lg p-3 overflow-x-auto whitespace-pre-wrap break-words font-mono text-primary">
                {finding.remediationCode}
              </pre>
            )}
          </Section>
        </div>
      )}
    </div>
  )
}

function Section({ icon: Icon, title, children }: { icon: React.ComponentType<{ className?: string }>; title: string; children: React.ReactNode }) {
  return (
    <div>
      <div className="flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-muted-foreground font-semibold mb-1.5">
        <Icon className="w-3.5 h-3.5" />
        {title}
      </div>
      {children}
    </div>
  )
}
