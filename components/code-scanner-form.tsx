'use client'

import { useState, useEffect, useRef } from 'react'
import { useRouter } from 'next/navigation'
import { FileCode, Lock, AlertTriangle, Loader2, Upload, X, FileText, Code } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Checkbox } from '@/components/ui/checkbox'
import { Progress } from '@/components/ui/progress'
import { toast } from 'sonner'

const SCAN_STEPS = [
  { label: 'Dateien empfangen & vorbereiten', percent: 10 },
  { label: 'ZIP-Archive entpacken', percent: 20 },
  { label: 'Sprache erkennen & Dateien filtern', percent: 35 },
  { label: 'Suche nach hardcodierten Secrets', percent: 50 },
  { label: 'SQL-Injection-Muster prüfen', percent: 65 },
  { label: 'Eval/Exec & Code-Execution-Risiken', percent: 75 },
  { label: 'Pfad- & Crypto-Schwachstellen analysieren', percent: 88 },
  { label: 'Befunde zusammenstellen', percent: 98 },
]

const ACCEPTED = '.js,.jsx,.mjs,.cjs,.ts,.tsx,.py,.php,.rb,.zip,.json,.env,.yaml,.yml,.config,.conf,.ini'
const MAX_FILES = 200
const MAX_FILE_SIZE = 2 * 1024 * 1024 // 2 MB
const MAX_TOTAL_SIZE = 8 * 1024 * 1024 // 8 MB

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

export function CodeScannerForm() {
  const router = useRouter()
  const [files, setFiles] = useState<File[]>([])
  const [label, setLabel] = useState('')
  const [authorized, setAuthorized] = useState(false)
  const [loading, setLoading] = useState(false)
  const [progress, setProgress] = useState(0)
  const [stepIndex, setStepIndex] = useState(0)
  const [dragOver, setDragOver] = useState(false)
  const intervalRef = useRef<ReturnType<typeof setInterval> | null>(null)
  const fileInputRef = useRef<HTMLInputElement>(null)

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
    }, 1300)
  }

  function stopProgress() {
    if (intervalRef.current) {
      clearInterval(intervalRef.current)
      intervalRef.current = null
    }
  }

  function addFiles(newFiles: FileList | File[]) {
    const list = Array.from(newFiles)
    if (list.length === 0) return
    const combined = [...files]
    let rejectedCount = 0
    let oversizeCount = 0
    for (const f of list) {
      if (combined.length + 1 > MAX_FILES) {
        toast.error(`Maximal ${MAX_FILES} Dateien erlaubt.`)
        break
      }
      if (f.size > MAX_FILE_SIZE) {
        oversizeCount++
        continue
      }
      // duplicate check
      const dup = combined.find((x) => x.name === f.name && x.size === f.size && x.lastModified === f.lastModified)
      if (dup) {
        rejectedCount++
        continue
      }
      combined.push(f)
    }
    const totalSize = combined.reduce((sum, f) => sum + f.size, 0)
    if (totalSize > MAX_TOTAL_SIZE) {
      toast.error(`Gesamtgröße überschreitet ${formatBytes(MAX_TOTAL_SIZE)}.`)
      return
    }
    if (oversizeCount > 0) {
      toast.warning(`${oversizeCount} Datei(en) übersprungen (>${formatBytes(MAX_FILE_SIZE)}).`)
    }
    if (rejectedCount > 0) {
      toast.warning(`${rejectedCount} Duplikat(e) übersprungen.`)
    }
    setFiles(combined)
  }

  function removeFile(index: number) {
    setFiles(files.filter((_, i) => i !== index))
  }

  function clearFiles() {
    setFiles([])
  }

  async function handleScan(e: React.FormEvent) {
    e?.preventDefault?.()
    if (!authorized) {
      toast.error('Bitte bestätige zuerst die Autorisierung.')
      return
    }
    if (files.length === 0) {
      toast.error('Bitte wähle mindestens eine Datei aus.')
      return
    }
    setLoading(true)
    startProgress()
    try {
      const formData = new FormData()
      formData.append('authorized', 'true')
      if (label.trim()) {
        formData.append('label', label.trim())
      }
      for (const f of files) {
        formData.append('files', f, f.name)
      }
      const res = await fetch('/api/scan/code', { method: 'POST', body: formData })
      const data = await res.json().catch(() => ({}))
      if (!res.ok) {
        throw new Error(data?.error ?? `Fehler ${res.status}`)
      }
      setProgress(100)
      toast.success('Code-Analyse abgeschlossen')
      const id = data?.id
      if (id) {
        router.push(`/scan/${id}`)
      } else {
        toast.error('Scan-ID nicht erhalten')
        setLoading(false)
      }
    } catch (err: any) {
      toast.error(err?.message ?? 'Code-Scan fehlgeschlagen')
      setLoading(false)
    } finally {
      stopProgress()
    }
  }

  function handleDrop(e: React.DragEvent<HTMLDivElement>) {
    e.preventDefault()
    setDragOver(false)
    if (loading) return
    if (e.dataTransfer?.files?.length) {
      addFiles(e.dataTransfer.files)
    }
  }

  const currentStep = SCAN_STEPS[stepIndex] ?? SCAN_STEPS[0]
  const totalSize = files.reduce((sum, f) => sum + f.size, 0)

  return (
    <form
      onSubmit={handleScan}
      id="code-scanner"
      className="relative bg-card border border-border rounded-xl p-6 sm:p-8 shadow-[0_8px_30px_-12px_rgba(0,0,0,0.5)]"
    >
      <div className="flex items-center gap-3 mb-5">
        <div className="w-10 h-10 rounded-lg bg-primary/15 border border-primary/40 flex items-center justify-center">
          <FileCode className="w-5 h-5 text-primary" />
        </div>
        <div>
          <h2 className="font-display font-semibold text-xl tracking-tight">Code-Analyse starten</h2>
          <p className="text-sm text-muted-foreground">Statische Analyse für Node.js, Python &amp; PHP – Secrets, Injections, Crypto, Path-Traversal.</p>
        </div>
      </div>

      {/* Optional label */}
      <div className="space-y-2 mb-4">
        <label htmlFor="code-label" className="text-xs uppercase tracking-wider text-muted-foreground font-semibold">
          Bezeichnung <span className="normal-case font-normal">(optional)</span>
        </label>
        <Input
          id="code-label"
          type="text"
          placeholder="z. B. Auth-Service Backend"
          value={label}
          onChange={(e) => setLabel(e.target.value)}
          disabled={loading}
          className="h-11 bg-background/60"
          autoComplete="off"
          maxLength={120}
        />
      </div>

      {/* Drop zone */}
      <div className="space-y-2">
        <label className="text-xs uppercase tracking-wider text-muted-foreground font-semibold">
          Quellcode-Dateien
        </label>
        <div
          onDragOver={(e) => {
            e.preventDefault()
            if (!loading) setDragOver(true)
          }}
          onDragLeave={() => setDragOver(false)}
          onDrop={handleDrop}
          onClick={() => !loading && fileInputRef.current?.click()}
          className={
            'relative cursor-pointer rounded-lg border-2 border-dashed transition-all p-6 text-center ' +
            (dragOver
              ? 'border-primary bg-primary/5'
              : 'border-border bg-background/40 hover:border-primary/40')
          }
        >
          <input
            ref={fileInputRef}
            type="file"
            multiple
            accept={ACCEPTED}
            onChange={(e) => {
              if (e.target.files) addFiles(e.target.files)
              if (fileInputRef.current) fileInputRef.current.value = ''
            }}
            disabled={loading}
            className="hidden"
          />
          <Upload className="w-8 h-8 text-muted-foreground mx-auto mb-2" />
          <p className="text-sm font-medium">Dateien hierher ziehen oder klicken zum Auswählen</p>
          <p className="text-xs text-muted-foreground mt-1">
            JS / TS / Python / PHP / Ruby · einzelne Dateien oder ZIP-Archive
          </p>
          <p className="text-[11px] text-muted-foreground mt-2 terminal-text">
            max. {formatBytes(MAX_FILE_SIZE)} pro Datei · max. {formatBytes(MAX_TOTAL_SIZE)} gesamt · max. {MAX_FILES} Dateien
          </p>
        </div>
      </div>

      {/* File list */}
      {files.length > 0 && (
        <div className="mt-4 rounded-lg bg-background/40 border border-border p-4">
          <div className="flex items-center justify-between mb-2">
            <div className="flex items-center gap-2 text-xs text-muted-foreground terminal-text">
              <FileText className="w-3.5 h-3.5" />
              <span>{files.length} Datei{files.length === 1 ? '' : 'en'} · {formatBytes(totalSize)}</span>
            </div>
            <button
              type="button"
              onClick={clearFiles}
              disabled={loading}
              className="text-xs text-muted-foreground hover:text-foreground disabled:opacity-50"
            >
              Alle entfernen
            </button>
          </div>
          <ul className="space-y-1.5 max-h-48 overflow-y-auto pr-1">
            {files.map((f, i) => (
              <li key={`${f.name}-${i}`} className="flex items-center gap-2 text-xs">
                <Code className="w-3 h-3 text-muted-foreground shrink-0" />
                <span className="flex-1 truncate font-mono" title={f.name}>{f.name}</span>
                <span className="text-muted-foreground terminal-text shrink-0">{formatBytes(f.size)}</span>
                <button
                  type="button"
                  onClick={() => removeFile(i)}
                  disabled={loading}
                  className="text-muted-foreground hover:text-red-400 disabled:opacity-50 shrink-0"
                  aria-label={`${f.name} entfernen`}
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </li>
            ))}
          </ul>
        </div>
      )}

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
                Ich bestätige, dass ich der Eigentümer dieses Codes bin oder eine ausdrückliche Erlaubnis zur Analyse habe.
                Hochgeladener Code wird nur für diese Analyse verarbeitet und nicht dauerhaft gespeichert.
              </span>
            </label>
          </div>
        </div>
      </div>

      <div className="mt-6 flex items-center justify-between gap-4">
        <div className="flex items-center gap-2 text-xs text-muted-foreground">
          <Lock className="w-3.5 h-3.5" />
          <span className="terminal-text">Pattern-basierte Analyse · keine Code-Ausführung</span>
        </div>
        <Button
          type="submit"
          size="lg"
          disabled={!authorized || loading || files.length === 0}
          className="min-w-[180px]"
        >
          {loading ? (
            <>
              <Loader2 className="w-4 h-4 mr-2 animate-spin" /> Analyse läuft …
            </>
          ) : (
            <>
              <FileCode className="w-4 h-4 mr-2" /> Code analysieren
            </>
          )}
        </Button>
      </div>

      {loading && (
        <div className="mt-6 rounded-lg bg-background/60 border border-border p-4 space-y-3 animate-fade-in">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium">{currentStep?.label ?? 'Analyse läuft …'}</span>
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
