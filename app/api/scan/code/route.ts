import { NextRequest, NextResponse } from 'next/server'
import { runCodeScan, detectLanguage, UploadedFile } from '@/lib/code-analysis'
import { prisma } from '@/lib/db'
import { getUserId } from '@/lib/get-user-id'
import AdmZip from 'adm-zip'

export const dynamic = 'force-dynamic'
export const maxDuration = 60

const MAX_FILE_BYTES = 2 * 1024 * 1024 // 2 MB pro Datei
const MAX_TOTAL_BYTES = 8 * 1024 * 1024 // 8 MB gesamt
const MAX_FILES = 200

function safeText(buf: Buffer): string {
  try {
    return buf.toString('utf-8')
  } catch {
    return ''
  }
}

function shouldAccept(filename: string): boolean {
  if (!filename) return false
  // ignoriere Verzeichnisse / Dotfiles
  const base = filename.split('/').pop() || filename
  if (filename.endsWith('/')) return false
  if (base.startsWith('.')) return false
  // Pfad-Whitelist: typische Source-Verzeichnisse
  if (/(^|\/)node_modules\//.test(filename)) return false
  if (/(^|\/)\.git\//.test(filename)) return false
  if (/(^|\/)venv\//.test(filename)) return false
  if (/(^|\/)__pycache__\//.test(filename)) return false
  if (/(^|\/)vendor\//.test(filename)) return false
  return detectLanguage(filename) !== 'unknown'
}

export async function POST(req: NextRequest) {
  try {
    const formData = await req.formData()
    const authorized = String(formData.get('authorized') ?? '').toLowerCase() === 'true'
    const label = String(formData.get('label') ?? '').slice(0, 200)

    if (!authorized) {
      return NextResponse.json(
        { error: 'Autorisierungs-Bestätigung erforderlich. Der Scan kann nicht ohne explizite Erlaubnis gestartet werden.' },
        { status: 400 },
      )
    }

    const fileEntries = formData.getAll('files') as unknown as File[]
    if (!fileEntries || fileEntries.length === 0) {
      return NextResponse.json({ error: 'Keine Dateien empfangen.' }, { status: 400 })
    }

    const collected: UploadedFile[] = []
    let totalBytes = 0

    for (const f of fileEntries) {
      if (!f || typeof (f as any).arrayBuffer !== 'function') continue
      const filename = (f as any).name as string
      const buf = Buffer.from(await (f as Blob).arrayBuffer())

      // ZIP-Archive entpacken
      if (filename.toLowerCase().endsWith('.zip')) {
        let zip: AdmZip
        try {
          zip = new AdmZip(buf)
        } catch {
          return NextResponse.json({ error: `ZIP-Datei "${filename}" konnte nicht geöffnet werden.` }, { status: 400 })
        }
        const entries = zip.getEntries()
        for (const e of entries) {
          if (e.isDirectory) continue
          const entryName = e.entryName
          if (!shouldAccept(entryName)) continue
          const data = e.getData()
          if (data.length > MAX_FILE_BYTES) continue
          totalBytes += data.length
          if (totalBytes > MAX_TOTAL_BYTES) break
          if (collected.length >= MAX_FILES) break
          collected.push({ filename: entryName, content: safeText(data) })
        }
        if (totalBytes > MAX_TOTAL_BYTES || collected.length >= MAX_FILES) break
        continue
      }

      if (!shouldAccept(filename)) continue
      if (buf.length > MAX_FILE_BYTES) continue
      totalBytes += buf.length
      if (totalBytes > MAX_TOTAL_BYTES) break
      if (collected.length >= MAX_FILES) break
      collected.push({ filename, content: safeText(buf) })
    }

    if (collected.length === 0) {
      return NextResponse.json(
        { error: 'Keine analysierbaren Dateien (.js, .ts, .py, .php, .zip mit solchen Inhalten) gefunden.' },
        { status: 400 },
      )
    }

    const userId = await getUserId()
    const result = await runCodeScan({ files: collected, label: label || `Code-Scan (${collected.length} Dateien)` })

    const created = await prisma.scanResult.create({
      data: {
        scanType: 'CODE_SCAN',
        url: result.url,
        durationMs: result.durationMs,
        totalScore: result.totalScore,
        totalFindings: result.totalFindings,
        criticalCount: result.severityCounts.KRITISCH,
        highCount: result.severityCounts.HOCH,
        mediumCount: result.severityCounts.MITTEL,
        lowCount: result.severityCounts.NIEDRIG,
        infoCount: result.severityCounts.INFO,
        findings: result.findings as any,
        testSummary: result.testSummary as any,
        authorized: true,
        filesScanned: result.filesScanned ?? 0,
        linesScanned: result.linesScanned ?? 0,
        language: result.language ?? null,
        ...(userId ? { userId } : {}),
      },
    })

    // Pruning auf 10 Einträge pro User
    const all = await prisma.scanResult.findMany({
      where: userId ? { userId } : {},
      orderBy: { createdAt: 'desc' },
      select: { id: true },
    })
    if (all.length > 10) {
      const toDelete = all.slice(10).map((s: any) => s.id)
      if (toDelete.length > 0) {
        await prisma.scanResult.deleteMany({ where: { id: { in: toDelete } } })
      }
    }

    return NextResponse.json({
      id: created?.id,
      ...result,
      createdAt: created?.createdAt?.toISOString?.() ?? new Date().toISOString(),
    })
  } catch (err: any) {
    console.error('Code-Scan error:', err)
    return NextResponse.json(
      { error: `Code-Scan fehlgeschlagen: ${err?.message ?? 'unbekannter Fehler'}` },
      { status: 500 },
    )
  }
}
