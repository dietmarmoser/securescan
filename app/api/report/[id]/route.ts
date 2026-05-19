import { NextRequest, NextResponse } from 'next/server'
import { prisma } from '@/lib/db'
import { getUserId } from '@/lib/get-user-id'
import { generateHtmlReport } from '@/lib/report-generator'
import type { ScanResultData, ScanType } from '@/lib/types'

export const dynamic = 'force-dynamic'

export async function GET(_req: NextRequest, { params }: { params: { id: string } }) {
  try {
    const id = params?.id ?? ''
    if (!id) return new NextResponse('ID fehlt', { status: 400 })
    const userId = await getUserId()
    const result = await prisma.scanResult.findUnique({ where: { id } })
    if (!result) return new NextResponse('Nicht gefunden', { status: 404 })
    if (userId && result.userId && result.userId !== userId) {
      return new NextResponse('Zugriff verweigert', { status: 403 })
    }

    const scan: ScanResultData = {
      id: result?.id,
      scanType: ((result as any)?.scanType ?? 'URL_SCAN') as ScanType,
      url: result?.url ?? '',
      createdAt: result?.createdAt?.toISOString?.() ?? '',
      durationMs: result?.durationMs ?? 0,
      totalScore: result?.totalScore ?? 0,
      totalFindings: result?.totalFindings ?? 0,
      severityCounts: {
        KRITISCH: result?.criticalCount ?? 0,
        HOCH: result?.highCount ?? 0,
        MITTEL: result?.mediumCount ?? 0,
        NIEDRIG: result?.lowCount ?? 0,
        INFO: result?.infoCount ?? 0,
      },
      findings: ((result?.findings as any) ?? []) as ScanResultData['findings'],
      testSummary: ((result?.testSummary as any) ?? []) as ScanResultData['testSummary'],
      filesScanned: (result as any)?.filesScanned ?? 0,
      linesScanned: (result as any)?.linesScanned ?? 0,
      language: (result as any)?.language ?? null,
    }

    const html = generateHtmlReport(scan)
    const safeHost = (scan?.url ?? '').replace(/^https?:\/\//, '').replace(/[^a-z0-9.-]/gi, '_').slice(0, 60)
    const filename = `securescan-${safeHost || 'report'}-${(result?.id ?? '').slice(0, 8)}.html`

    const wantDownload = _req.nextUrl?.searchParams?.get('download') === '1'
    return new NextResponse(html, {
      status: 200,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Disposition': `${wantDownload ? 'attachment' : 'inline'}; filename="${filename}"`,
        'Cache-Control': 'no-store',
      },
    })
  } catch (err: any) {
    return new NextResponse('Fehler: ' + (err?.message ?? 'unbekannt'), { status: 500 })
  }
}
