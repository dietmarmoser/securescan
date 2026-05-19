import { NextRequest, NextResponse } from 'next/server'
import { prisma } from '@/lib/db'
import { getUserId } from '@/lib/get-user-id'
import { generateHtmlReport } from '@/lib/report-generator'
import type { ScanResultData, ScanType } from '@/lib/types'

export const dynamic = 'force-dynamic'
export const maxDuration = 60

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

    // PDF über HTML2PDF API erzeugen
    const createRes = await fetch('https://apps.abacus.ai/api/createConvertHtmlToPdfRequest', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        deployment_token: process.env.ABACUSAI_API_KEY,
        html_content: html,
        pdf_options: {
          format: 'A4',
          print_background: true,
          margin: { top: '15mm', right: '12mm', bottom: '15mm', left: '12mm' },
          display_header_footer: true,
          header_template: '<div style="font-size:8px;color:#666;width:100%;padding:0 12mm;"><span>SecureScan Report</span></div>',
          footer_template: '<div style="font-size:8px;color:#666;width:100%;padding:0 12mm;display:flex;justify-content:space-between;"><span>SecureScan</span><span>Seite <span class="pageNumber"></span> / <span class="totalPages"></span></span></div>',
        },
      }),
    })

    if (!createRes.ok) {
      const errBody = await createRes.text()
      console.error('PDF create failed:', errBody)
      return new NextResponse('PDF-Generierung fehlgeschlagen.', { status: 500 })
    }
    const createJson = await createRes.json().catch(() => ({} as any))
    const requestId = createJson?.request_id
    if (!requestId) {
      return new NextResponse('PDF-Generierung: keine Request-ID erhalten.', { status: 500 })
    }

    // Polling auf Fertigstellung
    const maxAttempts = 60
    for (let i = 0; i < maxAttempts; i++) {
      await new Promise((r) => setTimeout(r, 1000))
      const statusRes = await fetch('https://apps.abacus.ai/api/getConvertHtmlToPdfStatus', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ request_id: requestId, deployment_token: process.env.ABACUSAI_API_KEY }),
      })
      const statusJson: any = await statusRes.json().catch(() => ({}))
      const status = statusJson?.status as string | undefined
      if (status === 'SUCCESS') {
        const base64 = statusJson?.result?.result
        if (!base64) {
          return new NextResponse('PDF erstellt, aber kein Inhalt geliefert.', { status: 500 })
        }
        const buffer = Buffer.from(base64, 'base64')
        const safeHost = (scan?.url ?? '').replace(/^https?:\/\//, '').replace(/[^a-z0-9.-]/gi, '_').slice(0, 60)
        const filename = `securescan-${safeHost || 'report'}-${(result?.id ?? '').slice(0, 8)}.pdf`
        const wantDownload = _req.nextUrl?.searchParams?.get('download') === '1'
        return new NextResponse(buffer, {
          status: 200,
          headers: {
            'Content-Type': 'application/pdf',
            'Content-Disposition': `${wantDownload ? 'attachment' : 'inline'}; filename="${filename}"`,
            'Cache-Control': 'no-store',
          },
        })
      }
      if (status === 'FAILED') {
        const errMsg = statusJson?.result?.error || 'PDF-Generierung fehlgeschlagen'
        console.error('PDF gen failed:', errMsg)
        return new NextResponse('PDF-Generierung fehlgeschlagen: ' + errMsg, { status: 500 })
      }
      // PROCESSING -> weiter pollen
    }
    return new NextResponse('PDF-Generierung Timeout.', { status: 504 })
  } catch (err: any) {
    console.error('PDF route error:', err)
    return new NextResponse('Fehler: ' + (err?.message ?? 'unbekannt'), { status: 500 })
  }
}
