import { NextResponse } from 'next/server'
import { prisma } from '@/lib/db'
import { getUserId } from '@/lib/get-user-id'

export const dynamic = 'force-dynamic'

function csvEscape(value: any): string {
  if (value === null || value === undefined) return ''
  const s = String(value)
  if (s.includes('"') || s.includes(',') || s.includes('\n') || s.includes('\r')) {
    return `"${s.replace(/"/g, '""')}"`
  }
  return s
}

export async function GET() {
  try {
    const userId = await getUserId()
    const scans = await prisma.scanResult.findMany({
      where: userId ? { userId } : {},
      orderBy: { createdAt: 'desc' },
      select: {
        id: true,
        scanType: true,
        url: true,
        createdAt: true,
        durationMs: true,
        totalScore: true,
        totalFindings: true,
        criticalCount: true,
        highCount: true,
        mediumCount: true,
        lowCount: true,
        infoCount: true,
        filesScanned: true,
        linesScanned: true,
        language: true,
      },
    })

    const headers = [
      'id',
      'scanType',
      'url',
      'createdAt',
      'durationMs',
      'totalScore',
      'totalFindings',
      'KRITISCH',
      'HOCH',
      'MITTEL',
      'NIEDRIG',
      'INFO',
      'filesScanned',
      'linesScanned',
      'language',
    ]

    const lines: string[] = [headers.join(',')]
    for (const s of scans as any[]) {
      const row = [
        s?.id,
        s?.scanType ?? 'URL_SCAN',
        s?.url,
        s?.createdAt?.toISOString?.() ?? '',
        s?.durationMs ?? 0,
        s?.totalScore ?? 0,
        s?.totalFindings ?? 0,
        s?.criticalCount ?? 0,
        s?.highCount ?? 0,
        s?.mediumCount ?? 0,
        s?.lowCount ?? 0,
        s?.infoCount ?? 0,
        s?.filesScanned ?? 0,
        s?.linesScanned ?? 0,
        s?.language ?? '',
      ]
      lines.push(row.map(csvEscape).join(','))
    }

    const csv = '\uFEFF' + lines.join('\n')
    const ts = new Date().toISOString().replace(/[:T]/g, '-').slice(0, 19)
    return new NextResponse(csv, {
      status: 200,
      headers: {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': `attachment; filename="securescan-history-${ts}.csv"`,
        'Cache-Control': 'no-store',
      },
    })
  } catch (err: any) {
    console.error('CSV export error:', err)
    return NextResponse.json({ error: err?.message ?? 'CSV-Export fehlgeschlagen' }, { status: 500 })
  }
}
