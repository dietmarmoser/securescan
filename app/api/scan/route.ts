import { NextRequest, NextResponse } from 'next/server'
import { runFullScan, normalizeUrl } from '@/lib/security-tests'
import { prisma } from '@/lib/db'
import { getUserId } from '@/lib/get-user-id'

export const dynamic = 'force-dynamic'
export const maxDuration = 60

export async function POST(req: NextRequest) {
  try {
    const body = await req.json().catch(() => ({}))
    const rawUrl = String(body?.url ?? '').trim()
    const authorized = Boolean(body?.authorized)

    if (!authorized) {
      return NextResponse.json(
        { error: 'Autorisierungs-Bestätigung erforderlich. Der Scan kann nicht ohne explizite Erlaubnis gestartet werden.' },
        { status: 400 },
      )
    }
    if (!rawUrl) {
      return NextResponse.json({ error: 'URL ist erforderlich.' }, { status: 400 })
    }

    let url: string
    try {
      url = normalizeUrl(rawUrl)
    } catch (err: any) {
      return NextResponse.json({ error: err?.message ?? 'Ungültige URL' }, { status: 400 })
    }

    const userId = await getUserId()
    const scan = await runFullScan(url)

    // Persist
    const created = await prisma.scanResult.create({
      data: {
        scanType: 'URL_SCAN',
        url: scan?.url ?? url,
        durationMs: scan?.durationMs ?? 0,
        totalScore: scan?.totalScore ?? 0,
        totalFindings: scan?.totalFindings ?? 0,
        criticalCount: scan?.severityCounts?.KRITISCH ?? 0,
        highCount: scan?.severityCounts?.HOCH ?? 0,
        mediumCount: scan?.severityCounts?.MITTEL ?? 0,
        lowCount: scan?.severityCounts?.NIEDRIG ?? 0,
        infoCount: scan?.severityCounts?.INFO ?? 0,
        findings: scan?.findings as any,
        testSummary: scan?.testSummary as any,
        authorized: true,
        ...(userId ? { userId } : {}),
      },
    })

    // Auto-prune über 10 pro User
    if (userId) {
      const all = await prisma.scanResult.findMany({
        where: { userId },
        orderBy: { createdAt: 'desc' },
        select: { id: true },
      })
      if (all.length > 10) {
        const toDelete = all.slice(10).map((s: any) => s.id)
        if (toDelete.length > 0) {
          await prisma.scanResult.deleteMany({ where: { id: { in: toDelete } } })
        }
      }
    }

    return NextResponse.json({
      id: created?.id,
      ...scan,
      createdAt: created?.createdAt?.toISOString?.() ?? new Date().toISOString(),
    })
  } catch (err: any) {
    console.error('Scan error:', err)
    return NextResponse.json(
      { error: `Scan fehlgeschlagen: ${err?.message ?? 'unbekannter Fehler'}` },
      { status: 500 },
    )
  }
}
