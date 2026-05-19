import { NextResponse } from 'next/server'
import { prisma } from '@/lib/db'
import { getUserId } from '@/lib/get-user-id'

export const dynamic = 'force-dynamic'

export async function GET() {
  try {
    const userId = await getUserId()
    const scans = await prisma.scanResult.findMany({
      where: userId ? { userId } : {},
      orderBy: { createdAt: 'desc' },
      take: 10,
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
    return NextResponse.json({
      scans: scans.map((s: any) => ({
        id: s?.id,
        scanType: s?.scanType ?? 'URL_SCAN',
        url: s?.url,
        createdAt: s?.createdAt?.toISOString?.() ?? null,
        durationMs: s?.durationMs ?? 0,
        totalScore: s?.totalScore ?? 0,
        totalFindings: s?.totalFindings ?? 0,
        filesScanned: s?.filesScanned ?? 0,
        linesScanned: s?.linesScanned ?? 0,
        language: s?.language ?? null,
        severityCounts: {
          KRITISCH: s?.criticalCount ?? 0,
          HOCH: s?.highCount ?? 0,
          MITTEL: s?.mediumCount ?? 0,
          NIEDRIG: s?.lowCount ?? 0,
          INFO: s?.infoCount ?? 0,
        },
      })),
    })
  } catch (err: any) {
    return NextResponse.json({ error: err?.message ?? 'Fehler' }, { status: 500 })
  }
}
