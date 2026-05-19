import { NextRequest, NextResponse } from 'next/server'
import { prisma } from '@/lib/db'
import { getUserId } from '@/lib/get-user-id'

export const dynamic = 'force-dynamic'

export async function GET(_req: NextRequest, { params }: { params: { id: string } }) {
  try {
    const id = params?.id ?? ''
    if (!id) return NextResponse.json({ error: 'ID fehlt' }, { status: 400 })
    const userId = await getUserId()
    const result = await prisma.scanResult.findUnique({ where: { id } })
    if (!result) return NextResponse.json({ error: 'Nicht gefunden' }, { status: 404 })
    if (userId && result.userId && result.userId !== userId) {
      return NextResponse.json({ error: 'Zugriff verweigert' }, { status: 403 })
    }
    return NextResponse.json({
      id: result?.id,
      scanType: (result as any)?.scanType ?? 'URL_SCAN',
      url: result?.url,
      createdAt: result?.createdAt?.toISOString?.() ?? null,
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
      findings: (result?.findings as any) ?? [],
      testSummary: (result?.testSummary as any) ?? [],
      filesScanned: (result as any)?.filesScanned ?? 0,
      linesScanned: (result as any)?.linesScanned ?? 0,
      language: (result as any)?.language ?? null,
    })
  } catch (err: any) {
    return NextResponse.json({ error: err?.message ?? 'Fehler' }, { status: 500 })
  }
}

export async function DELETE(_req: NextRequest, { params }: { params: { id: string } }) {
  try {
    const id = params?.id ?? ''
    if (!id) return NextResponse.json({ error: 'ID fehlt' }, { status: 400 })
    const userId = await getUserId()
    const existing = await prisma.scanResult.findUnique({ where: { id }, select: { userId: true } })
    if (userId && existing?.userId && existing.userId !== userId) {
      return NextResponse.json({ error: 'Zugriff verweigert' }, { status: 403 })
    }
    await prisma.scanResult.delete({ where: { id } })
    return NextResponse.json({ ok: true })
  } catch (err: any) {
    return NextResponse.json({ error: err?.message ?? 'Fehler' }, { status: 500 })
  }
}
