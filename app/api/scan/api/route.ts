import { NextRequest, NextResponse } from 'next/server'
import {
  runApiScan,
  parseOpenApiSpec,
  ApiEndpointInput,
  RateLimitOptions,
  RateLimitMode,
} from '@/lib/api-tests'
import { prisma } from '@/lib/db'
import { getUserId } from '@/lib/get-user-id'

export const dynamic = 'force-dynamic'
export const maxDuration = 60

const MAX_ENDPOINTS = 25
const ALLOWED_BURST_SIZES = [10, 25, 50] as const

function parseRateLimitOptions(body: any): RateLimitOptions {
  const rawMode = String(body?.rateLimitMode ?? '').toLowerCase()
  const mode: RateLimitMode = rawMode === 'aggressive' ? 'aggressive' : 'standard'
  let burstSize = 5
  if (mode === 'aggressive') {
    const requested = Number(body?.rateLimitBurstSize)
    burstSize = ALLOWED_BURST_SIZES.includes(requested as any) ? requested : 25
  }
  let externalApiKeywords: string[] = []
  if (Array.isArray(body?.externalApiKeywords)) {
    externalApiKeywords = body.externalApiKeywords
      .map((s: any) => String(s ?? '').trim())
      .filter((s: string) => s.length > 0 && s.length <= 60)
      .slice(0, 20)
  } else if (typeof body?.externalApiKeywords === 'string') {
    externalApiKeywords = body.externalApiKeywords
      .split(',')
      .map((s: string) => s.trim())
      .filter((s: string) => s.length > 0 && s.length <= 60)
      .slice(0, 20)
  }
  return { mode, burstSize, externalApiKeywords }
}

export async function POST(req: NextRequest) {
  try {
    const body = await req.json().catch(() => ({}))
    const authorized = Boolean(body?.authorized)

    if (!authorized) {
      return NextResponse.json(
        { error: 'Autorisierungs-Bestätigung erforderlich. Der Scan kann nicht ohne explizite Erlaubnis gestartet werden.' },
        { status: 400 },
      )
    }

    let endpoints: ApiEndpointInput[] = []
    const label = String(body?.label ?? '').slice(0, 200)
    const baseUrl = String(body?.baseUrl ?? '').trim()

    // Mode A: explicit endpoints array
    if (Array.isArray(body?.endpoints)) {
      for (const e of body.endpoints) {
        if (!e || !e.url) continue
        endpoints.push({
          url: String(e.url).trim(),
          method: String(e.method ?? 'GET').toUpperCase(),
          description: e.description ? String(e.description).slice(0, 200) : undefined,
          authMode: e.authMode ?? 'none',
          authValue: e.authValue ? String(e.authValue).slice(0, 4000) : undefined,
          authHeaderName: e.authHeaderName ? String(e.authHeaderName).slice(0, 100) : undefined,
          body: e.body ? String(e.body).slice(0, 20000) : undefined,
          contentType: e.contentType ? String(e.contentType).slice(0, 100) : undefined,
          proxiesExternalApi: Boolean(e.proxiesExternalApi),
        })
      }
    }

    // Mode B: OpenAPI URL
    if (typeof body?.openApiUrl === 'string' && body.openApiUrl.trim()) {
      const u = body.openApiUrl.trim()
      try {
        const res = await fetch(u, { redirect: 'follow' })
        if (!res.ok) {
          return NextResponse.json({ error: `OpenAPI-Spec konnte nicht geladen werden (Status ${res.status}).` }, { status: 400 })
        }
        const text = await res.text()
        let json: any
        try {
          json = JSON.parse(text)
        } catch {
          return NextResponse.json({ error: 'OpenAPI-Spec ist kein gültiges JSON. YAML wird (noch) nicht unterstützt – bitte als JSON bereitstellen.' }, { status: 400 })
        }
        const parsed = parseOpenApiSpec(json, baseUrl || u)
        const sharedAuthMode = (body?.authMode ?? 'none') as ApiEndpointInput['authMode']
        const sharedAuthValue = body?.authValue ? String(body.authValue).slice(0, 4000) : undefined
        const sharedAuthHeaderName = body?.authHeaderName ? String(body.authHeaderName).slice(0, 100) : undefined
        for (const e of parsed.endpoints) {
          endpoints.push({
            ...e,
            authMode: sharedAuthMode,
            authValue: sharedAuthValue,
            authHeaderName: sharedAuthHeaderName,
          })
        }
      } catch (err: any) {
        return NextResponse.json({ error: `OpenAPI-Fetch fehlgeschlagen: ${err?.message ?? 'unbekannter Fehler'}` }, { status: 400 })
      }
    }

    // Mode C: OpenAPI inline content
    if (typeof body?.openApiContent === 'string' && body.openApiContent.trim()) {
      try {
        const json = JSON.parse(body.openApiContent)
        const parsed = parseOpenApiSpec(json, baseUrl || undefined)
        const sharedAuthMode = (body?.authMode ?? 'none') as ApiEndpointInput['authMode']
        const sharedAuthValue = body?.authValue ? String(body.authValue).slice(0, 4000) : undefined
        const sharedAuthHeaderName = body?.authHeaderName ? String(body.authHeaderName).slice(0, 100) : undefined
        for (const e of parsed.endpoints) {
          endpoints.push({
            ...e,
            authMode: sharedAuthMode,
            authValue: sharedAuthValue,
            authHeaderName: sharedAuthHeaderName,
          })
        }
      } catch {
        return NextResponse.json({ error: 'OpenAPI-Spec ist kein gültiges JSON.' }, { status: 400 })
      }
    }

    if (endpoints.length === 0) {
      return NextResponse.json({ error: 'Keine Endpunkte zum Scannen erhalten.' }, { status: 400 })
    }

    // dedupe by method + url
    const seen = new Set<string>()
    endpoints = endpoints.filter((e) => {
      const k = `${e.method.toUpperCase()} ${e.url}`
      if (seen.has(k)) return false
      seen.add(k)
      return true
    })

    if (endpoints.length > MAX_ENDPOINTS) {
      endpoints = endpoints.slice(0, MAX_ENDPOINTS)
    }

    const userId = await getUserId()
    const labelFinal = label || `API-Scan (${endpoints.length} Endpoint(s))`
    const rateLimitOptions = parseRateLimitOptions(body)

    const result = await runApiScan({ label: labelFinal, endpoints, rateLimitOptions })

    const created = await prisma.scanResult.create({
      data: {
        scanType: 'API_SCAN',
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
        filesScanned: result.filesScanned ?? endpoints.length,
        ...(userId ? { userId } : {}),
        linesScanned: 0,
        language: null,
      },
    })

    // Pruning auf 10 Einträge
    const all = await prisma.scanResult.findMany({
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
    console.error('API-Scan error:', err)
    return NextResponse.json(
      { error: `API-Scan fehlgeschlagen: ${err?.message ?? 'unbekannter Fehler'}` },
      { status: 500 },
    )
  }
}
