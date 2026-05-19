'use client'

import { Severity, SEVERITY_LABELS, SEVERITY_ORDER } from '@/lib/types'
import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, Cell } from 'recharts'

const COLORS: Record<Severity, string> = {
  KRITISCH: '#ef4444',
  HOCH: '#f97316',
  MITTEL: '#eab308',
  NIEDRIG: '#22c55e',
  INFO: '#3b82f6',
}

export function SeverityChart({ counts }: { counts: Record<Severity, number> }) {
  const data = SEVERITY_ORDER.map(sev => ({
    name: SEVERITY_LABELS[sev],
    sev,
    count: counts?.[sev] ?? 0,
  }))
  const total = data.reduce((sum, d) => sum + (d?.count ?? 0), 0)

  if (total === 0) {
    return (
      <div className="flex items-center justify-center h-full text-sm text-muted-foreground">
        Keine Schwachstellen gefunden 🎉
      </div>
    )
  }

  return (
    <ResponsiveContainer width="100%" height="100%">
      <BarChart data={data} margin={{ top: 10, right: 10, bottom: 10, left: 0 }}>
        <XAxis
          dataKey="name"
          tickLine={false}
          tick={{ fontSize: 11, fill: 'currentColor' }}
          axisLine={{ stroke: 'hsl(var(--border))' }}
        />
        <YAxis
          tickLine={false}
          tick={{ fontSize: 10, fill: 'currentColor' }}
          axisLine={{ stroke: 'hsl(var(--border))' }}
          allowDecimals={false}
          width={28}
        />
        <Tooltip
          contentStyle={{
            background: 'hsl(var(--card))',
            border: '1px solid hsl(var(--border))',
            borderRadius: 8,
            fontSize: 12,
          }}
          cursor={{ fill: 'hsl(var(--accent) / 0.4)' }}
        />
        <Bar dataKey="count" radius={[6, 6, 0, 0]}>
          {data.map((d) => (
            <Cell key={d.sev} fill={COLORS[d.sev]} />
          ))}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  )
}
