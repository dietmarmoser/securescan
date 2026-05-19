import { Severity, SEVERITY_LABELS } from '@/lib/types'
import { cn } from '@/lib/utils'
import { AlertTriangle, AlertCircle, AlertOctagon, Info, ShieldCheck } from 'lucide-react'

const severityClass: Record<Severity, string> = {
  KRITISCH: 'sev-kritisch',
  HOCH: 'sev-hoch',
  MITTEL: 'sev-mittel',
  NIEDRIG: 'sev-niedrig',
  INFO: 'sev-info',
}

const severityIcon: Record<Severity, React.ComponentType<{ className?: string }>> = {
  KRITISCH: AlertOctagon,
  HOCH: AlertTriangle,
  MITTEL: AlertCircle,
  NIEDRIG: ShieldCheck,
  INFO: Info,
}

export function SeverityBadge({ severity, size = 'sm', className }: { severity: Severity; size?: 'sm' | 'md'; className?: string }) {
  const Icon = severityIcon[severity] ?? Info
  const sizeCls = size === 'md' ? 'text-xs px-2.5 py-1' : 'text-[10px] px-2 py-0.5'
  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 font-bold uppercase tracking-wider rounded-full',
        severityClass[severity],
        sizeCls,
        className,
      )}
    >
      <Icon className={size === 'md' ? 'w-3.5 h-3.5' : 'w-3 h-3'} />
      {SEVERITY_LABELS[severity]}
    </span>
  )
}
