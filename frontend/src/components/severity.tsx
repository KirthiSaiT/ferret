import { Badge } from '@/components/ui/badge'
import { cn } from '@/lib/utils'
import type { Severity } from '@/lib/api'

const TONE: Record<string, string> = {
  critical: 'bg-sev-critical-bg text-sev-critical',
  high: 'bg-sev-high-bg text-sev-high',
  medium: 'bg-sev-medium-bg text-sev-medium',
  low: 'bg-sev-low-bg text-sev-low',
  done: 'bg-ok-bg text-ok',
  failed: 'bg-sev-critical-bg text-sev-critical',
  running: 'bg-primary text-primary-foreground',
}
const BAR: Record<string, string> = {
  critical: 'bg-sev-critical', high: 'bg-sev-high', medium: 'bg-sev-medium', low: 'bg-sev-low',
}

export function Tag({ value, className }: { value: string; className?: string }) {
  return (
    <Badge variant="secondary" className={cn('rounded-full border-0 px-2.5 capitalize', TONE[value] ?? '', className)}>
      {value}
    </Badge>
  )
}

export function ScoreMeter({ score, severity }: { score: number; severity: Severity | string }) {
  const w = Math.max(3, Math.min(100, score))
  return (
    <div className="grid min-w-20 gap-1">
      <span className="num text-base leading-none font-bold">{score}</span>
      <span className="bg-border block h-1.5 overflow-hidden" aria-hidden="true">
        <span className={cn('meter-fill block h-full', BAR[severity] ?? 'bg-primary')} style={{ width: `${w}%` }} />
      </span>
    </div>
  )
}
