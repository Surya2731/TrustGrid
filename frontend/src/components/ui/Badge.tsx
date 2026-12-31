import type { ReactNode } from 'react'
import { cn } from '@/lib/cn'

export type Tone = 'danger' | 'warn' | 'info' | 'ok' | 'neutral' | 'accent'

const tones: Record<Tone, string> = {
  danger: 'bg-danger-soft text-danger',
  warn: 'bg-warn-soft text-warn',
  info: 'bg-info-soft text-info',
  ok: 'bg-ok-soft text-ok',
  neutral: 'bg-surface-2 text-muted',
  accent: 'bg-accent-soft text-accent',
}

export function Badge({ tone = 'neutral', children }: { tone?: Tone; children: ReactNode }) {
  return (
    <span
      className={cn(
        'inline-flex items-center whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium',
        tones[tone],
      )}
    >
      {children}
    </span>
  )
}

const severityTone: Record<string, Tone> = {
  critical: 'danger',
  high: 'danger',
  medium: 'warn',
  low: 'info',
  info: 'neutral',
}

const levelTone: Record<string, Tone> = {
  critical: 'danger',
  high: 'danger',
  medium: 'warn',
  low: 'info',
  none: 'ok',
}

/** The risk score is a number and a word, so the level reads without colour vision. */
export function RiskBadge({
  score,
  level,
}: {
  score: number | null | undefined
  level: string | null | undefined
}) {
  if (score == null || !level) return <span className="text-muted">—</span>
  return (
    <Badge tone={levelTone[level] ?? 'neutral'}>
      {score} · {level}
    </Badge>
  )
}

/** Severity is always words as well as colour, so it reads without colour vision. */
export function SeverityBadge({ severity }: { severity: string | null | undefined }) {
  if (!severity) return <span className="text-muted">—</span>
  return <Badge tone={severityTone[severity] ?? 'neutral'}>{severity}</Badge>
}
