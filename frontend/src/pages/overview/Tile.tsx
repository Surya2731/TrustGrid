import { useId } from 'react'
import { Link } from 'react-router-dom'
import { Problem } from '../incidents/parts'
import { cn } from '@/lib/cn'

export interface Figure {
  /** null: there is nothing to count yet, which is never shown as 0. */
  value: string | null
  note?: string
  to: string
  tone?: 'danger' | 'warn'
}

interface Loads {
  isPending: boolean
  isError: boolean
  error: unknown
  refetch: () => unknown
}

const box = 'h-full rounded-lg border border-border bg-surface p-4'

/** One figure, with what it means and where to act on it. It waits, fails and tries again alone. */
export function Tile({
  label,
  meaning,
  loads,
  figure,
}: {
  label: string
  meaning?: string
  loads: Loads[]
  figure: Figure | null
}) {
  const about = useId()
  const failed = loads.filter((q) => q.isError)
  const name = <div className="text-xs font-medium uppercase tracking-wide text-muted">{label}</div>
  if (failed.length > 0)
    return (
      <div className={box} role="group" aria-label={label}>
        <div className="mb-2">{name}</div>
        <Problem error={failed[0]?.error} onRetry={() => failed.forEach((q) => void q.refetch())} />
      </div>
    )
  if (!figure)
    return (
      <div className={box} role="status" aria-busy="true" aria-label={`Loading ${label}`}>
        {name}
        <div className="mt-2 h-8 w-24 animate-pulse rounded-md bg-surface-2" />
        <div className="mt-2 h-4 animate-pulse rounded-md bg-surface-2" />
      </div>
    )
  const value = figure.value ?? 'No data yet'
  return (
    <div className={cn(box, 'relative hover:opacity-90')}>
      {/* The link is stretched over the tile, and its name is just what can be read in it. */}
      <Link to={figure.to} aria-describedby={about} className="after:absolute after:inset-0">
        <div className="text-xs font-medium uppercase tracking-wide text-muted">{label}</div>
        <div
          className={cn(
            'mt-1 font-semibold',
            figure.value === null ? 'text-xl leading-9 text-muted' : 'text-3xl',
            figure.value !== null && figure.tone === 'danger' && 'text-danger',
            figure.value !== null && figure.tone === 'warn' && 'text-warn',
          )}
        >
          {value}
        </div>
      </Link>
      <div id={about} className="mt-1 space-y-1 text-xs text-muted">
        {meaning && <p>{meaning}</p>}
        {figure.note && <p>{figure.note}</p>}
      </div>
    </div>
  )
}
