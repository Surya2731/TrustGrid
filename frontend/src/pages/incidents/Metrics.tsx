import { Link } from 'react-router-dom'
import type { ReactNode } from 'react'
import { useIncidentMetrics } from '@/api/incidents'
import { Skeleton } from '@/components/ui/States'
import { pluralize } from '@/lib/format'
import { Problem } from './parts'
import { durationText } from './text'

function Tile({ label, value, note }: { label: string; value: string; note: ReactNode }) {
  return (
    <div className="rounded-lg border border-border bg-surface px-4 py-3">
      <dt className="text-xs font-semibold uppercase tracking-wide text-muted">{label}</dt>
      <dd className="mt-1 text-2xl font-semibold">{value}</dd>
      <dd className="text-xs text-muted">{note}</dd>
    </div>
  )
}

const link = 'text-accent underline'

export function Metrics() {
  const metrics = useIncidentMetrics()
  if (metrics.isPending) return <Skeleton rows={2} label="Loading incident numbers" />
  if (metrics.isError)
    return <Problem error={metrics.error} onRetry={() => void metrics.refetch()} />
  const m = metrics.data
  return (
    <dl className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
      <Tile
        label="Open incidents"
        value={m.open_incidents.toLocaleString()}
        note={
          <>
            Not closed yet, contained ones too.{' '}
            <Link to="/alerts" className={link}>
              {pluralize(m.open_alerts, 'open alert')}
            </Link>
          </>
        }
      />
      <Tile
        label="Critical"
        value={m.open_critical.toLocaleString()}
        note={
          <Link to="/incidents?severity=critical" className={link}>
            Show critical
          </Link>
        }
      />
      <Tile
        label="Unassigned"
        value={m.unassigned.toLocaleString()}
        note={
          <Link to="/incidents?assignee=none" className={link}>
            Show unassigned
          </Link>
        }
      />
      <Tile
        label="Time to detect"
        value={durationText(m.mttd_minutes)}
        note={
          m.mttd_minutes === null
            ? 'From the start of the attack to the first alert'
            : `From the start of the attack to the first alert, average of ${pluralize(m.detected, 'incident')}`
        }
      />
      <Tile
        label="Time to contain"
        value={durationText(m.mttr_minutes)}
        note={
          m.mttr_minutes === null
            ? 'From first alert to contained'
            : `From first alert to contained, average of ${pluralize(m.contained, 'incident')}`
        }
      />
    </dl>
  )
}
