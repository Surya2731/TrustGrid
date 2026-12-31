import { Eye, EyeOff, Minus } from 'lucide-react'
import { Link } from 'react-router-dom'
import type { IncidentDetail, IncidentSummary, IncidentSurface } from '@/api/incidents'
import { useAuth } from '@/auth/AuthProvider'
import { Badge } from '@/components/ui/Badge'
import { pluralize } from '@/lib/format'
import { Time } from './parts'
import { LABEL, exfilText } from './text'

/** What kind of attack it looks like. */
export function Labels({ labels }: { labels: IncidentSummary['labels'] }) {
  if (labels.length === 0) return null
  return (
    <ul aria-label="Kind of attack" className="flex flex-wrap gap-1">
      {labels.map((label) => (
        <li key={label}>
          <Badge tone="danger">{LABEL[label]}</Badge>
        </li>
      ))}
    </ul>
  )
}

const isBlind = (s: IncidentSurface) => !s.seen && !s.logs

/** From the first compromise to data leaving, against how fast the fastest attacks are. */
export function DataTheft({ incident: i }: { incident: IncidentDetail }) {
  const minutes = i.time_to_exfil_minutes ?? null
  const blind = i.surface_coverage.filter(isBlind).length
  return (
    <section aria-label="Time to data theft" className="rounded-md bg-surface-2 p-3 text-sm">
      <h3 className="text-xs text-muted">Time to data theft</h3>
      {minutes === null && i.exfiltrated_at ? (
        <>
          <p className="font-semibold">Unknown</p>
          <p>Data left, but nothing was seen before it, so nobody can say how long it took.</p>
          <p className="mt-1">
            <span className="text-muted">Data left</span> <Time value={i.exfiltrated_at} />
          </p>
        </>
      ) : minutes === null ? (
        <>
          <p className="font-semibold">No data theft seen</p>
          {blind > 0 && (
            <p className="mt-1 text-muted">
              That is no proof that none left: logs of {pluralize(blind, 'surface')} are missing.
            </p>
          )}
        </>
      ) : (
        <>
          <p className="text-lg font-semibold">{exfilText(minutes)}</p>
          <p>
            {i.faster_than_benchmark
              ? 'Faster than the 72-minute benchmark: only the fastest quarter of attacks are this quick.'
              : 'Not faster than the 72-minute benchmark, the time of the fastest quarter of attacks.'}
          </p>
          <dl className="mt-2 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1">
            <dt className="text-muted">First compromise</dt>
            <dd>
              <Time value={i.compromised_at ?? null} />
            </dd>
            <dt className="text-muted">Data left</dt>
            <dd>
              <Time value={i.exfiltrated_at ?? null} />
            </dd>
          </dl>
        </>
      )}
    </section>
  )
}

const seenAs = (s: IncidentSurface) =>
  s.seen
    ? { Icon: Eye, colour: 'text-accent', text: 'Seen in this incident' }
    : s.logs
      ? { Icon: Minus, colour: 'text-muted', text: 'Logs, nothing seen' }
      : { Icon: EyeOff, colour: 'text-warn', text: 'No logs: a blind spot' }

/** Every surface: where it was seen, where nothing was, and where nobody could look. */
export function SurfaceCoverage({ surfaces }: { surfaces: IncidentSurface[] }) {
  const { can } = useAuth()
  if (surfaces.length === 0) return null
  return (
    <section className="text-sm">
      <h3 className="mb-2 font-semibold">Surfaces</h3>
      <ul aria-label="Every surface" className="grid gap-x-6 gap-y-1.5 sm:grid-cols-2">
        {surfaces.map((s) => {
          const { Icon, colour, text } = seenAs(s)
          return (
            <li key={s.surface} className="flex items-start gap-2">
              <Icon size={16} aria-hidden className={`mt-0.5 shrink-0 ${colour}`} />
              <span className="min-w-0">
                <span className="font-medium">{s.label}</span>
                <span className="block text-xs text-muted">{text}</span>
              </span>
            </li>
          )
        })}
      </ul>
      {surfaces.some(isBlind) && (
        <p className="mt-2 text-xs text-muted">
          Without logs, nobody can say that nothing happened there.{' '}
          {can('rules.read') && (
            <Link to="/detection?tab=surfaces" className="text-accent underline">
              See what to connect
            </Link>
          )}
        </p>
      )}
    </section>
  )
}
