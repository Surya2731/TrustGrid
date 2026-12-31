import { useEffect, useRef } from 'react'
import { Link } from 'react-router-dom'
import type { IncidentDetail, Timeline, TimelineEntry } from '@/api/incidents'
import { Badge } from '@/components/ui/Badge'
import { cn } from '@/lib/cn'
import { KeepEvidence } from '../incidents/KeepEvidence'
import { surfaceText } from '../incidents/text'
import { placeText, sourceText } from './text'
import { byDay, clockText } from './time'

const OUTCOME = { success: 'ok', failure: 'danger' } as const

interface PivotTo {
  href: (entity: string, type: string) => string
  /** Following it replaces the events, and the link with them. */
  onFollow: () => void
}

/** A device or address in an event leads to its own timeline, unless this is it. */
function Pivot({ value, type, to }: { value: string; type: string; to: PivotTo | null }) {
  return to ? (
    <Link
      className="text-accent underline"
      aria-label={`Timeline of ${value}`}
      to={to.href(value, type)}
      onClick={to.onFollow}
    >
      {value}
    </Link>
  ) : (
    <>{value}</>
  )
}

function Item({
  event: e,
  marked,
  self,
  pivot,
  incident,
}: {
  event: TimelineEntry
  marked: boolean
  self: string
  pivot: PivotTo
  incident?: IncidentDetail
}) {
  const item = useRef<HTMLLIElement>(null)
  useEffect(() => {
    if (marked) item.current?.scrollIntoView({ block: 'center' })
  }, [marked])
  const place = placeText(e.geo)
  const details: [string, React.ReactNode][] = [
    ['Source', `${sourceText(e.source_type)}, ${e.source_id}`],
  ]
  if (e.src_ip)
    details.push([
      'Address',
      <Pivot value={e.src_ip} type="ip" to={self === 'ip' ? null : pivot} />,
    ])
  if (place) details.push(['Place', place])
  if (e.device_id)
    details.push([
      'Device',
      <Pivot value={e.device_id} type="device" to={self === 'device' ? null : pivot} />,
    ])
  if (e.session_id) details.push(['Session', e.session_id])
  return (
    <li
      ref={item}
      className={cn(
        'relative rounded-md border bg-surface p-3 text-sm wrap-anywhere',
        marked ? 'border-accent' : 'border-border',
      )}
    >
      <span
        aria-hidden
        className="absolute -left-[1.4rem] top-4 size-2.5 rounded-full border-2 border-accent bg-surface"
      />
      <div className="flex flex-wrap items-center gap-2">
        <time dateTime={e.ts} title={new Date(e.ts).toISOString()} className="text-muted">
          {clockText(e.ts)}
        </time>
        <strong>{e.action.replaceAll('_', ' ')}</strong>
        <Badge tone={OUTCOME[e.outcome as keyof typeof OUTCOME] ?? 'neutral'}>{e.outcome}</Badge>
        <Badge tone="accent">{surfaceText(e.surface)}</Badge>
        {marked && <Badge tone="info">the event you came from</Badge>}
      </div>
      <p className="mt-1">
        {e.actor_name || e.actor_id}
        {e.actor_name && e.actor_name !== e.actor_id && (
          <span className="text-muted"> ({e.actor_id})</span>
        )}
        {e.target_id && (
          <>
            {' '}
            → {e.target_type && `${e.target_type.replaceAll('_', ' ')} `}
            {e.target_id}
          </>
        )}
      </p>
      <dl className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-xs">
        {details.map(([name, value]) => (
          <div key={name} className="flex min-w-0 gap-1">
            <dt className="text-muted">{name}</dt>
            <dd className="min-w-0">{value}</dd>
          </div>
        ))}
      </dl>
      {incident && (
        <KeepEvidence
          incident={incident}
          eventId={e.id}
          what={`${e.action.replaceAll('_', ' ')} at ${clockText(e.ts)}`}
        />
      )}
    </li>
  )
}

export function Events({
  timeline,
  highlight,
  organization,
  range,
  incident,
  onFollow,
}: {
  timeline: Timeline
  highlight: string
  organization: string
  range: { from: string; to: string }
  /** Opened from this incident: events can be kept in it. */
  incident?: IncidentDetail
  onFollow: () => void
}) {
  const href = (entity: string, type: string) => {
    const params = new URLSearchParams({ entity, type })
    if (range.from) params.set('from', range.from)
    if (range.to) params.set('to', range.to)
    if (organization) params.set('org', organization)
    if (incident) params.set('incident', incident.id)
    return `/timeline?${params}`
  }
  return (
    <div className="space-y-5">
      {byDay(timeline.items).map((group) => (
        <section key={group.day} aria-label={group.day}>
          <h3 className="mb-2 text-sm font-semibold">{group.day}</h3>
          <ol
            aria-label={`Events on ${group.day}`}
            className="ml-1.5 space-y-2 border-l-2 border-border pl-4"
          >
            {group.items.map((e) => (
              <Item
                key={e.id}
                event={e}
                marked={e.id === highlight}
                self={timeline.entity_type}
                pivot={{ href, onFollow }}
                incident={incident}
              />
            ))}
          </ol>
        </section>
      ))}
    </div>
  )
}
