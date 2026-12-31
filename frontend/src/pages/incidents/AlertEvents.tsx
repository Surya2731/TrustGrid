import { useTimeline } from '@/api/incidents'
import type { IncidentDetail, StoredAlert } from '@/api/incidents'
import { useAuth } from '@/auth/AuthProvider'
import { Skeleton } from '@/components/ui/States'
import { pluralize } from '@/lib/format'
import { timelineTarget } from '../alerts/text'
import { KeepEvidence } from './KeepEvidence'
import { Problem, Time } from './parts'

/** The events of one alert. An alert carries only their ids, so what each one says is read from
 *  the timeline of who the alert is about, over the time the alert covers. */
export function AlertEvents({ incident, alert }: { incident: IncidentDetail; alert: StoredAlert }) {
  const { can } = useAuth()
  const target = can('timeline.read') ? timelineTarget(alert) : null
  const timeline = useTimeline({
    entity: target?.entity ?? '',
    type: target?.type ?? '',
    from: alert.first_seen,
    to: alert.last_seen,
    sources: [],
    order: 'asc',
    aliases: true,
    page: 1,
    pageSize: 500,
    organization: incident.organization_id,
  })
  if (target && timeline.isPending) return <Skeleton rows={2} label="Loading its events" />
  const known = new Map(timeline.data?.items.map((e) => [e.id, e]))
  return (
    <div className="mt-2 space-y-2">
      {target && timeline.isError && (
        <Problem
          error={timeline.error}
          onRetry={() => void timeline.refetch()}
          missing="The details of its events could not be looked up."
        />
      )}
      {alert.event_count > alert.event_ids.length && (
        <p className="text-xs text-muted">
          {alert.event_ids.length} of its {pluralize(alert.event_count, 'event')} are listed.
        </p>
      )}
      <ol aria-label={`Events of ${alert.rule_name}`} className="space-y-2">
        {alert.event_ids.map((id, n) => {
          const e = known.get(id)
          const action = e?.action.replaceAll('_', ' ')
          return (
            <li key={id} className="border-l-2 border-border pl-3">
              {e ? (
                <>
                  <p className="text-xs text-muted">
                    <Time value={e.ts} /> · {e.source_id}
                  </p>
                  <p>
                    <strong>{e.actor_name || e.actor_id}</strong> {action}
                    {e.target_id && <> on {e.target_id}</>} ({e.outcome})
                  </p>
                </>
              ) : (
                <p className="text-muted">Event {n + 1}. Its details could not be found.</p>
              )}
              <KeepEvidence
                incident={incident}
                eventId={id}
                what={
                  e
                    ? `${action} by ${e.actor_name || e.actor_id}, event ${n + 1}`
                    : `event ${n + 1}`
                }
              />
            </li>
          )
        })}
      </ol>
    </div>
  )
}
