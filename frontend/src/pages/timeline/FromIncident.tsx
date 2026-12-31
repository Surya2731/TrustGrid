import type { UseQueryResult } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { messageOf } from '@/api/client'
import type { IncidentDetail } from '@/api/incidents'
import { useAuth } from '@/auth/AuthProvider'
import { Button } from '@/components/ui/Button'

/** Says which incident the timeline was opened from, because events kept here go to it. */
export function FromIncident({
  incident,
  onLeave,
}: {
  incident: UseQueryResult<IncidentDetail>
  onLeave: () => void
}) {
  const { can } = useAuth()
  const manage = can('incidents.manage')
  const i = incident.data
  return (
    <section
      aria-label="Incident"
      className="mb-4 flex flex-wrap items-center gap-3 rounded-md bg-info-soft px-3 py-2 text-sm text-info"
    >
      <p className="min-w-0 wrap-anywhere" role="status">
        {i ? (
          <>
            {manage ? 'Events you keep go to' : 'Opened from'}{' '}
            <strong>
              {i.reference}, {i.title}
            </strong>
            .
          </>
        ) : incident.isError ? (
          `The incident this was opened from cannot be read: ${messageOf(incident.error)}`
        ) : (
          'Loading the incident this was opened from…'
        )}
      </p>
      {i && (
        <Link to={`/incidents?incident=${i.id}`} className="underline">
          Back to the incident
        </Link>
      )}
      <Button onClick={onLeave}>{manage && i ? 'Stop keeping events in it' : 'Dismiss'}</Button>
    </section>
  )
}
