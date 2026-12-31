import { useEffect, useRef } from 'react'
import type { ApiError } from '@/api/client'
import type { ChangedField, IncidentDetail } from '@/api/incidents'
import { Time } from './parts'
import { INCIDENT_STATUS } from './text'

const facts = (i: IncidentDetail): Record<string, string> => ({
  Title: i.title,
  Status: INCIDENT_STATUS[i.status].label,
  Severity: i.severity,
  'Assigned to': i.assignee_email ?? 'nobody',
  Alerts: String(i.alert_count),
})

/** Somebody was quicker: what they changed, so that the person can decide again. Takes the focus,
 *  because the field that had it was locked while the change was sent. */
export function Changed({
  seen,
  now,
  error,
}: {
  seen: IncidentDetail
  now: IncidentDetail
  error: ApiError
}) {
  const box = useRef<HTMLDivElement>(null)
  useEffect(() => box.current?.focus(), [])
  const [before, after] = [facts(seen), facts(now)]
  const different = Object.keys(after).filter((name) => before[name] !== after[name])
  const by = (error.details as { changes?: ChangedField[] } | null)?.changes ?? []
  return (
    <div
      ref={box}
      role="alert"
      tabIndex={-1}
      className="wrap-anywhere rounded-md bg-warn-soft px-3 py-2 text-sm text-warn"
    >
      <p className="font-medium">
        This incident was changed while you were looking at it. Nothing of yours was saved.
      </p>
      {different.length > 0 && (
        <ul className="my-1 list-disc pl-5">
          {different.map((name) => (
            <li key={name}>
              {name}: {before[name]} → {after[name]}
            </li>
          ))}
        </ul>
      )}
      {by.map((c, n) => (
        <p key={n}>
          {c.text}, by {c.author_email ?? 'TRUSTGRID'}, <Time value={c.at} />
        </p>
      ))}
      <p>What you typed or picked is still here. Send it again if it still fits.</p>
    </div>
  )
}
