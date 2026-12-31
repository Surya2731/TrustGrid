import { useEffect, useRef, useState } from 'react'
import { useKeepEvidence } from '@/api/incidents'
import type { IncidentDetail } from '@/api/incidents'
import { useAuth } from '@/auth/AuthProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Refused, TextArea } from './parts'

/** Keep one event with an incident, or say that it is kept. The buttons name the incident, so it
 *  is plain where the event goes. */
export function KeepEvidence({
  incident,
  eventId,
  what,
}: {
  incident: IncidentDetail
  eventId: string
  /** The event in a few words, to tell the buttons of a list apart. */
  what: string
}) {
  const { can } = useAuth()
  const keep = useKeepEvidence(incident)
  const [asking, setAsking] = useState(false)
  const [note, setNote] = useState('')
  const badge = useRef<HTMLSpanElement>(null)
  const kept = incident.evidence.some((e) => e.event_id === eventId)
  const justKept = kept && keep.isSuccess
  useEffect(() => {
    if (justKept) badge.current?.focus() // the form that had the focus is gone
  }, [justKept])

  if (kept)
    return (
      <span ref={badge} tabIndex={-1} className="mt-2 inline-block">
        <Badge tone="ok">kept as evidence</Badge>
      </span>
    )
  if (!can('incidents.manage')) return null
  if (!asking)
    return (
      <Button
        className="mt-2"
        aria-label={`Keep as evidence: ${what}`}
        onClick={() => setAsking(true)}
      >
        Keep as evidence
      </Button>
    )
  return (
    <form
      aria-label={`Keep as evidence: ${what}`}
      className="mt-2 space-y-2 rounded-md border border-border p-3"
      onSubmit={(e) => {
        e.preventDefault()
        keep.mutate({ eventId, note: note.trim() })
      }}
    >
      <TextArea
        autoFocus
        label="Note (optional)"
        maxLength={500}
        value={note}
        disabled={keep.isPending}
        onChange={(e) => setNote(e.target.value)}
      />
      {keep.isError && <Refused error={keep.error} />}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" variant="primary" disabled={keep.isPending}>
          Keep in {incident.reference}
        </Button>
        <Button
          onClick={() => {
            keep.reset()
            setAsking(false)
          }}
        >
          Cancel
        </Button>
      </div>
    </form>
  )
}
