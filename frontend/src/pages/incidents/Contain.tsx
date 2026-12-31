import { useEffect, useRef } from 'react'
import { useContainIncident, useIncident } from '@/api/incidents'
import type { IncidentDetail } from '@/api/incidents'
import type { RunDetail, RunSummary } from '@/api/response'
import { useAuth } from '@/auth/AuthProvider'
import { Button } from '@/components/ui/Button'
import { contains, goesOn } from './hooks'
import { Refused } from './parts'

/** Containing is a judgement, so TRUSTGRID offers it and a person decides. */
export function ContainHint({
  run,
  incident,
  busy,
  onContain,
}: {
  run: RunSummary
  incident: IncidentDetail
  busy: boolean
  onContain: () => void
}) {
  return (
    <div className="flex flex-wrap items-center gap-3 rounded-md bg-info-soft px-3 py-2 text-sm text-info">
      <p className="wrap-anywhere min-w-0 flex-1 basis-56">
        {run.reference} {run.playbook_name} has finished, and {incident.reference} is still{' '}
        {incident.status === 'open' ? 'open' : 'being investigated'}. If the attack is contained,
        mark it as contained.
      </p>
      <Button disabled={busy} onClick={onContain}>
        Mark as contained
      </Button>
    </div>
  )
}

function Offer({ run, incident }: { run: RunDetail; incident: IncidentDetail }) {
  const contain = useContainIncident(incident)
  const said = useRef<HTMLParagraphElement>(null)
  const done = contain.isSuccess && incident.status === 'contained'
  useEffect(() => {
    if (done) said.current?.focus()
  }, [done])
  if (done)
    return (
      <p
        ref={said}
        role="status"
        tabIndex={-1}
        className="rounded-md bg-ok-soft px-3 py-2 text-sm text-ok focus:outline-none"
      >
        {incident.reference} is marked as contained.
      </p>
    )
  return (
    <>
      {contain.isError && <Refused error={contain.error} />}
      {goesOn(incident) && (
        <ContainHint
          run={run}
          incident={incident}
          busy={contain.isPending}
          onContain={() => contain.mutate(undefined)}
        />
      )}
    </>
  )
}

/** In the run itself: whoever watched it finish is still here, not at the incident. */
export function AfterRun({ run }: { run: RunDetail }) {
  const { can } = useAuth()
  const wanted = contains(run) && can('incidents.manage')
  const incident = useIncident((wanted && run.incident_id) || '', run.organization_id).data
  return wanted && incident ? <Offer run={run} incident={incident} /> : null
}
