import { useState } from 'react'
import { useIncident, useIncidents } from '@/api/incidents'
import type { IncidentSummary } from '@/api/incidents'
import { reaches, useLiveConnections } from '@/api/live'
import { usePlaybooks, useStartRun } from '@/api/response'
import type { PlaybookList, RunDetail } from '@/api/response'
import { useStop } from '@/api/stop'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { SelectField } from '@/components/ui/Field'
import { Skeleton } from '@/components/ui/States'
import { useTarget } from '../detection/hooks'
import { useOrganizationName } from '../incidents/hooks'
import { Problem, Refused } from '../incidents/parts'
import { AlreadyWaiting, SwitchTo } from './parts'
import { FULL_RUN, NO_FULL_RUN } from './text'

const LISTED = 100
const nameOf = (i: IncidentSummary) => `${i.reference} · ${i.title}`

/** Any open incident, the most urgent first. */
function PickIncident({
  picked,
  onPick,
}: {
  picked: IncidentSummary | null
  onPick: (incident: IncidentSummary | null) => void
}) {
  const incidents = useIncidents({ active: true, sort: 'priority', page: 1, page_size: LISTED })
  const organizationOf = useOrganizationName()
  if (incidents.isPending) return <Skeleton rows={1} label="Loading incidents" />
  if (incidents.isError)
    return <Problem error={incidents.error} onRetry={() => void incidents.refetch()} />
  const { items, total } = incidents.data
  return (
    <div>
      <SelectField
        label="Incident"
        value={picked?.id ?? ''}
        onChange={(e) => onPick(items.find((i) => i.id === e.target.value) ?? null)}
      >
        <option value="">Choose an incident</option>
        {items.map((i) => (
          <option key={i.id} value={i.id}>
            {[nameOf(i), organizationOf?.(i.organization_id)].filter(Boolean).join(' · ')}
          </option>
        ))}
      </SelectField>
      {total > items.length && (
        <p className="mt-1 text-xs text-muted">
          The {items.length} most urgent are listed. For another one, open it and press Respond.
        </p>
      )}
    </div>
  )
}

function Form({
  list,
  incident,
  playbookId,
  onStarted,
  onCancel,
}: {
  list: PlaybookList
  /** The one it was opened for; otherwise one has to be chosen. */
  incident: IncidentSummary | null
  playbookId: string
  onStarted: (run: RunDetail) => void
  onCancel: () => void
}) {
  const start = useStartRun()
  const [picked, setPicked] = useState(incident)
  const [picking, setPicking] = useState(incident === null)
  const [chosen, setChosen] = useState(playbookId)
  const [full, setFull] = useState(false)
  const connections = useLiveConnections()
  // Real systems belong to one organization: the one of the incident.
  const offersLive = picked !== null && reaches(connections.data, picked.organization_id)
  const [wantsLive, setWantsLive] = useState(false)
  const live = wantsLive && offersLive
  const [tried, setTried] = useState(false)
  const usable = list.items.filter((p) => !p.problem)
  const playbook = usable.find((p) => p.id === chosen)
  const stopped = useStop().data?.stopped === true
  const mayBeFull = list.action_mode !== 'dry_run' && !stopped
  // A run that changes real systems is asked for from its finished dry run, never from here.
  const dryRun = live || !(full && mayBeFull)
  const ready = picked !== null && playbook !== undefined
  return (
    <form
      noValidate
      className="space-y-4 text-sm"
      onSubmit={(e) => {
        e.preventDefault()
        setTried(true)
        if (!ready) return
        start.mutate(
          {
            playbookId: playbook.id,
            incidentId: picked.id,
            organization: picked.organization_id,
            dryRun,
            live,
          },
          { onSuccess: onStarted },
        )
      }}
    >
      {picking ? (
        <PickIncident picked={picked} onPick={setPicked} />
      ) : (
        <div>
          <p className="wrap-anywhere font-medium">{picked && nameOf(picked)}</p>
          <button
            type="button"
            className="text-accent underline"
            onClick={() => {
              setPicked(null)
              setPicking(true)
            }}
          >
            Choose another incident
          </button>
        </div>
      )}
      <div>
        <SelectField
          label="Playbook"
          value={playbook?.id ?? ''}
          onChange={(e) => setChosen(e.target.value)}
        >
          <option value="">Choose a playbook</option>
          {usable.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </SelectField>
        {playbook && (
          <p className="wrap-anywhere mt-1 text-xs text-muted">
            {playbook.description} Meant for: {playbook.trigger}
          </p>
        )}
      </div>
      {offersLive && (
        <fieldset className="space-y-2">
          <legend className="mb-1 font-medium">Where</legend>
          <label className="flex items-start gap-2">
            <input
              type="radio"
              name="where"
              className="mt-1"
              checked={!live}
              onChange={() => setWantsLive(false)}
            />
            <span>
              Simulated systems
              <span className="block text-xs text-muted">No real account is read or changed.</span>
            </span>
          </label>
          <label className="flex items-start gap-2">
            <input
              type="radio"
              name="where"
              className="mt-1"
              checked={live}
              onChange={() => setWantsLive(true)}
            />
            <span>
              Real systems: dry run, nothing is changed
              <span className="block text-xs text-muted">
                Reads the connected systems and shows what a run would change there. Once it has
                finished, you can ask for the run itself from it.
              </span>
            </span>
          </label>
        </fieldset>
      )}
      {!live && (
        <fieldset className="space-y-2">
          <legend className="mb-1 font-medium">How</legend>
          <label className="flex items-start gap-2">
            <input
              type="radio"
              name="how"
              className="mt-1"
              checked={dryRun}
              onChange={() => setFull(false)}
            />
            <span>
              Dry run on simulated systems
              <span className="block text-xs text-muted">
                Shows each step and its target, and changes nothing.
              </span>
            </span>
          </label>
          {mayBeFull ? (
            <label className="flex items-start gap-2">
              <input
                type="radio"
                name="how"
                className="mt-1"
                checked={!dryRun}
                onChange={() => setFull(true)}
              />
              <span>
                Full run on simulated systems
                <span className="block text-xs text-muted">{FULL_RUN}</span>
              </span>
            </label>
          ) : (
            <p className="text-xs text-muted">
              A full run is not offered:{' '}
              {stopped ? 'all containment is stopped, for every organization.' : NO_FULL_RUN}
            </p>
          )}
        </fieldset>
      )}
      {picked && playbook && (
        <AlreadyWaiting
          incidentId={picked.id}
          organizationId={picked.organization_id}
          playbookId={playbook.id}
        />
      )}
      {tried && !ready && (
        <p role="alert" className="text-danger">
          Choose an incident and a playbook.
        </p>
      )}
      {start.isError && <Refused error={start.error} />}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" variant="primary" disabled={start.isPending}>
          {start.isPending
            ? 'Asking…'
            : live
              ? 'Start the dry run on real systems'
              : dryRun
                ? 'Start the dry run'
                : 'Ask for the full run'}
        </Button>
        <Button onClick={onCancel}>Cancel</Button>
      </div>
    </form>
  )
}

/** Choose what to do about an incident. A dry run comes first unless someone asks otherwise. */
export function StartRun({
  incidentId,
  playbookId,
  onIncident,
  onStarted,
  onClose,
}: {
  incidentId: string
  playbookId: string
  /** Staff who look at every organization choose the incident first: it says which one it is. */
  onIncident: (id: string) => void
  onStarted: (run: RunDetail) => void
  onClose: () => void
}) {
  const playbooks = usePlaybooks()
  const incident = useIncident(incidentId)
  const { needsOrganization } = useTarget()
  const waiting = playbooks.isPending || (incidentId !== '' && incident.isPending)
  return (
    <Dialog
      open
      onOpenChange={(open) => !open && onClose()}
      title="Respond to an incident"
      description="Run a playbook: a fixed list of steps that contains an attack."
    >
      {waiting ? (
        <Skeleton rows={4} label="Loading what can be run" />
      ) : playbooks.isError ? (
        <Problem error={playbooks.error} onRetry={() => void playbooks.refetch()} />
      ) : incident.isError ? (
        <Problem
          error={incident.error}
          onRetry={() => void incident.refetch()}
          missing="There is no such incident here. It may belong to another organization, or its data was removed."
        />
      ) : needsOrganization && incident.data ? (
        <SwitchTo organizationId={incident.data.organization_id} what={nameOf(incident.data)} />
      ) : needsOrganization ? (
        <div className="space-y-2 text-sm">
          <PickIncident picked={null} onPick={(picked) => picked && onIncident(picked.id)} />
          <p className="text-muted">The run is asked for in the organization of the incident.</p>
        </div>
      ) : (
        <Form
          list={playbooks.data}
          incident={incident.data ?? null}
          playbookId={playbookId}
          onStarted={onStarted}
          onCancel={onClose}
        />
      )}
    </Dialog>
  )
}
