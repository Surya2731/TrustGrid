import { Zap } from 'lucide-react'
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { ApiError } from '@/api/client'
import {
  useAddNote,
  useAssignees,
  useContainIncident,
  useIncident,
  useUpdateIncident,
} from '@/api/incidents'
import type { IncidentDetail, IncidentPatch, StoredAlert } from '@/api/incidents'
import { useAuth } from '@/auth/AuthProvider'
import { FileButtons } from '@/components/FileButtons'
import { Badge, SeverityBadge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { SelectField, TextField } from '@/components/ui/Field'
import { Skeleton } from '@/components/ui/States'
import { Tabs } from '@/components/ui/Tabs'
import { labelOf, timelineTarget } from '../alerts/text'
import { timelineLink } from '../timeline/link'
import { AlertEvents } from './AlertEvents'
import { BackToDemo } from './BackToDemo'
import { DataTheft, Labels, SurfaceCoverage } from './Attack'
import { Changed } from './Changed'
import { ContainHint } from './Contain'
import { useContainingRun, useOrganizationName } from './hooks'
import {
  Problem,
  RaisedSeverity,
  ReasonForm,
  Refused,
  Surfaces,
  TextArea,
  Time,
  ZoneNote,
} from './parts'
import { ALERT_STATUS, INCIDENT_STATUS, moveText, surfaceText } from './text'

function Assign({
  incident,
  busy,
  onAssign,
}: {
  incident: IncidentDetail
  busy: boolean
  /** `saved` is called once it is: until then what was picked stays picked. */
  onAssign: (id: string, saved: () => void) => void
}) {
  const { user } = useAuth()
  const people = useAssignees(incident.id, true)
  // An organization's own users can be told that the platform team has it, without who.
  const current = incident.assignee_id ?? (incident.assignee_email ? 'unnamed' : '')
  const [picked, setPicked] = useState<string | null>(null)
  if (people.isPending) return <Skeleton rows={1} label="Loading who it can be given to" />
  if (people.isError) return <Problem error={people.error} onRetry={() => void people.refetch()} />
  const chosen = picked ?? current
  // Someone who has it may no longer be on the list (they left, or their role changed).
  const known = people.data.some((p) => p.id === current)
  return (
    <form
      className="flex flex-wrap items-end gap-2"
      onSubmit={(e) => {
        e.preventDefault()
        onAssign(chosen, () => setPicked(null))
      }}
    >
      <SelectField
        className="min-w-0 flex-1 basis-48"
        label="Assigned to"
        value={chosen}
        disabled={busy}
        onChange={(e) => setPicked(e.target.value)}
      >
        <option value="">Nobody</option>
        {current && !known && (
          <option value={current}>{incident.assignee_email ?? 'Someone no longer listed'}</option>
        )}
        {people.data.map((p) => (
          <option key={p.id} value={p.id}>
            {p.email}
          </option>
        ))}
      </SelectField>
      <Button type="submit" disabled={busy || chosen === current}>
        Assign
      </Button>
      {user && user.id !== current && people.data.some((p) => p.id === user.id) && (
        <Button disabled={busy} onClick={() => onAssign(user.id, () => setPicked(null))}>
          Assign to me
        </Button>
      )}
    </form>
  )
}

function Rename({
  title,
  busy,
  onSave,
  onCancel,
}: {
  title: string
  busy: boolean
  onSave: (title: string) => void
  onCancel: () => void
}) {
  const [text, setText] = useState(title)
  const [tried, setTried] = useState(false)
  return (
    <form
      noValidate
      className="rounded-md border border-border p-3"
      onSubmit={(e) => {
        e.preventDefault()
        setTried(true)
        if (text.trim() === title) onCancel()
        else if (text.trim()) onSave(text.trim())
      }}
    >
      <TextField
        autoFocus
        required
        label="Title"
        maxLength={200}
        value={text}
        disabled={busy}
        onChange={(e) => setText(e.target.value)}
        error={tried && !text.trim() ? 'Give it a title.' : undefined}
      />
      <div className="mt-2 flex flex-wrap gap-2">
        <Button type="submit" variant="primary" disabled={busy}>
          Save title
        </Button>
        <Button onClick={onCancel}>Cancel</Button>
      </div>
    </form>
  )
}

function Actions({ incident }: { incident: IncidentDetail }) {
  const change = useUpdateIncident(incident)
  const contain = useContainIncident(incident)
  const run = useContainingRun(incident)
  const [form, setForm] = useState<'close' | 'rename' | null>(null)
  // As it was on the screen when a change was sent, to say what somebody else did in between.
  const [seen, setSeen] = useState(incident)
  const busy = change.isPending || contain.isPending
  const failed = [change, contain].find((m) => m.isError)?.error
  const start = () => {
    change.reset()
    contain.reset()
    setSeen(incident)
  }
  const save = (json: IncidentPatch, onSuccess?: () => void) => {
    start()
    change.mutate(json, { onSuccess })
  }
  const cancel = () => {
    start()
    setForm(null)
  }
  const moves = incident.next_statuses.filter((next) => !(run && next === 'contained'))
  return (
    <section aria-label="Actions" className="space-y-3">
      {run && (
        <ContainHint
          run={run}
          incident={incident}
          busy={busy}
          onContain={() => {
            start()
            contain.mutate(undefined)
          }}
        />
      )}
      {failed instanceof ApiError && failed.code === 'incident_changed' ? (
        <Changed seen={seen} now={incident} error={failed} />
      ) : (
        failed && <Refused error={failed} />
      )}
      {form === null && (
        <div className="flex flex-wrap gap-2">
          {moves.map((next, n) => (
            <Button
              key={next}
              variant={n === 0 && next !== 'closed' ? 'primary' : 'secondary'}
              disabled={busy}
              onClick={() => {
                if (next === 'closed') {
                  start()
                  setForm('close')
                } else save({ status: next })
              }}
            >
              {moveText(incident.status, next)}
            </Button>
          ))}
          <Button
            disabled={busy}
            onClick={() => {
              start()
              setForm('rename')
            }}
          >
            Rename
          </Button>
        </div>
      )}
      {form === 'close' && (
        <ReasonForm
          label="How was it resolved?"
          missing="Say how it was resolved before closing it."
          submit="Close incident"
          maxLength={2000}
          busy={busy}
          over={
            !busy && !incident.next_statuses.includes('closed')
              ? 'It is closed already. What you typed was not saved: you can still add it as a note.'
              : null
          }
          onSubmit={(resolution) => save({ status: 'closed', resolution }, () => setForm(null))}
          onCancel={cancel}
        />
      )}
      {form === 'rename' && (
        <Rename
          title={incident.title}
          busy={busy}
          onSave={(title) => save({ title }, () => setForm(null))}
          onCancel={cancel}
        />
      )}
      <Assign
        incident={incident}
        busy={busy}
        onAssign={(assignee_id, saved) => save({ assignee_id }, saved)}
      />
    </section>
  )
}

/** One name the incident is about, linked to a timeline when there is one to show. */
function Entity({
  name,
  incident,
  scope,
}: {
  name: string
  incident: IncidentDetail
  scope: string | null
}) {
  const { can } = useAuth()
  // The names come from the alerts, which know what the timeline can look up.
  const alert = incident.alerts.find((a) => labelOf(a) === name)
  const target = alert ? timelineTarget(alert) : { entity: name }
  if (!target || !can('timeline.read')) return <>{name}</>
  return (
    <>
      <Link
        className="text-accent underline"
        aria-label={`Timeline of ${name}`}
        to={timelineLink({
          ...target,
          first: incident.first_seen,
          last: incident.last_seen,
          organization: scope,
          incident: incident.id,
        })}
      >
        {name}
      </Link>
      {(target.type === 'device' || target.type === 'ip') && (
        <span className="text-muted">
          {' '}
          (opens its {target.type === 'ip' ? 'address' : 'device'}, {target.entity})
        </span>
      )}
    </>
  )
}

function Summary({ incident, scope }: { incident: IncidentDetail; scope: string | null }) {
  return (
    <div className="space-y-4">
      <p className="whitespace-pre-wrap text-sm wrap-anywhere">{incident.summary}</p>
      <DataTheft incident={incident} />
      <SurfaceCoverage surfaces={incident.surface_coverage} />
      {incident.resolution && (
        <div className="rounded-md bg-surface-2 p-3 text-sm">
          <h3 className="font-semibold">Resolution</h3>
          <p className="mt-1 whitespace-pre-wrap wrap-anywhere">{incident.resolution}</p>
        </div>
      )}
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-2 text-sm">
        <dt className="text-muted">About</dt>
        <dd>
          {incident.entities.length === 0 ? (
            <span className="text-muted">Nothing recorded</span>
          ) : (
            <ul className="space-y-1">
              {incident.entities.map((entity) => (
                <li key={entity} className="wrap-anywhere">
                  <Entity name={entity} incident={incident} scope={scope} />
                </li>
              ))}
            </ul>
          )}
        </dd>
        <dt className="text-muted">Priority</dt>
        <dd>{incident.priority} of 100</dd>
        <dt className="text-muted">First seen</dt>
        <dd>
          <Time value={incident.first_seen} />
        </dd>
        <dt className="text-muted">Last seen</dt>
        <dd>
          <Time value={incident.last_seen} />
        </dd>
        <dt className="text-muted">Opened</dt>
        <dd className="wrap-anywhere">
          <Time value={incident.opened_at} /> by {incident.created_by ?? 'TRUSTGRID'}
        </dd>
        {incident.contained_at && (
          <>
            <dt className="text-muted">Contained</dt>
            <dd>
              <Time value={incident.contained_at} />
            </dd>
          </>
        )}
        {incident.closed_at && (
          <>
            <dt className="text-muted">Closed</dt>
            <dd>
              <Time value={incident.closed_at} />
            </dd>
          </>
        )}
        <dt className="text-muted">Assigned to</dt>
        <dd className="wrap-anywhere">{incident.assignee_email ?? 'Nobody'}</dd>
        {incident.synthetic && (
          <>
            <dt className="text-muted">Data</dt>
            <dd>Synthetic demo data</dd>
          </>
        )}
      </dl>
    </div>
  )
}

function AlertRow({ incident, alert: a }: { incident: IncidentDetail; alert: StoredAlert }) {
  const [open, setOpen] = useState(false)
  return (
    <li className="rounded-md border border-border p-3 text-sm wrap-anywhere">
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={a.severity} />
        <Link to={`/alerts?alert=${a.id}`} className="font-medium text-accent underline">
          {a.rule_name}
        </Link>
        <Badge tone={ALERT_STATUS[a.status].tone}>{ALERT_STATUS[a.status].label}</Badge>
      </div>
      <p className="mt-1">{a.message}</p>
      <p className="mt-1 text-xs text-muted">
        <Time value={a.first_seen} /> · {labelOf(a)}
      </p>
      {a.event_ids.length > 0 && (
        <Button
          className="mt-2"
          aria-expanded={open}
          aria-label={`${open ? 'Hide' : 'Show'} the events of ${a.rule_name}`}
          onClick={() => setOpen(!open)}
        >
          {open ? 'Hide the events' : 'Show the events'}
        </Button>
      )}
      {open && <AlertEvents incident={incident} alert={a} />}
    </li>
  )
}

function Alerts({ incident }: { incident: IncidentDetail }) {
  if (incident.alerts.length === 0)
    return <p className="text-sm text-muted">No alerts belong to it.</p>
  const rest = new URLSearchParams({ status: 'all' })
  // The Alerts page cannot filter by incident, only by who an alert is about.
  if (incident.entities.length === 1) rest.set('entity', incident.entities[0]!)
  return (
    <>
      {incident.alert_count > incident.alerts.length && (
        <p className="mb-3 rounded-md bg-surface-2 p-3 text-sm">
          Only the {incident.alerts.length.toLocaleString()} most urgent of its{' '}
          {incident.alert_count.toLocaleString()} alerts are listed here. The rest are on the{' '}
          <Link to={`/alerts?${rest}`} className="text-accent underline">
            Alerts page
          </Link>
          , where the Incident column says {incident.reference}.
        </p>
      )}
      <ul aria-label="Alerts" className="space-y-2">
        {incident.alerts.map((a) => (
          <AlertRow key={a.id} incident={incident} alert={a} />
        ))}
      </ul>
    </>
  )
}

function Activity({ incident }: { incident: IncidentDetail }) {
  const { can } = useAuth()
  const add = useAddNote(incident)
  const [text, setText] = useState('')
  return (
    <div className="space-y-4">
      {incident.activity.length === 0 ? (
        <p className="text-sm text-muted">Nothing has happened yet.</p>
      ) : (
        <ol aria-label="Activity" className="space-y-3 border-l-2 border-border pl-4">
          {incident.activity.map((a) => (
            <li key={a.id} className="text-sm wrap-anywhere">
              <p className="text-xs text-muted">
                <Time value={a.at} /> · {a.author_email ?? 'TRUSTGRID'}
                {a.kind === 'note' && ' · note'}
              </p>
              <p className="whitespace-pre-wrap">{a.text}</p>
            </li>
          ))}
        </ol>
      )}
      {can('incidents.manage') && (
        <form
          onSubmit={(e) => {
            e.preventDefault()
            if (text.trim()) add.mutate(text.trim(), { onSuccess: () => setText('') })
          }}
        >
          <TextArea
            label="Add a note"
            maxLength={5000}
            value={text}
            disabled={add.isPending}
            onChange={(e) => setText(e.target.value)}
          />
          {add.isError && <Refused error={add.error} />}
          <Button type="submit" className="mt-2" disabled={add.isPending || !text.trim()}>
            Add note
          </Button>
        </form>
      )}
    </div>
  )
}

function Evidence({ incident, scope }: { incident: IncidentDetail; scope: string | null }) {
  const { can } = useAuth()
  if (incident.evidence.length === 0)
    return <p className="text-sm text-muted">No events have been kept as evidence.</p>
  return (
    <ul aria-label="Evidence" className="space-y-2">
      {incident.evidence.map((e) => (
        <li key={e.id} className="rounded-md border border-border p-3 text-sm wrap-anywhere">
          <p className="text-xs text-muted">
            <Time value={e.ts} /> · {surfaceText(e.surface)} · {e.source_id}
          </p>
          <p className="mt-1">
            <strong>{e.actor}</strong> {e.action.replaceAll('_', ' ')}
            {e.target && <> on {e.target}</>} ({e.outcome})
          </p>
          {e.note && <p className="mt-1 whitespace-pre-wrap">{e.note}</p>}
          <p className="mt-1 text-xs text-muted">
            Kept by {e.added_by ?? 'TRUSTGRID'}, <Time value={e.added_at} />
          </p>
          {can('timeline.read') && (
            <Link
              className="text-accent underline"
              aria-label={`See it in the timeline: ${e.action.replaceAll('_', ' ')} by ${e.actor}`}
              to={timelineLink({
                entity: e.actor,
                first: e.ts,
                event: e.event_id,
                organization: scope,
                incident: incident.id,
              })}
            >
              See it in the timeline
            </Link>
          )}
        </li>
      ))}
    </ul>
  )
}

/** The whole case as a file. The names of files come from the server, made from the reference. */
function Report({ incident }: { incident: IncidentDetail }) {
  const { can } = useAuth()
  if (!can('reports.export')) return null
  const file = (label: string, format: 'pdf' | 'md') => ({
    label,
    request: {
      path: `/incidents/${incident.id}/report`,
      query: { format },
      fallback: `incident-report.${format}`,
      organization: incident.organization_id,
    },
  })
  return (
    <section aria-label="Report">
      <FileButtons
        className="max-w-none"
        files={[file('Report as PDF', 'pdf'), file('Report as Markdown', 'md')]}
        note={
          incident.status !== 'closed' &&
          'This incident is not closed, so the report is marked “not final”.'
        }
      />
    </section>
  )
}

function Details({ incident }: { incident: IncidentDetail }) {
  const { can } = useAuth()
  const nameOf = useOrganizationName()
  const [tab, setTab] = useState('summary')
  const scope = nameOf && incident.organization_id
  // New alerts can move a contained incident back. Whoever contained it should see why.
  const lastMove = incident.activity.findLast((a) => a.kind === 'status')
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start gap-x-6 gap-y-3 text-sm">
        <div>
          <h3 className="mb-1 text-xs text-muted">Severity</h3>
          <RaisedSeverity
            base={incident.base_severity}
            severity={incident.severity}
            surfaces={incident.surfaces.length}
          />
        </div>
        <div aria-live="polite">
          <h3 className="mb-1 text-xs text-muted">Status</h3>
          <Badge tone={INCIDENT_STATUS[incident.status].tone}>
            {INCIDENT_STATUS[incident.status].label}
          </Badge>
          {lastMove && !lastMove.author_email && (
            <p className="mt-1 max-w-64 text-xs text-muted wrap-anywhere">
              Moved by TRUSTGRID: {lastMove.text}
            </p>
          )}
        </div>
        <div>
          <h3 className="mb-1 text-xs text-muted">Seen on</h3>
          <Surfaces surfaces={incident.surfaces} />
        </div>
        {incident.labels.length > 0 && (
          <div>
            <h3 className="mb-1 text-xs text-muted">Looks like</h3>
            <Labels labels={incident.labels} />
          </div>
        )}
      </div>
      {can('response.read') && (
        <div className="flex flex-wrap items-center gap-4 text-sm">
          {can('response.run') && (
            <Link
              to={`/response?incident=${incident.id}&start=yes`}
              className="inline-flex min-h-9 items-center gap-2 rounded-md bg-accent px-3.5 font-medium text-accent-contrast hover:opacity-90"
            >
              <Zap size={16} aria-hidden /> Respond
            </Link>
          )}
          <Link to={`/response?incident=${incident.id}`} className="text-accent underline">
            Playbook runs
          </Link>
        </div>
      )}
      {can('incidents.manage') && <Actions incident={incident} />}
      <Report incident={incident} />
      <Tabs
        label="Incident details"
        value={tab}
        onValueChange={setTab}
        tabs={[
          {
            value: 'summary',
            label: 'Summary',
            content: <Summary incident={incident} scope={scope} />,
          },
          {
            value: 'alerts',
            label: 'Alerts',
            count: incident.alert_count,
            content: <Alerts incident={incident} />,
          },
          {
            value: 'activity',
            label: 'Activity',
            count: incident.activity.length,
            content: <Activity incident={incident} />,
          },
          {
            value: 'evidence',
            label: 'Evidence',
            count: incident.evidence.length,
            content: <Evidence incident={incident} scope={scope} />,
          },
        ]}
      />
      <ZoneNote />
    </div>
  )
}

export function IncidentDrawer({
  id,
  onClose,
  returnFocus,
}: {
  id: string
  onClose: () => void
  returnFocus: () => HTMLElement | null
}) {
  const detail = useIncident(id)
  const nameOf = useOrganizationName()
  const i = detail.data
  return (
    <Dialog
      side
      open
      onOpenChange={(open) => !open && onClose()}
      returnFocus={returnFocus}
      title={i?.title ?? 'Incident'}
      description={
        i ? [i.reference, nameOf?.(i.organization_id)].filter(Boolean).join(' · ') : undefined
      }
    >
      <BackToDemo />
      {detail.isPending ? (
        <Skeleton rows={6} label="Loading incident" />
      ) : detail.isError ? (
        <Problem
          error={detail.error}
          onRetry={() => void detail.refetch()}
          missing="There is no such incident here. It may belong to another organization, or its data was removed."
        />
      ) : (
        <Details incident={detail.data} />
      )}
    </Dialog>
  )
}
