import { useId, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useAlert, useOpenIncident, useUpdateAlert } from '@/api/incidents'
import type { StoredAlert } from '@/api/incidents'
import { useAuth } from '@/auth/AuthProvider'
import { Badge, SeverityBadge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { Skeleton } from '@/components/ui/States'
import { useOrganizationName } from '../incidents/hooks'
import { Problem, ReasonForm, Refused, Surfaces, Time, ZoneNote } from '../incidents/parts'
import { ALERT_STATUS } from '../incidents/text'
import { timelineLink } from '../timeline/link'
import { evidenceRows, labelOf, timelineTarget } from './text'

function Actions({ alert, onDismissed }: { alert: StoredAlert; onDismissed: () => void }) {
  const reason = useId()
  const navigate = useNavigate()
  const change = useUpdateAlert(alert)
  const incident = useOpenIncident()
  const [dismissing, setDismissing] = useState(false)
  const busy = change.isPending || incident.isPending
  const failed = [change, incident].find((m) => m.isError)
  const start = () => {
    change.reset()
    incident.reset()
  }
  return (
    <section aria-label="Actions" className="space-y-3">
      {dismissing ? (
        <ReasonForm
          label="Why is it dismissed?"
          missing="Give a reason, so others know why it was dismissed."
          submit="Dismiss alert"
          maxLength={500}
          busy={busy}
          onSubmit={(reason) =>
            change.mutate(
              { status: 'dismissed', reason },
              {
                onSuccess: () => {
                  setDismissing(false)
                  onDismissed()
                },
              },
            )
          }
          onCancel={() => {
            start()
            setDismissing(false)
          }}
        />
      ) : (
        <div className="flex flex-wrap gap-2">
          {alert.status === 'open' && (
            <Button
              variant="primary"
              disabled={busy}
              onClick={() => {
                start()
                change.mutate({ status: 'acknowledged' })
              }}
            >
              Acknowledge
            </Button>
          )}
          {alert.status !== 'dismissed' && (
            <Button
              disabled={busy}
              onClick={() => {
                start()
                setDismissing(true)
              }}
            >
              Dismiss
            </Button>
          )}
          {alert.status !== 'open' && (
            <Button
              disabled={busy}
              onClick={() => {
                start()
                change.mutate({ status: 'open' })
              }}
            >
              Reopen
            </Button>
          )}
          {!alert.incident_id && (
            <Button
              disabled={busy || alert.status === 'dismissed'}
              aria-describedby={alert.status === 'dismissed' ? reason : undefined}
              onClick={() => {
                start()
                incident.mutate(
                  { alerts: [alert] },
                  { onSuccess: (made) => void navigate(`/incidents?incident=${made.id}`) },
                )
              }}
            >
              Open an incident
            </Button>
          )}
        </div>
      )}
      {!alert.incident_id && alert.status === 'dismissed' && (
        <p id={reason} className="text-sm text-muted">
          A dismissed alert cannot open an incident: reopen it first.
        </p>
      )}
      {failed && <Refused error={failed.error} />}
    </section>
  )
}

function Details({ alert, onDismissed }: { alert: StoredAlert; onDismissed: () => void }) {
  const { can } = useAuth()
  const nameOf = useOrganizationName()
  const evidence = evidenceRows(alert.evidence)
  const label = labelOf(alert)
  const target = timelineTarget(alert)
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center gap-2" aria-live="polite">
        <SeverityBadge severity={alert.severity} />
        <Badge tone={ALERT_STATUS[alert.status].tone}>{ALERT_STATUS[alert.status].label}</Badge>
      </div>
      <p className="whitespace-pre-wrap text-sm wrap-anywhere">{alert.message}</p>
      {alert.status_reason && (
        <p className="rounded-md bg-surface-2 p-3 text-sm wrap-anywhere">
          <strong>Reason given: </strong>
          {alert.status_reason}
        </p>
      )}
      <ul className="space-y-1 text-sm" aria-label="Related">
        {/* "*" is a rule that looks at everyone at once: there is nobody to show. */}
        {can('timeline.read') && target && (
          <li>
            <Link
              className="text-accent underline wrap-anywhere"
              to={timelineLink({
                ...target,
                first: alert.first_seen,
                last: alert.last_seen,
                event: alert.event_ids[0],
                organization: nameOf && alert.organization_id,
              })}
            >
              See the timeline of {target.type === 'identity' ? label : target.entity} around it
            </Link>
          </li>
        )}
        {alert.incident_id && (
          <li>
            <Link className="text-accent underline" to={`/incidents?incident=${alert.incident_id}`}>
              Part of incident {alert.incident_reference}
            </Link>
          </li>
        )}
      </ul>
      {can('incidents.manage') && <Actions alert={alert} onDismissed={onDismissed} />}
      <section aria-label="Priority">
        <h3 className="mb-2 text-sm font-semibold">Priority {alert.priority} of 100</h3>
        {alert.priority_reasons.length === 0 ? (
          <p className="text-sm text-muted">No reasons were recorded.</p>
        ) : (
          <ul
            aria-label="Why this priority"
            className="divide-y divide-border rounded-md border border-border text-sm"
          >
            {alert.priority_reasons.map((r, n) => (
              <li key={n} className="flex justify-between gap-3 px-3 py-2">
                <span className="min-w-0 wrap-anywhere">{r.text}</span>
                <span className="whitespace-nowrap text-muted">
                  {r.points > 0 && '+'}
                  {r.points} points
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>
      <section aria-label="Evidence">
        <h3 className="mb-2 text-sm font-semibold">Evidence</h3>
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-2 text-sm">
          <dt className="text-muted">About</dt>
          <dd className="wrap-anywhere">
            {alert.entity === '*' ? 'Everyone together' : label}
            {alert.entity !== '*' && label !== alert.entity && (
              <span className="text-muted"> ({alert.entity})</span>
            )}
          </dd>
          <dt className="text-muted">Surfaces</dt>
          <dd>
            <Surfaces surfaces={alert.surfaces} />
          </dd>
          <dt className="text-muted">Sources</dt>
          <dd className="wrap-anywhere">{alert.sources.join(', ') || '—'}</dd>
          <dt className="text-muted">Events</dt>
          <dd>{alert.event_count.toLocaleString()}</dd>
          <dt className="text-muted">Times raised</dt>
          <dd>
            {alert.occurrences === 1
              ? 'Once'
              : `${alert.occurrences.toLocaleString()}, merged into this alert`}
          </dd>
          <dt className="text-muted">First seen</dt>
          <dd>
            <Time value={alert.first_seen} />
          </dd>
          <dt className="text-muted">Last seen</dt>
          <dd>
            <Time value={alert.last_seen} />
          </dd>
          <dt className="text-muted">Raised</dt>
          <dd>
            <Time value={alert.detected_at} />
          </dd>
          {evidence.map(([name, value]) => (
            <div key={name} className="contents">
              <dt className="max-w-40 text-muted wrap-anywhere">{name}</dt>
              <dd className="whitespace-pre-wrap wrap-anywhere">{value}</dd>
            </div>
          ))}
          <dt className="text-muted">Rule</dt>
          <dd className="wrap-anywhere">
            {alert.rule_id}, version {alert.rule_version}
          </dd>
          <dt className="text-muted">Technique</dt>
          <dd className="wrap-anywhere">{alert.technique}</dd>
          {alert.tactic && (
            <>
              <dt className="text-muted">Tactic</dt>
              <dd className="wrap-anywhere">{alert.tactic.replaceAll(/[-_]/g, ' ')}</dd>
            </>
          )}
          {alert.synthetic && (
            <>
              <dt className="text-muted">Data</dt>
              <dd>Synthetic demo data</dd>
            </>
          )}
        </dl>
      </section>
      <ZoneNote />
    </div>
  )
}

export function AlertDrawer({
  id,
  onClose,
  onDismissed,
  returnFocus,
}: {
  id: string
  onClose: () => void
  onDismissed: () => void
  returnFocus: () => HTMLElement | null
}) {
  const detail = useAlert(id)
  const nameOf = useOrganizationName()
  const a = detail.data
  return (
    <Dialog
      side
      open
      onOpenChange={(open) => !open && onClose()}
      returnFocus={returnFocus}
      title={a?.rule_name ?? 'Alert'}
      description={
        a ? [labelOf(a), nameOf?.(a.organization_id)].filter(Boolean).join(' · ') : undefined
      }
    >
      {detail.isPending ? (
        <Skeleton rows={6} label="Loading alert" />
      ) : detail.isError ? (
        <Problem
          error={detail.error}
          onRetry={() => void detail.refetch()}
          missing="There is no such alert here. It may belong to another organization, or its data was removed."
        />
      ) : (
        <Details alert={detail.data} onDismissed={onDismissed} />
      )}
    </Dialog>
  )
}
