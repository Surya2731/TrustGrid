import { useRef, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { useAlerts, useOpenIncident, useRunDetection } from '@/api/incidents'
import type { DetectionRun, StoredAlert } from '@/api/incidents'
import { useAuth } from '@/auth/AuthProvider'
import { Badge, SeverityBadge } from '@/components/ui/Badge'
import { ExportButton } from '@/components/ExportButton'
import { Button } from '@/components/ui/Button'
import { PageHeader } from '@/components/ui/Card'
import { SelectField, TextField } from '@/components/ui/Field'
import { Pagination } from '@/components/ui/Pagination'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { formatDateTime, pluralize } from '@/lib/format'
import { AlertDrawer } from './alerts/AlertDrawer'
import { Triage, TriageResult } from './alerts/Bulk'
import type { Triaged } from './alerts/Bulk'
import { labelOf } from './alerts/text'
import { useFilters, useOrganizationName, usePastTheEnd } from './incidents/hooks'
import { Problem, Refused, SearchBox, Surfaces, Time, ZoneNote } from './incidents/parts'
import { ALERT_STATUS, SEVERITIES } from './incidents/text'

const PAGE_SIZE = 25
const MOST = 100 // alerts the server takes at once
const STATUSES = ['all', 'acknowledged', 'dismissed'] as const

function RunResult({ run }: { run: DetectionRun }) {
  const found = run.new_alerts + run.updated_alerts + run.new_incidents + run.updated_incidents
  return (
    <p role="status" className="mb-4 rounded-md bg-info-soft px-3 py-2 text-sm text-info">
      Looked at {pluralize(run.scanned_events, 'event')} from {formatDateTime(run.since)} to{' '}
      {formatDateTime(run.until)}.{' '}
      {found === 0
        ? 'Nothing new was found.'
        : `${pluralize(run.new_alerts, 'new alert')}, ${run.updated_alerts.toLocaleString()} updated; ${pluralize(run.new_incidents, 'new incident')}, ${run.updated_incidents.toLocaleString()} updated.`}
      {run.truncated && ' There were more events than one run reads, so the oldest were left out.'}
    </p>
  )
}

/** Shown while alerts are ticked: turn them into one incident, or judge them together. */
function Chosen({
  chosen,
  onClear,
  onTriaged,
}: {
  chosen: StoredAlert[]
  onClear: () => void
  onTriaged: (result: Triaged) => void
}) {
  const problem =
    new Set(chosen.map((a) => a.organization_id)).size > 1
      ? 'These alerts belong to different organizations. Choose those of one.'
      : chosen.length > MOST
        ? `At most ${MOST} alerts can be handled together.`
        : null
  return (
    <section
      aria-label="Selected alerts"
      className="mb-4 space-y-3 rounded-md border border-border bg-surface p-3"
    >
      <div className="flex flex-wrap items-center gap-2">
        <p role="status" className="mr-auto text-sm font-medium">
          {pluralize(chosen.length, 'alert')} selected
        </p>
        <Triage chosen={chosen} blocked={problem !== null} onDone={onTriaged} />
        <Button onClick={onClear}>Clear the selection</Button>
      </div>
      {problem && <p className="text-sm text-danger">{problem}</p>}
      <OpenIncident chosen={chosen} blocked={problem !== null} />
    </section>
  )
}

function OpenIncident({ chosen, blocked }: { chosen: StoredAlert[]; blocked: boolean }) {
  const navigate = useNavigate()
  const open = useOpenIncident()
  const [title, setTitle] = useState('')
  const taken = chosen.filter((a) => a.incident_id).length
  return (
    <form
      aria-label="Open an incident"
      onSubmit={(e) => {
        e.preventDefault()
        open.mutate(
          { alerts: chosen, title: title.trim() },
          { onSuccess: (made) => void navigate(`/incidents?incident=${made.id}`) },
        )
      }}
    >
      <div className="flex flex-wrap items-end gap-2">
        <TextField
          className="min-w-0 flex-1 basis-56"
          label="Title (optional)"
          placeholder="Named after its alerts if left empty"
          maxLength={200}
          value={title}
          onChange={(e) => setTitle(e.target.value)}
        />
        <Button type="submit" variant="primary" disabled={open.isPending || blocked || taken > 0}>
          Open an incident from {pluralize(chosen.length, 'alert')}
        </Button>
      </div>
      {taken > 0 && (
        <p className="mt-2 text-sm text-muted">
          {taken} of these {taken === 1 ? 'is' : 'are'} part of an incident already, so a new one
          cannot be opened from this choice.
        </p>
      )}
      {open.isError && (
        <div className="mt-2">
          <Refused error={open.error} />
        </div>
      )}
    </form>
  )
}

export function AlertsPage() {
  const { can } = useAuth()
  const manage = can('incidents.manage')
  const nameOf = useOrganizationName()
  const { get, pick, page, set, close, href } = useFilters()
  const list = useRef<HTMLElement>(null)
  const [chosen, setChosen] = useState<StoredAlert[]>([])
  const [triaged, setTriaged] = useState<Triaged | null>(null)
  // Without a choice, only what nobody has looked at yet.
  const status = pick('status', STATUSES)
  const severity = pick('severity', SEVERITIES)
  const entity = get('entity')
  const rule = get('rule')
  const sort = pick('sort', ['newest'])
  const open = get('alert')
  const run = useRunDetection()

  const wanted = status === '' ? 'open' : status === 'all' ? undefined : status
  const result = useAlerts({
    page,
    page_size: PAGE_SIZE,
    status: wanted,
    severity,
    entity: entity.trim(),
    rule_id: rule.trim(),
    sort: sort || 'priority',
  })
  // A ticked alert may since have been dismissed, or joined an incident by detection.
  const ready = chosen
    .map((c) => result.data?.items.find((a) => a.id === c.id) ?? c)
    .filter((a) => a.status !== 'dismissed')
  const choose = (next: StoredAlert[]) => {
    setTriaged(null)
    setChosen(next)
  }
  const pickable = result.data?.items.filter((a) => a.status !== 'dismissed') ?? []
  const isChosen = (a: StoredAlert) => ready.some((c) => c.id === a.id)
  const anyDismissed = result.data?.items.some((a) => a.status === 'dismissed')
  const filtered = Boolean(status || severity || entity || rule)

  const onPage = (p: number) => set({ page: p === 1 ? null : String(p) })
  const past = usePastTheEnd(
    page,
    PAGE_SIZE,
    result.isPlaceholderData ? undefined : result.data?.total,
    onPage,
  )
  // The rows of the page before stay while the next loads, but an empty one would read as "none".
  const waiting = result.isPlaceholderData && result.data?.items.length === 0

  return (
    <>
      <PageHeader
        title="Alerts"
        description="What the detection rules raised, with duplicates merged. The highest priority comes first."
        actions={
          <div className="flex flex-wrap items-start gap-2">
            <ExportButton
              kind="alerts"
              filters={{ q: entity.trim(), severity, status: wanted, rule_id: rule.trim() }}
            />
            {manage && (
              <Button
                variant="primary"
                disabled={run.isPending}
                onClick={() => run.mutate(undefined)}
              >
                {run.isPending ? 'Running detection…' : 'Run detection now'}
              </Button>
            )}
          </div>
        }
      />
      {run.isError ? (
        <div className="mb-4">
          <Refused error={run.error} />
        </div>
      ) : (
        run.data && <RunResult run={run.data} />
      )}
      <form
        role="search"
        aria-label="Filter alerts"
        className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-5"
        onSubmit={(e) => e.preventDefault()}
      >
        <SearchBox
          label="About"
          placeholder="Login, device or address"
          maxLength={255}
          value={entity}
          onSearch={(text) => set({ entity: text })}
        />
        <SelectField
          label="Status"
          value={status}
          onChange={(e) => set({ status: e.target.value })}
        >
          <option value="">Open</option>
          <option value="acknowledged">Acknowledged</option>
          <option value="dismissed">Dismissed</option>
          <option value="all">All statuses</option>
        </SelectField>
        <SelectField
          label="Severity"
          value={severity}
          onChange={(e) => set({ severity: e.target.value })}
        >
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </SelectField>
        <SearchBox
          label="Rule"
          placeholder="e.g. DR-009"
          maxLength={40}
          value={rule}
          onSearch={(text) => set({ rule: text })}
        />
        <SelectField label="Sort by" value={sort} onChange={(e) => set({ sort: e.target.value })}>
          <option value="">Highest priority first</option>
          <option value="newest">Newest first</option>
        </SelectField>
      </form>

      {ready.length > 0 && (
        <Chosen
          chosen={ready}
          onClear={() => {
            list.current?.focus()
            choose([])
          }}
          onTriaged={(result) => {
            setChosen([])
            setTriaged(result)
          }}
        />
      )}
      {triaged && <TriageResult result={triaged} />}

      <section
        ref={list}
        tabIndex={-1}
        aria-label="Alert list"
        aria-busy={result.isPlaceholderData || undefined}
        className="focus:outline-none"
      >
        {result.isPending || past || waiting ? (
          <Skeleton rows={8} label="Loading alerts" />
        ) : result.isError ? (
          <Problem error={result.error} onRetry={() => void result.refetch()} />
        ) : result.data.total === 0 ? (
          <EmptyState title={filtered ? 'No alerts match' : 'No open alerts'}>
            {filtered ? (
              <Button
                onClick={() => {
                  list.current?.focus()
                  set({ status: null, severity: null, entity: null, rule: null })
                }}
              >
                Clear the filters
              </Button>
            ) : (
              <>
                Alerts that were dealt with are under{' '}
                <Link to="/alerts?status=all" className="text-accent underline">
                  all statuses
                </Link>
                .
              </>
            )}
          </EmptyState>
        ) : (
          <>
            {manage && anyDismissed && (
              <p id="alerts-dismissed" className="mb-2 text-sm text-muted">
                A dismissed alert cannot open an incident: reopen it first.
              </p>
            )}
            <Table label="Alerts">
              <thead>
                <tr>
                  {manage && (
                    <Th>
                      {pickable.length > 0 ? (
                        <input
                          type="checkbox"
                          aria-label="Select every alert on this page"
                          checked={pickable.every(isChosen)}
                          onChange={(e) => {
                            const others = ready.filter((c) => !pickable.some((a) => a.id === c.id))
                            choose(e.target.checked ? [...others, ...pickable] : others)
                          }}
                        />
                      ) : (
                        <span className="sr-only">Select</span>
                      )}
                    </Th>
                  )}
                  <Th>Alert</Th>
                  {nameOf && <Th>Organization</Th>}
                  <Th>Severity</Th>
                  <Th>Priority</Th>
                  <Th>Status</Th>
                  <Th>Surfaces</Th>
                  <Th>Last seen</Th>
                  <Th>Incident</Th>
                </tr>
              </thead>
              <tbody>
                {result.data.items.map((a) => (
                  <tr key={a.id} className="hover:bg-surface-2">
                    {manage && (
                      <Td>
                        <input
                          type="checkbox"
                          aria-label={`Select ${a.rule_name}, ${labelOf(a)}`}
                          disabled={a.status === 'dismissed'}
                          aria-describedby={
                            a.status === 'dismissed' ? 'alerts-dismissed' : undefined
                          }
                          checked={isChosen(a)}
                          onChange={(e) =>
                            choose(
                              e.target.checked ? [...ready, a] : ready.filter((c) => c.id !== a.id),
                            )
                          }
                        />
                      </Td>
                    )}
                    <Td className="min-w-56 wrap-anywhere">
                      <Link
                        id={`alert-${a.id}`}
                        to={href('alert', a.id)}
                        className="font-medium text-accent hover:underline"
                      >
                        {a.rule_name}
                      </Link>
                      <div className="text-xs text-muted">
                        {labelOf(a)} · {a.rule_id} · {pluralize(a.event_count, 'event')}
                        {a.occurrences > 1 && ` · seen ${a.occurrences.toLocaleString()} times`}
                      </div>
                    </Td>
                    {nameOf && <Td>{nameOf(a.organization_id)}</Td>}
                    <Td>
                      <SeverityBadge severity={a.severity} />
                    </Td>
                    <Td>
                      {a.priority}
                      {a.priority_reasons[0] && (
                        <div className="min-w-32 max-w-48 text-xs text-muted wrap-anywhere">
                          {a.priority_reasons[0].text}
                          {a.priority_reasons.length > 1 &&
                            ` and ${a.priority_reasons.length - 1} more`}
                        </div>
                      )}
                    </Td>
                    <Td>
                      <Badge tone={ALERT_STATUS[a.status].tone}>
                        {ALERT_STATUS[a.status].label}
                      </Badge>
                    </Td>
                    <Td>
                      <Surfaces surfaces={a.surfaces} />
                    </Td>
                    <Td>
                      <Time value={a.last_seen} />
                    </Td>
                    <Td>
                      {a.incident_id ? (
                        <Link
                          to={`/incidents?incident=${a.incident_id}`}
                          className="whitespace-nowrap text-accent underline"
                        >
                          {a.incident_reference ?? 'Open it'}
                        </Link>
                      ) : (
                        <span className="text-muted">None</span>
                      )}
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
            <Pagination
              page={page}
              pageSize={PAGE_SIZE}
              total={result.data.total}
              onPage={onPage}
            />
            <ZoneNote className="mt-2" />
          </>
        )}
      </section>
      {open && (
        <AlertDrawer
          key={open}
          id={open}
          onClose={() => close('alert')}
          onDismissed={() => setChosen(chosen.filter((c) => c.id !== open))}
          returnFocus={() => document.getElementById(`alert-${open}`) ?? list.current}
        />
      )}
    </>
  )
}
