import { useRef } from 'react'
import { Link } from 'react-router-dom'
import { useIncidents } from '@/api/incidents'
import { useAuth } from '@/auth/AuthProvider'
import { ExportButton } from '@/components/ExportButton'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { PageHeader } from '@/components/ui/Card'
import { SelectField } from '@/components/ui/Field'
import { Pagination } from '@/components/ui/Pagination'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { Labels } from './incidents/Attack'
import { StopBanner } from './response/Stop'
import { IncidentDrawer } from './incidents/IncidentDrawer'
import { Metrics } from './incidents/Metrics'
import { useFilters, useOrganizationName, usePastTheEnd } from './incidents/hooks'
import { Problem, RaisedSeverity, SearchBox, Surfaces, Time, ZoneNote } from './incidents/parts'
import { INCIDENT_STATUS, SEVERITIES, exfilText } from './incidents/text'

const PAGE_SIZE = 25
const STATUSES = ['all', 'open', 'investigating', 'contained', 'closed'] as const

export function IncidentsPage() {
  const { user } = useAuth()
  const nameOf = useOrganizationName()
  const { get, pick, page, set, close, href } = useFilters()
  const list = useRef<HTMLElement>(null)
  // Closed incidents are out of the way until asked for: this list is the work that is left.
  const status = pick('status', STATUSES)
  const severity = pick('severity', SEVERITIES)
  const assignee = pick('assignee', ['me', 'none'])
  const q = get('q')
  const sort = pick('sort', ['newest'])
  const open = get('incident')

  const assignedTo = assignee === 'me' ? user?.id : assignee
  const result = useIncidents({
    page,
    page_size: PAGE_SIZE,
    active: status === '' ? true : undefined,
    status: status === 'all' ? undefined : status,
    severity,
    assignee: assignedTo,
    q: q.trim(),
    sort: sort || 'priority',
  })
  const filtered = Boolean(status || severity || assignee || q)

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
        title="Incidents"
        description="Alerts that belong together, worked as one case. The most urgent come first."
        actions={
          <ExportButton
            kind="incidents"
            filters={{
              q: q.trim(),
              severity,
              status: status === '' ? 'active' : status === 'all' ? undefined : status,
              assignee: assignedTo,
            }}
          />
        }
      />
      <StopBanner />
      <section aria-label="Incident numbers" className="mb-5">
        <Metrics />
      </section>
      <form
        role="search"
        aria-label="Filter incidents"
        className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-5"
        onSubmit={(e) => e.preventDefault()}
      >
        <SearchBox
          label="Search"
          placeholder="Title, reference or entity"
          maxLength={255}
          value={q}
          onSearch={(text) => set({ q: text })}
        />
        <SelectField
          label="Status"
          value={status}
          onChange={(e) => set({ status: e.target.value })}
        >
          <option value="">Not closed</option>
          <option value="open">Open</option>
          <option value="investigating">Investigating</option>
          <option value="contained">Contained</option>
          <option value="closed">Closed</option>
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
        <SelectField
          label="Assigned to"
          value={assignee}
          onChange={(e) => set({ assignee: e.target.value })}
        >
          <option value="">Anyone or nobody</option>
          <option value="me">Me</option>
          <option value="none">Nobody</option>
        </SelectField>
        <SelectField label="Sort by" value={sort} onChange={(e) => set({ sort: e.target.value })}>
          <option value="">Most urgent first</option>
          <option value="newest">Newest first</option>
        </SelectField>
      </form>

      <section
        ref={list}
        tabIndex={-1}
        aria-label="Incident list"
        aria-busy={result.isPlaceholderData || undefined}
        className="focus:outline-none"
      >
        {result.isPending || past || waiting ? (
          <Skeleton rows={8} label="Loading incidents" />
        ) : result.isError ? (
          <Problem error={result.error} onRetry={() => void result.refetch()} />
        ) : result.data.total === 0 ? (
          <EmptyState title={filtered ? 'No incidents match' : 'No incidents to work on'}>
            {filtered ? (
              <Button
                onClick={() => {
                  list.current?.focus()
                  set({ status: null, severity: null, assignee: null, q: null })
                }}
              >
                Clear the filters
              </Button>
            ) : (
              <>
                Nothing is open. Closed incidents are under{' '}
                <Link to="/incidents?status=all" className="text-accent underline">
                  all statuses
                </Link>
                , and single alerts are on the{' '}
                <Link to="/alerts" className="text-accent underline">
                  Alerts page
                </Link>
                .
              </>
            )}
          </EmptyState>
        ) : (
          <>
            <Table label="Incidents">
              <thead>
                <tr>
                  <Th>Incident</Th>
                  {nameOf && <Th>Organization</Th>}
                  <Th>Severity</Th>
                  <Th>Priority</Th>
                  <Th>Status</Th>
                  <Th>Surfaces</Th>
                  <Th>Assigned to</Th>
                  <Th>Last seen</Th>
                </tr>
              </thead>
              <tbody>
                {result.data.items.map((i) => (
                  <tr key={i.id} className="hover:bg-surface-2">
                    <Td className="min-w-56 wrap-anywhere">
                      <Link
                        id={`incident-${i.id}`}
                        to={href('incident', i.id)}
                        className="font-medium text-accent hover:underline"
                      >
                        {i.title}
                      </Link>
                      <div className="text-xs text-muted">
                        {i.reference} · {i.alert_count} alert{i.alert_count === 1 ? '' : 's'}
                        {i.entities.length > 0 && ` · ${i.entities.slice(0, 3).join(', ')}`}
                        {i.entities.length > 3 && ` and ${i.entities.length - 3} more`}
                      </div>
                      {i.labels.length > 0 && (
                        <div className="mt-1">
                          <Labels labels={i.labels} />
                        </div>
                      )}
                      {typeof i.time_to_exfil_minutes === 'number' && (
                        <div className="mt-1 text-xs text-muted">
                          Data left after {exfilText(i.time_to_exfil_minutes)}
                        </div>
                      )}
                    </Td>
                    {nameOf && <Td>{nameOf(i.organization_id)}</Td>}
                    <Td>
                      <RaisedSeverity
                        base={i.base_severity}
                        severity={i.severity}
                        surfaces={i.surfaces.length}
                      />
                    </Td>
                    <Td>{i.priority}</Td>
                    <Td>
                      <Badge tone={INCIDENT_STATUS[i.status].tone}>
                        {INCIDENT_STATUS[i.status].label}
                      </Badge>
                    </Td>
                    <Td>
                      <Surfaces surfaces={i.surfaces} />
                    </Td>
                    <Td className="min-w-32 wrap-anywhere">
                      {i.assignee_email ?? <span className="text-muted">Nobody</span>}
                    </Td>
                    <Td>
                      <Time value={i.last_seen} />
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
        <IncidentDrawer
          key={open}
          id={open}
          onClose={() => close('incident')}
          returnFocus={() => document.getElementById(`incident-${open}`) ?? list.current}
        />
      )}
    </>
  )
}
