import { useRef } from 'react'
import { Link } from 'react-router-dom'
import { useRuns } from '@/api/response'
import { ExportButton } from '@/components/ExportButton'
import { Button } from '@/components/ui/Button'
import { SelectField } from '@/components/ui/Field'
import { Pagination } from '@/components/ui/Pagination'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { cn } from '@/lib/cn'
import { useFilters, useOrganizationName, usePastTheEnd } from '../incidents/hooks'
import { Problem, Time, ZoneNote } from '../incidents/parts'
import { RunDrawer } from './RunDrawer'
import { AskedBy, RunBadge, RunMarks } from './parts'
import { RUN_STATUS, RUN_STATUSES } from './text'

const PAGE_SIZE = 25
const capital = (text: string) => text[0]!.toUpperCase() + text.slice(1)

export function Runs() {
  const { get, pick, page, set, close, href } = useFilters()
  const nameOf = useOrganizationName()
  const list = useRef<HTMLElement>(null)
  const status = pick('status', RUN_STATUSES)
  const incident = get('incident')
  const open = get('run')
  const result = useRuns({
    page,
    page_size: PAGE_SIZE,
    status: status || undefined,
    incident_id: incident || undefined,
  })
  const onPage = (p: number) => set({ page: p === 1 ? null : String(p) })
  const past = usePastTheEnd(
    page,
    PAGE_SIZE,
    result.isPlaceholderData ? undefined : result.data?.total,
    onPage,
  )
  const waiting = result.isPlaceholderData && result.data?.items.length === 0
  const showAll = (
    <Button
      onClick={() => {
        list.current?.focus()
        set({ status: null, incident: null })
      }}
    >
      Show all runs
    </Button>
  )
  return (
    <>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <SelectField
          label="Status"
          className="w-64 max-w-full"
          value={status}
          onChange={(e) => set({ status: e.target.value })}
        >
          <option value="">All statuses</option>
          {RUN_STATUSES.map((s) => (
            <option key={s} value={s}>
              {capital(RUN_STATUS[s].label)}
            </option>
          ))}
        </SelectField>
        <ExportButton
          kind="runs"
          filters={{ status: status || undefined, incident_id: incident || undefined }}
        />
      </div>
      <section
        ref={list}
        tabIndex={-1}
        aria-label="Run list"
        aria-busy={result.isPlaceholderData || undefined}
        className="focus:outline-none"
      >
        {result.isPending || past || waiting ? (
          <Skeleton rows={6} label="Loading runs" />
        ) : !result.data ? (
          <Problem error={result.error} onRetry={() => void result.refetch()} />
        ) : result.data.total === 0 ? (
          <EmptyState title={status || incident ? 'No runs match' : 'No runs yet'}>
            {status || incident
              ? showAll
              : 'A run appears here when a playbook is used on an incident.'}
          </EmptyState>
        ) : (
          <>
            {incident && (
              <div className="mb-3 flex flex-wrap items-center gap-3 text-sm">
                <p>
                  Only the runs of{' '}
                  <Link to={`/incidents?incident=${incident}`} className="text-accent underline">
                    {result.data.items[0]?.incident_reference ?? 'one incident'}
                  </Link>
                </p>
                {showAll}
              </div>
            )}
            <Table label="Playbook runs">
              <thead>
                <tr>
                  <Th>Run</Th>
                  <Th>Status</Th>
                  <Th>Incident</Th>
                  <Th>Targets</Th>
                  <Th>Asked for by</Th>
                  <Th>Asked for</Th>
                </tr>
              </thead>
              <tbody>
                {result.data.items.map((run) => (
                  <tr
                    key={run.id}
                    className={cn('hover:bg-surface-2', run.live && 'bg-danger-soft/40')}
                  >
                    <Td className="min-w-48 wrap-anywhere">
                      <Link
                        id={`run-${run.id}`}
                        to={href('run', run.id)}
                        // Every organization counts its runs from 1.
                        aria-label={
                          nameOf ? `${run.reference}, ${nameOf(run.organization_id)}` : undefined
                        }
                        className="font-medium text-accent hover:underline"
                      >
                        {run.reference}
                      </Link>
                      {nameOf && ` · ${nameOf(run.organization_id)}`}
                      <div className="text-xs text-muted">{run.playbook_name}</div>
                    </Td>
                    <Td>
                      <span className="flex flex-wrap gap-1">
                        <RunBadge status={run.status} />
                        <RunMarks run={run} />
                      </span>
                      {run.blocked_reasons.length > 0 && (
                        <div className="wrap-anywhere mt-1 max-w-64 text-xs text-muted">
                          {run.blocked_reasons.join('; ')}
                        </div>
                      )}
                    </Td>
                    <Td>
                      {run.incident_id ? (
                        <Link
                          to={`/incidents?incident=${run.incident_id}`}
                          className="text-accent underline"
                        >
                          {run.incident_reference ?? 'Open'}
                        </Link>
                      ) : (
                        <span className="text-muted">—</span>
                      )}
                    </Td>
                    <Td>{run.affected}</Td>
                    <Td>
                      <AskedBy run={run} />
                    </Td>
                    <Td>
                      <Time value={run.created_at} />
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
        <RunDrawer
          id={open}
          onOpen={(run) => set({ run: run.id })}
          onClose={() => close('run')}
          returnFocus={() => document.getElementById(`run-${open}`) ?? list.current}
        />
      )}
    </>
  )
}
