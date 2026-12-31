import { useRef, useState } from 'react'
import { useAudit } from '@/api/audit'
import type { AuditEntry } from '@/api/audit'
import { useOrganization } from '@/auth/OrganizationProvider'
import { ExportButton } from '@/components/ExportButton'
import { Button } from '@/components/ui/Button'
import { PageHeader } from '@/components/ui/Card'
import { SelectField } from '@/components/ui/Field'
import { Pagination } from '@/components/ui/Pagination'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { AuditDrawer } from './audit/AuditDrawer'
import { Verify } from './audit/Verify'
import { ACTIONS, AREAS, TARGETS, actorText, lineOf, targetText } from './audit/text'
import { useFilters, usePastTheEnd } from './incidents/hooks'
import { Problem, SearchBox, Time, ZoneNote } from './incidents/parts'
import { RangeForm } from './timeline/RangeForm'
import { cleanTime } from './timeline/time'

const PAGE_SIZE = 50
const NO_FILTER = { who: null, action: null, type: null, target: null, from: null, to: null }

/** A choice from a link that the list does not have still filters, so it is shown. */
const extra = (value: string, known: boolean) =>
  value && !known ? <option value={value}>{value}</option> : null

export function AuditPage() {
  const { organizations, selectedId, selectedName } = useOrganization()
  const { get, page, set } = useFilters()
  const list = useRef<HTMLElement>(null)
  const toList = useRef(false)
  const [open, setOpen] = useState<AuditEntry | null>(null)
  const [who, action, type, target] = [
    get('who').slice(0, 254),
    get('action').slice(0, 64),
    get('type').slice(0, 32),
    get('target').slice(0, 64),
  ]
  const [from, to] = [cleanTime(get('from')), cleanTime(get('to'))]
  const filtered = Boolean(who || action || type || target || from || to)

  const result = useAudit({
    actor: who.trim(),
    action,
    target_type: type,
    target_id: target.trim(),
    since: from,
    until: to,
    page,
    page_size: PAGE_SIZE,
  })
  const onPage = (p: number) => set({ page: p === 1 ? null : String(p) })
  const past = usePastTheEnd(
    page,
    PAGE_SIZE,
    result.isPlaceholderData ? undefined : result.data?.total,
    onPage,
  )
  const waiting = result.isPlaceholderData && result.data?.items.length === 0
  // An entry outlives its organization, the guided demo's for one.
  const organizationOf = (e: AuditEntry) =>
    e.organization_id === null
      ? 'None'
      : organizations.length === 0
        ? '' // not known yet
        : (organizations.find((o) => o.id === e.organization_id)?.name ?? 'One that is gone')

  return (
    <>
      <PageHeader
        title="Audit log"
        description="Who changed what in TRUSTGRID, and when. The newest entry comes first. Nobody can change or delete an entry here."
        actions={
          <ExportButton
            kind="audit"
            filters={{ q: action }}
            note={
              Boolean(who || type || target || from || to) &&
              'In the file, only “What was done” counts as a filter.'
            }
          />
        }
      />
      <Verify />
      <form
        role="search"
        aria-label="Filter the audit log"
        className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4"
        onSubmit={(e) => e.preventDefault()}
      >
        <SearchBox
          label="Who"
          placeholder="Whole email address"
          maxLength={254}
          value={who}
          onSearch={(text) => set({ who: text })}
        />
        <SelectField
          label="What was done"
          value={action}
          onChange={(e) => set({ action: e.target.value })}
        >
          <option value="">Everything</option>
          {extra(action, action in ACTIONS || AREAS.some((area) => area.starts.includes(action)))}
          {AREAS.map((area) => (
            <optgroup key={area.name} label={area.name}>
              {area.starts.length === 1 && area.actions.length > 1 && (
                <option value={area.starts[0]}>{area.name}: all</option>
              )}
              {area.actions.map((one) => (
                <option key={one} value={one}>
                  {ACTIONS[one]!.label}
                </option>
              ))}
            </optgroup>
          ))}
        </SelectField>
        <SelectField
          label="Kind of thing it was done to"
          value={type}
          onChange={(e) => set({ type: e.target.value })}
        >
          <option value="">Every kind</option>
          {extra(type, type in TARGETS)}
          {Object.entries(TARGETS).map(([value, text]) => (
            <option key={value} value={value}>
              {text}
            </option>
          ))}
        </SelectField>
        <SearchBox
          label="Id of what it was done to"
          placeholder="Whole id"
          maxLength={64}
          value={target}
          onSearch={(text) => set({ target: text })}
        />
        <p className="text-xs text-muted sm:col-span-2 lg:col-span-4">
          An email address and an id must be whole: the log is not searched for parts of them.
        </p>
      </form>
      <div className="mb-4">
        <RangeForm from={from} to={to} onRange={set} />
      </div>
      {selectedId && (
        <p className="mb-3 text-sm text-muted">
          Only entries of {selectedName}. What belongs to no organization, like the sign-ins of
          platform staff, is shown with all organizations.
        </p>
      )}

      <section
        ref={list}
        tabIndex={-1}
        aria-label="Entries"
        aria-busy={result.isPlaceholderData || undefined}
        className="focus:outline-none"
      >
        {result.isPending || past || waiting ? (
          <Skeleton rows={8} label="Loading the audit log" />
        ) : result.isError ? (
          <Problem error={result.error} onRetry={() => void result.refetch()} />
        ) : result.data.total === 0 ? (
          <EmptyState title={filtered ? 'No entry matches' : 'Nothing was written down yet'}>
            {filtered && (
              <Button
                onClick={() => {
                  list.current?.focus()
                  set(NO_FILTER)
                }}
              >
                Clear the filters
              </Button>
            )}
          </EmptyState>
        ) : (
          <>
            <Table label="Audit log">
              <thead>
                <tr>
                  <Th>When</Th>
                  <Th>Who</Th>
                  <Th>What was done</Th>
                  {!selectedId && <Th>Organization</Th>}
                </tr>
              </thead>
              <tbody>
                {result.data.items.map((e) => (
                  <tr key={e.id} className="hover:bg-surface-2">
                    <Td className="whitespace-nowrap">
                      <Time value={e.occurred_at} />
                    </Td>
                    <Td className="min-w-40 wrap-anywhere">
                      {actorText(e.actor)}
                      {e.actor.email && <div className="text-xs text-muted">{e.actor.role}</div>}
                    </Td>
                    <Td className="min-w-64 wrap-anywhere">
                      <button
                        type="button"
                        className="text-left font-medium text-accent hover:underline"
                        id={`audit-${e.id}`}
                        onClick={() => {
                          toList.current = false
                          setOpen(e)
                        }}
                      >
                        {lineOf(e)}
                      </button>
                      {e.target_type && e.target_id && (
                        <div className="text-xs text-muted">
                          {targetText(e.target_type)} {e.target_id}
                        </div>
                      )}
                    </Td>
                    {!selectedId && <Td className="min-w-32 wrap-anywhere">{organizationOf(e)}</Td>}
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
        <AuditDrawer
          entry={open}
          organization={organizationOf(open)}
          onFilter={(changes) => {
            toList.current = true // the row is about to go
            setOpen(null)
            set({ ...NO_FILTER, ...changes })
          }}
          onClose={() => setOpen(null)}
          returnFocus={() =>
            (toList.current ? null : document.getElementById(`audit-${open.id}`)) ?? list.current
          }
        />
      )}
    </>
  )
}
