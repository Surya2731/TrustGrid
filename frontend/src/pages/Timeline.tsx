import { useRef, useState } from 'react'
import { useAuth } from '@/auth/AuthProvider'
import { useOrganization } from '@/auth/OrganizationProvider'
import { isId, useIncident, useTimeline } from '@/api/incidents'
import { Button } from '@/components/ui/Button'
import { PageHeader } from '@/components/ui/Card'
import { SelectField, TextField } from '@/components/ui/Field'
import { Pagination } from '@/components/ui/Pagination'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { useFilters, usePastTheEnd } from './incidents/hooks'
import { Problem, ZoneNote } from './incidents/parts'
import { About } from './timeline/About'
import { Events } from './timeline/Events'
import { FromIncident } from './timeline/FromIncident'
import { RangeForm } from './timeline/RangeForm'
import { SourceFilter } from './timeline/SourceFilter'
import { TYPES, TYPE_LABEL } from './timeline/text'
import { cleanTime } from './timeline/time'

const PAGE_SIZE = 50

function EntityForm({
  entity,
  type,
  onSearch,
}: {
  entity: string
  type: string
  onSearch: (entity: string, type: string) => void
}) {
  const [typed, setTyped] = useState(entity)
  const [kind, setKind] = useState(type)
  const [shown, setShown] = useState({ entity, type })
  if (entity !== shown.entity || type !== shown.type) {
    // Followed a link, or used the Back button. Remounting the form instead would drop the focus.
    setShown({ entity, type })
    setTyped(entity)
    setKind(type)
  }
  return (
    <form
      role="search"
      aria-label="Find an entity"
      className="flex flex-wrap items-end gap-3"
      onSubmit={(e) => {
        e.preventDefault()
        if (typed.trim()) onSearch(typed.trim(), kind)
      }}
    >
      <TextField
        className="min-w-0 flex-1 basis-64"
        label="Who or what"
        type="search"
        placeholder="Login, identity, device or IP address"
        maxLength={255}
        value={typed}
        onChange={(e) => setTyped(e.target.value)}
      />
      <SelectField
        className="basis-40"
        label="It is"
        value={kind}
        onChange={(e) => setKind(e.target.value)}
      >
        <option value="">Work it out</option>
        <option value="identity">An identity</option>
        <option value="user">A login</option>
        <option value="device">A device</option>
        <option value="ip">An address</option>
      </SelectField>
      <Button type="submit" variant="primary" disabled={!typed.trim()}>
        Show timeline
      </Button>
    </form>
  )
}

export function TimelinePage() {
  const { can } = useAuth()
  const { get, pick, page, set } = useFilters()
  const { isStaff, selectedId, organizations } = useOrganization()
  const entity = get('entity').trim()
  const type = pick('type', TYPES)
  const from = cleanTime(get('from'))
  const to = cleanTime(get('to'))
  const sources = get('sources').split(',').filter(Boolean)
  const order = pick('order', ['desc']) || 'asc'
  const aliases = get('aliases') !== 'false'
  // A link can name the organization, because the same login may exist in several.
  const organization = isStaff && isId(get('org')) ? get('org') : ''

  const result = useTimeline({
    entity,
    type,
    from,
    to,
    sources,
    order,
    aliases,
    page,
    pageSize: PAGE_SIZE,
    organization,
  })
  const t = result.data
  const onPage = (p: number) => set({ page: p === 1 ? null : String(p) })
  const past = usePastTheEnd(
    page,
    PAGE_SIZE,
    result.isPlaceholderData ? undefined : t?.total,
    onPage,
  )
  // For what removes itself when used: the focus goes to what it changed.
  const events = useRef<HTMLElement>(null)
  const toEvents = () => events.current?.focus()
  const incidentId = can('incidents.read') ? get('incident') : ''
  const incident = useIncident(incidentId, organization)

  return (
    <>
      <PageHeader
        title="Timeline"
        description="Everything the logs say about one identity, login, device or address, from every source, in order."
      />
      <div className="mb-4 space-y-4 rounded-lg border border-border bg-surface p-4">
        <EntityForm
          entity={entity}
          type={type}
          onSearch={(next, kind) =>
            set({ entity: next, type: kind, sources: null, aliases: null, event: null })
          }
        />
        {entity && (
          <div className="flex flex-wrap items-end gap-3">
            <RangeForm from={from} to={to} onRange={(range) => set({ ...range, event: null })} />
            <SelectField
              label="Order"
              value={order}
              onChange={(e) => set({ order: e.target.value === 'desc' ? 'desc' : null })}
            >
              <option value="asc">Oldest first</option>
              <option value="desc">Newest first</option>
            </SelectField>
          </div>
        )}
        {organization && organization !== selectedId && (
          <p className="flex flex-wrap items-center gap-2 text-sm">
            Only in{' '}
            <strong>
              {organizations.find((o) => o.id === organization)?.name ?? 'one organization'}
            </strong>
            <Button
              onClick={() => {
                toEvents()
                set({ org: null })
              }}
            >
              Look in {selectedId ? 'the chosen organization' : 'all organizations'}
            </Button>
          </p>
        )}
      </div>

      {incidentId && (
        <FromIncident
          incident={incident}
          onLeave={() => {
            toEvents()
            set({ incident: null })
          }}
        />
      )}

      <section ref={events} tabIndex={-1} aria-label="Events" className="focus:outline-none">
        {!entity ? (
          <EmptyState title="Search for someone or something">
            Type a login such as an email address, a device name or an IP address. Alerts and
            incidents link here too.
          </EmptyState>
        ) : result.isPending || past ? (
          <Skeleton rows={8} label="Loading the timeline" />
        ) : result.isError ? (
          <Problem
            error={result.error}
            onRetry={() => void result.refetch()}
            missing={
              <>
                <p className="wrap-anywhere">Nothing is known about “{entity}”.</p>
                <p className="mt-1">
                  Check the spelling and what it is. A session or a file cannot be looked up here:
                  search for the login that used it.
                </p>
              </>
            }
          />
        ) : (
          t && (
            <div className="space-y-4" aria-busy={result.isPlaceholderData || undefined}>
              <About
                timeline={t}
                aliases={aliases}
                onAliases={(on) => set({ aliases: on ? null : 'false' })}
              />
              <SourceFilter
                counts={t.by_source}
                chosen={sources}
                onChange={(next) => set({ sources: next.join(',') })}
              />
              <ZoneNote />
              {result.isPlaceholderData && t.items.length === 0 && t.total > 0 ? (
                <Skeleton rows={6} label="Loading events" />
              ) : t.total === 0 ? (
                <EmptyState
                  title={
                    from || to || sources.length > 0
                      ? 'No events match'
                      : `No events for this ${(TYPE_LABEL[t.entity_type] ?? 'entity').toLowerCase()}`
                  }
                >
                  {(from || to || sources.length > 0) && (
                    <Button
                      onClick={() => {
                        toEvents()
                        set({ from: null, to: null, sources: null })
                      }}
                    >
                      Show every time and source
                    </Button>
                  )}
                </EmptyState>
              ) : (
                <>
                  <Events
                    timeline={t}
                    highlight={get('event')}
                    organization={organization}
                    range={{ from, to }}
                    incident={incident.data}
                    onFollow={toEvents}
                  />
                  <Pagination page={page} pageSize={PAGE_SIZE} total={t.total} onPage={onPage} />
                </>
              )}
            </div>
          )
        )}
      </section>
    </>
  )
}
