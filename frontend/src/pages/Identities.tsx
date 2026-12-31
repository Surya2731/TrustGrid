import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useIdentities } from '@/api/queries'
import type { IdentityItem } from '@/api/types'
import { ExportButton } from '@/components/ExportButton'
import { Badge, RiskBadge } from '@/components/ui/Badge'
import { PageHeader } from '@/components/ui/Card'
import { SelectField, TextField } from '@/components/ui/Field'
import { Pagination } from '@/components/ui/Pagination'
import { EmptyState, ErrorState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { timeAgo } from '@/lib/format'
import { useDebounced } from '@/lib/useDebounced'
import { IdentityDrawer } from './identities/IdentityDrawer'

const PAGE_SIZE = 25
const classTone = (c: string | null) =>
  c === 'human' ? 'accent' : c === 'shadow' ? 'danger' : c === 'ai_agent' ? 'info' : 'neutral'

export function IdentitiesPage() {
  const [params, setParams] = useSearchParams()
  const page = Math.max(1, Number(params.get('page') ?? 1) || 1)
  const [typed, setTyped] = useState(params.get('search') ?? '')
  const search = useDebounced(typed)
  const cls = params.get('class') ?? ''
  const source = params.get('source') ?? ''
  const enabled = params.get('enabled') ?? ''
  const stale = params.get('stale') === 'true'
  const sort = params.get('sort') === 'name' ? 'name' : 'risk' // the worst first, unless asked
  const [selected, setSelected] = useState<IdentityItem | null>(null)

  const set = (changes: Record<string, string | null>) => {
    const next = new URLSearchParams(params)
    for (const [key, value] of Object.entries(changes)) {
      if (value) next.set(key, value)
      else next.delete(key)
    }
    if (!('page' in changes)) next.delete('page')
    setParams(next, { replace: true })
  }

  const query = {
    page,
    page_size: PAGE_SIZE,
    search: search.trim() || undefined,
    class: cls || undefined,
    source: source || undefined,
    enabled: enabled || undefined,
    stale: stale || undefined,
    sort,
  }
  const result = useIdentities(query)

  // The server orders the whole list (by risk score or by name), so every page is in order.
  const rows = result.data?.items ?? []

  return (
    <>
      <PageHeader
        title="Identities"
        description="Every account from every imported source, with what is wrong with it. Select a row to see why."
        actions={
          <ExportButton
            kind="identities"
            filters={{
              q: query.search,
              source: query.source,
              identity_class: query.class,
              status: stale ? 'stale' : enabled && (enabled === 'true' ? 'enabled' : 'disabled'),
            }}
            note={
              stale &&
              enabled !== '' &&
              'The file holds every stale account, both enabled and disabled.'
            }
          />
        }
      />
      <form
        role="search"
        aria-label="Filter identities"
        className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-6"
        onSubmit={(e) => e.preventDefault()}
      >
        <TextField
          label="Search"
          type="search"
          maxLength={100}
          placeholder="Name or login"
          value={typed}
          onChange={(e) => {
            setTyped(e.target.value)
            if (page !== 1) set({ page: null })
          }}
        />
        <SelectField label="Class" value={cls} onChange={(e) => set({ class: e.target.value })}>
          <option value="">All classes</option>
          <option value="human">Human</option>
          <option value="machine">Machine</option>
          <option value="ai_agent">AI agent</option>
          <option value="shadow">Shadow</option>
          <option value="unclassified">Unclassified</option>
        </SelectField>
        <SelectField
          label="Status"
          value={enabled}
          onChange={(e) => set({ enabled: e.target.value })}
        >
          <option value="">Enabled or disabled</option>
          <option value="true">Enabled</option>
          <option value="false">Disabled</option>
        </SelectField>
        <TextField
          label="Source"
          maxLength={64}
          placeholder="e.g. idp"
          value={source}
          onChange={(e) => set({ source: e.target.value })}
        />
        <SelectField
          label="Sort by"
          value={sort}
          onChange={(e) => set({ sort: e.target.value === 'risk' ? null : e.target.value })}
        >
          <option value="risk">Highest risk first</option>
          <option value="name">Name</option>
        </SelectField>
        <label className="flex items-end gap-2 pb-2 text-sm">
          <input
            type="checkbox"
            checked={stale}
            onChange={(e) => set({ stale: e.target.checked ? 'true' : null })}
          />
          Stale accounts only
        </label>
      </form>

      {result.isPending ? (
        <Skeleton rows={8} label="Loading identities" />
      ) : result.isError ? (
        <ErrorState error={result.error} onRetry={() => void result.refetch()} />
      ) : rows.length === 0 ? (
        <EmptyState title="No identities match">
          Change the filters, or import identities from the Import data page.
        </EmptyState>
      ) : (
        <>
          <Table label="Identities">
            <thead>
              <tr>
                <Th>Name</Th>
                <Th>Class</Th>
                <Th>Source</Th>
                <Th>Risk score</Th>
                <Th>Last sign-in</Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((identity) => (
                <tr key={identity.id} className="hover:bg-surface-2">
                  <Td className="min-w-56 wrap-anywhere">
                    <button
                      type="button"
                      className="text-left font-medium text-accent hover:underline"
                      onClick={() => setSelected(identity)}
                      aria-label={`Open ${identity.name}`}
                    >
                      {identity.name}
                    </button>
                    <div className="text-xs text-muted">{identity.external_id}</div>
                  </Td>
                  <Td>
                    <Badge tone={classTone(identity.identity_class)}>
                      {identity.identity_class ?? 'unclassified'}
                    </Badge>
                    {!identity.enabled && (
                      <span className="ml-1">
                        <Badge>disabled</Badge>
                      </span>
                    )}
                  </Td>
                  <Td className="min-w-24 wrap-anywhere">{identity.source}</Td>
                  <Td>
                    <RiskBadge score={identity.risk_score} level={identity.risk_level} />
                    {identity.hygiene.flagged && (
                      <span className="ml-1.5 text-xs text-muted" title={identity.hygiene.reason}>
                        {identity.hygiene.status.replace('_', ' ')}
                      </span>
                    )}
                  </Td>
                  <Td>{timeAgo(identity.last_login)}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
          <Pagination
            page={page}
            pageSize={PAGE_SIZE}
            total={result.data.total}
            onPage={(p) => set({ page: p === 1 ? null : String(p) })}
          />
        </>
      )}
      <IdentityDrawer identity={selected} onClose={() => setSelected(null)} />
    </>
  )
}
