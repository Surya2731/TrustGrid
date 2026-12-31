import { useSimulatedTargets } from '@/api/response'
import { SelectField } from '@/components/ui/Field'
import { Pagination } from '@/components/ui/Pagination'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { useFilters, useOrganizationName, usePastTheEnd } from '../incidents/hooks'
import { Problem, SearchBox, Time, ZoneNote } from '../incidents/parts'
import { KIND, KINDS, valueText } from './text'

const PAGE_SIZE = 25

export function Systems() {
  const { get, pick, page, set } = useFilters()
  const nameOf = useOrganizationName()
  const kind = pick('kind', KINDS)
  const q = get('q')
  const result = useSimulatedTargets({
    page,
    page_size: PAGE_SIZE,
    kind: kind || undefined,
    search: q.trim() || undefined,
  })
  const onPage = (p: number) => set({ page: p === 1 ? null : String(p) })
  const past = usePastTheEnd(
    page,
    PAGE_SIZE,
    result.isPlaceholderData ? undefined : result.data?.total,
    onPage,
  )
  const waiting = result.isPlaceholderData && result.data?.items.length === 0
  return (
    <>
      <p className="mb-3 max-w-3xl text-sm text-muted">
        The stand-ins that playbooks act on, and how they are now.
      </p>
      <form
        role="search"
        aria-label="Filter simulated systems"
        className="mb-4 grid max-w-2xl gap-3 sm:grid-cols-2"
        onSubmit={(e) => e.preventDefault()}
      >
        <SearchBox label="Search" maxLength={255} value={q} onSearch={(text) => set({ q: text })} />
        <SelectField label="Kind" value={kind} onChange={(e) => set({ kind: e.target.value })}>
          <option value="">Every kind</option>
          {KINDS.map((k) => (
            <option key={k} value={k}>
              {KIND[k]}
            </option>
          ))}
        </SelectField>
      </form>
      {result.isPending || past || waiting ? (
        <Skeleton rows={6} label="Loading simulated systems" />
      ) : !result.data ? (
        <Problem error={result.error} onRetry={() => void result.refetch()} />
      ) : result.data.total === 0 ? (
        <EmptyState title={kind || q ? 'No simulated systems match' : 'No simulated systems yet'} />
      ) : (
        <>
          <Table label="Simulated systems">
            <thead>
              <tr>
                <Th>System</Th>
                {nameOf && <Th>Organization</Th>}
                <Th>Kind</Th>
                <Th>State now</Th>
                <Th>Last changed by</Th>
                <Th>Updated</Th>
              </tr>
            </thead>
            <tbody>
              {result.data.items.map((t) => (
                <tr key={`${t.organization_id} ${t.kind} ${t.ref}`}>
                  <Td className="wrap-anywhere font-medium">{t.ref}</Td>
                  {nameOf && <Td>{nameOf(t.organization_id)}</Td>}
                  <Td>{KIND[t.kind]}</Td>
                  <Td>
                    <ul>
                      {Object.entries(t.state).map(([name, value]) => (
                        <li key={name} className="wrap-anywhere">
                          <span className="text-muted">{name}:</span> {valueText(value)}
                        </li>
                      ))}
                    </ul>
                  </Td>
                  <Td>{t.changed_by_run ?? <span className="text-muted">No run yet</span>}</Td>
                  <Td>
                    <Time value={t.updated_at} />
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
          <Pagination page={page} pageSize={PAGE_SIZE} total={result.data.total} onPage={onPage} />
          <ZoneNote className="mt-2" />
        </>
      )}
    </>
  )
}
