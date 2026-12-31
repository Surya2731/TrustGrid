import { Link } from 'react-router-dom'
import { useSupplyFindings } from '@/api/supply'
import { ExportButton } from '@/components/ExportButton'
import { Button } from '@/components/ui/Button'
import { SelectField } from '@/components/ui/Field'
import { Pagination } from '@/components/ui/Pagination'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { pluralize } from '@/lib/format'
import { useFilters, useOrganizationName } from '../incidents/hooks'
import { Problem, SearchBox } from '../incidents/parts'
import { SEVERITIES } from '../incidents/text'
import { Certainty, PackageName, PackagePath, UnreadAdvisories, Weakness } from './parts'
import { fixText, unreadText } from './text'

const PAGE_SIZE = 25

export function Findings({
  nothingLoaded,
  incomplete,
}: {
  nothingLoaded: boolean
  /** Applications whose list leaves something out. */
  incomplete: number
}) {
  const nameOf = useOrganizationName()
  const { get, pick, page, set, href } = useFilters()
  const severity = pick('severity', SEVERITIES)
  const q = get('q')
  const result = useSupplyFindings({
    page,
    page_size: PAGE_SIZE,
    severity,
    q: q.trim(),
  })
  const rows = result.data?.items ?? []
  const unread = result.data?.advisory_problems ?? 0
  const gaps = [
    incomplete > 0 && `${pluralize(incomplete, 'application')} with an incomplete list`,
    unread > 0 && unreadText(unread),
  ].filter(Boolean)
  const filtered = Boolean(severity || q.trim())
  return (
    <>
      <form
        role="search"
        aria-label="Filter findings"
        className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4"
        onSubmit={(e) => e.preventDefault()}
      >
        <SearchBox
          label="Search"
          placeholder="Package, application or id"
          maxLength={120}
          value={q}
          onSearch={(text) => set({ q: text })}
        />
        <SelectField
          label="Severity"
          value={severity}
          onChange={(e) => set({ severity: e.target.value })}
        >
          <option value="">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High or worse</option>
          <option value="medium">Medium or worse</option>
          <option value="low">Low or worse</option>
        </SelectField>
      </form>
      {!nothingLoaded && (
        <ExportButton kind="packages" filters={{ q: q.trim(), severity }} className="mb-4" />
      )}
      <UnreadAdvisories count={unread} />
      <section aria-label="Finding list" aria-busy={result.isPlaceholderData || undefined}>
        {result.isPending ? (
          <Skeleton rows={8} label="Loading findings" />
        ) : result.isError ? (
          <Problem error={result.error} onRetry={() => void result.refetch()} />
        ) : result.data.total === 0 ? (
          <EmptyState
            title={
              filtered
                ? 'No findings match'
                : nothingLoaded
                  ? 'Nothing to check yet'
                  : gaps.length > 0
                    ? 'Nothing found, but not everything could be checked'
                    : 'No known bad packages'
            }
          >
            {filtered ? (
              <Button onClick={() => set({ severity: null, q: null })}>Clear the filters</Button>
            ) : nothingLoaded ? (
              'No dependency list is loaded, so nothing was compared with the advisories. That is not a clean result.'
            ) : (
              `No package in the lists loaded here matches an advisory held here.${gaps.length > 0 ? ` Not checked: ${gaps.join('; ')}.` : ''}`
            )}
          </EmptyState>
        ) : (
          <>
            <Table label="Findings">
              <thead>
                <tr>
                  <Th>Package</Th>
                  <Th>Problem</Th>
                  <Th>Application</Th>
                  {nameOf && <Th>Organization</Th>}
                  <Th>Path</Th>
                  <Th>Certainty and fix</Th>
                </tr>
              </thead>
              <tbody>
                {rows.map((f) => (
                  <tr
                    key={`${f.project_id} ${f.advisory_id} ${f.package.ecosystem} ${f.package.name} ${f.package.path.join(' ')} ${f.package.version}`}
                    className="hover:bg-surface-2"
                  >
                    <Td className="min-w-36">
                      <PackageName pkg={f.package} />
                    </Td>
                    <Td className="min-w-52">
                      <Weakness finding={f} />
                    </Td>
                    <Td className="min-w-40 wrap-anywhere">
                      <Link
                        to={href('project', f.project_id)}
                        className="font-medium text-accent hover:underline"
                      >
                        {f.project}
                      </Link>
                      <div className="text-xs text-muted">{f.owner ?? 'No owner recorded'}</div>
                    </Td>
                    {nameOf && <Td className="wrap-anywhere">{nameOf(f.organization_id)}</Td>}
                    <Td className="min-w-36">
                      <PackagePath project={f.project} pkg={f.package} />
                    </Td>
                    <Td className="min-w-40 wrap-anywhere">
                      <Certainty certain={f.certain} pkg={f.package} />
                      <div className="mt-1">{fixText(f)}</div>
                    </Td>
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
      </section>
    </>
  )
}
