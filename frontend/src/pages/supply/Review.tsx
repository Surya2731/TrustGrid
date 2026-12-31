import { Link } from 'react-router-dom'
import { useSupplyReview } from '@/api/supply'
import type { DependencyReview, SupplyProject } from '@/api/supply'
import { SeverityBadge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { SelectField } from '@/components/ui/Field'
import { Pagination } from '@/components/ui/Pagination'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { formatDate, pluralize } from '@/lib/format'
import { useFilters, useOrganizationName, usePastTheEnd } from '../incidents/hooks'
import { Problem } from '../incidents/parts'
import { PackagePath } from './parts'
import { REVIEW_LABEL, ecosystemText } from './text'

const PAGE_SIZE = 25
type Code = DependencyReview['flags'][number]['code']
const CODES = Object.keys(REVIEW_LABEL) as Code[]

/** Not known to be bad, but worth a look before it is trusted. */
export function Review({ projects }: { projects: SupplyProject[] }) {
  const nameOf = useOrganizationName()
  const { get, pick, page, set, href } = useFilters()
  const code = pick('code', CODES)
  const app = projects.find((p) => p.id === get('app'))?.id ?? ''
  const result = useSupplyReview({ page, page_size: PAGE_SIZE, code, project_id: app })
  const onPage = (p: number) => set({ page: p === 1 ? null : String(p) })
  const past = usePastTheEnd(
    page,
    PAGE_SIZE,
    result.isPlaceholderData ? undefined : result.data?.total,
    onPage,
  )
  const filtered = Boolean(code || app)
  const incomplete = projects.filter((p) => !p.complete).length
  return (
    <>
      <p className="mb-4 max-w-prose text-sm text-muted">
        These packages are not known to be bad. Something about them is worth a look before they are
        trusted. A list can only show what is in it: whether a package runs a script, for one, is
        not in every kind of file.
      </p>
      <form
        role="search"
        aria-label="Filter dependencies"
        className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4"
        onSubmit={(e) => e.preventDefault()}
      >
        <SelectField
          label="What stands out"
          value={code}
          onChange={(e) => set({ code: e.target.value })}
        >
          <option value="">Anything</option>
          {CODES.map((c) => (
            <option key={c} value={c}>
              {REVIEW_LABEL[c]}
            </option>
          ))}
        </SelectField>
        <SelectField label="Application" value={app} onChange={(e) => set({ app: e.target.value })}>
          <option value="">All applications</option>
          {projects.map((p) => (
            <option key={p.id} value={p.id}>
              {nameOf ? `${p.name} (${nameOf(p.organization_id)})` : p.name}
            </option>
          ))}
        </SelectField>
      </form>
      <section aria-label="Dependency list" aria-busy={result.isPlaceholderData || undefined}>
        {result.isPending || past ? (
          <Skeleton rows={8} label="Loading dependencies" />
        ) : result.isError ? (
          <Problem error={result.error} onRetry={() => void result.refetch()} />
        ) : result.data.total === 0 ? (
          projects.length === 0 ? (
            <EmptyState title="Nothing to review yet">
              No dependency list is loaded, so nothing was looked at.
            </EmptyState>
          ) : filtered ? (
            <EmptyState title="Nothing matches">
              <Button onClick={() => set({ code: null, app: null })}>Clear the filters</Button>
            </EmptyState>
          ) : incomplete > 0 ? (
            <EmptyState title="Nothing found, but not everything could be checked">
              {pluralize(incomplete, 'application')} with an incomplete list.
            </EmptyState>
          ) : (
            <EmptyState title="Nothing stands out">
              No package in the lists loaded here is new, unpinned or unusual.
            </EmptyState>
          )
        ) : (
          <>
            <Table label="Dependencies to review">
              <thead>
                <tr>
                  <Th>Package</Th>
                  <Th>What stands out</Th>
                  <Th>Application</Th>
                  {nameOf && <Th>Organization</Th>}
                  <Th>Path</Th>
                  <Th>First seen</Th>
                </tr>
              </thead>
              <tbody>
                {result.data.items.map((d) => (
                  <tr
                    key={`${d.project_id} ${d.ecosystem} ${d.package} ${d.version} ${d.path.join(' ')}`}
                    className="hover:bg-surface-2"
                  >
                    <Td className="min-w-36 wrap-anywhere">
                      <span className="font-medium">{d.package}</span>{' '}
                      <span className={d.version ? undefined : 'text-warn'}>
                        {d.version ?? 'not pinned'}
                      </span>
                      <div className="text-xs text-muted">
                        {ecosystemText(d.ecosystem)}
                        {d.previous_version && ` · before: ${d.previous_version}`}
                      </div>
                    </Td>
                    <Td className="min-w-52">
                      <ul className="space-y-1.5">
                        {d.flags.map((flag, i) => (
                          <li key={i} className="wrap-anywhere">
                            <SeverityBadge severity={flag.severity} />{' '}
                            <span className="font-medium">
                              {REVIEW_LABEL[flag.code] ?? flag.code}
                            </span>
                            <div className="text-muted">{flag.text}</div>
                          </li>
                        ))}
                      </ul>
                    </Td>
                    <Td className="min-w-36 wrap-anywhere">
                      <Link
                        to={href('project', d.project_id)}
                        className="font-medium text-accent hover:underline"
                      >
                        {d.project}
                      </Link>
                    </Td>
                    {nameOf && <Td className="wrap-anywhere">{nameOf(d.organization_id)}</Td>}
                    <Td className="min-w-36">
                      <PackagePath project={d.project} pkg={{ name: d.package, path: d.path }} />
                    </Td>
                    <Td className="whitespace-nowrap">{formatDate(d.first_seen)}</Td>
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
          </>
        )}
      </section>
    </>
  )
}
