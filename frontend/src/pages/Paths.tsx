import { useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import {
  useEscalationPaths,
  useEscalationSummary,
  useIdentityEscalation,
  usePrivilegeGraph,
} from '@/api/queries'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Card, PageHeader } from '@/components/ui/Card'
import { SelectField } from '@/components/ui/Field'
import { Pagination } from '@/components/ui/Pagination'
import { EmptyState, ErrorState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { pluralize } from '@/lib/format'
import { edgeId, type Highlight } from './paths/graph'
import { PathGraph } from './paths/PathGraph'

const PAGE_SIZE = 25

function Stat({ label, value, note }: { label: string; value: string; note?: string }) {
  return (
    <div className="rounded-lg border border-border bg-surface px-4 py-3">
      <dt className="text-xs font-semibold uppercase tracking-wide text-muted">{label}</dt>
      <dd className="mt-1 text-2xl font-semibold">{value}</dd>
      {note && <dd className="text-xs text-muted">{note}</dd>}
    </div>
  )
}

export function PathsPage() {
  const [status, setStatus] = useState<'path' | 'admin'>('path')
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState<string | null>(null)
  const [focusOnly, setFocusOnly] = useState(false)

  const summary = useEscalationSummary()
  const list = useEscalationPaths({ status, page, page_size: PAGE_SIZE })
  const graph = usePrivilegeGraph({ identity: focusOnly ? (selected ?? undefined) : undefined })
  const report = useIdentityEscalation(selected)

  const highlight: Highlight | null = useMemo(() => {
    if (!report.data || report.data.nodes.length === 0) return null
    return {
      nodes: new Set(report.data.nodes.map((n) => n.key)),
      edges: new Set(report.data.edges.map(edgeId)),
    }
  }, [report.data])

  // A person in the picture is "identity:<id>"; the table knows the id.
  const choose = (identityId: string) => setSelected(identityId)
  const chooseFromGraph = (key: string) => choose(key.replace(/^identity:/, ''))
  const selectedName = list.data?.items.find((i) => i.identity_id === selected)?.name

  if (summary.isError)
    return <ErrorState error={summary.error} onRetry={() => void summary.refetch()} />

  return (
    <>
      <PageHeader
        title="Privilege paths"
        description="How an identity can reach administrator access through groups, roles and permissions, by the fewest steps. Nothing is guessed: an identity with no known roles, permissions or groups is unknown, not safe."
      />
      {summary.data && !summary.data.links_loaded && (
        <div
          role="status"
          className="mb-4 rounded-lg border border-border bg-warn-soft p-3 text-sm"
        >
          No group or role data has been imported, so only each identity&apos;s own roles and
          permissions were followed. Paths through groups cannot be found.{' '}
          <Link to="/import" className="font-medium text-accent underline">
            Import access links
          </Link>
        </div>
      )}
      {summary.data ? (
        <dl className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <Stat label="Can reach admin" value={summary.data.with_path.toLocaleString()} />
          <Stat label="Already admin" value={summary.data.already_admin.toLocaleString()} />
          <Stat
            label="Shortest path"
            value={summary.data.shortest === null ? '—' : pluralize(summary.data.shortest, 'step')}
            note={
              summary.data.longest === null
                ? undefined
                : `Longest: ${pluralize(summary.data.longest, 'step')}`
            }
          />
          <Stat
            label="No path found"
            value={summary.data.no_path.toLocaleString()}
            note={`Searched up to ${summary.data.max_depth} steps`}
          />
          <Stat
            label="Unknown"
            value={summary.data.unknown.toLocaleString()}
            note="No roles, permissions or groups known"
          />
        </dl>
      ) : (
        <Skeleton rows={2} label="Loading summary" />
      )}

      <div className="grid grid-cols-[minmax(0,1fr)] gap-4 xl:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
        <Card
          className="min-w-0"
          title="Graph"
          action={
            selected ? (
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={focusOnly}
                  onChange={(e) => setFocusOnly(e.target.checked)}
                />
                Only this identity
              </label>
            ) : undefined
          }
        >
          {graph.isPending ? (
            <Skeleton rows={6} label="Loading graph" />
          ) : graph.isError ? (
            <ErrorState error={graph.error} onRetry={() => void graph.refetch()} />
          ) : graph.data.nodes.length === 0 ? (
            <EmptyState title="Nothing to show">
              No identity can reach administrator access with the data imported so far.
            </EmptyState>
          ) : (
            <>
              {graph.data.truncated && (
                <p role="status" className="mb-2 text-sm text-muted">
                  Showing the {graph.data.shown_paths.toLocaleString()} shortest of{' '}
                  {graph.data.total_paths.toLocaleString()} paths, to keep the picture readable.
                </p>
              )}
              <PathGraph
                nodes={graph.data.nodes}
                edges={graph.data.edges}
                highlight={highlight}
                onSelect={chooseFromGraph}
              />
            </>
          )}
        </Card>

        <Card
          className="min-w-0"
          title={selected ? `Path of ${selectedName ?? 'the selected identity'}` : 'Path'}
        >
          {!selected ? (
            <p className="text-sm text-muted">
              Choose an identity in the table or the graph to see its shortest path in words.
            </p>
          ) : report.isPending ? (
            <Skeleton rows={3} label="Loading path" />
          ) : report.isError ? (
            <ErrorState error={report.error} onRetry={() => void report.refetch()} />
          ) : report.data.status === 'path' || report.data.status === 'admin' ? (
            <>
              <p className="mb-2 text-sm">
                {report.data.status === 'admin'
                  ? 'Holds administrator access itself.'
                  : `${pluralize(report.data.length ?? 0, 'step')} to administrator access.`}
              </p>
              <ol aria-label="Path in words" className="list-decimal space-y-1 pl-5 text-sm">
                {report.data.steps.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ol>
            </>
          ) : (
            <p className="text-sm">
              {
                {
                  none: 'Roles, permissions or groups are known, and none leads to administrator access.',
                  unknown:
                    'No roles, permissions or groups are known for this identity. That is unknown, not safe.',
                  too_long: `A path exists but is longer than ${report.data.max_depth} steps, so it was not followed.`,
                }[report.data.status]
              }
            </p>
          )}
        </Card>
      </div>

      <div className="mt-6">
        <SelectField
          label="Show"
          className="mb-3 max-w-64"
          value={status}
          onChange={(e) => {
            setStatus(e.target.value as 'path' | 'admin')
            setPage(1)
          }}
        >
          <option value="path">Identities that can become admin</option>
          <option value="admin">Identities that already are admin</option>
        </SelectField>
        {list.isPending ? (
          <Skeleton rows={6} label="Loading paths" />
        ) : list.isError ? (
          <ErrorState error={list.error} onRetry={() => void list.refetch()} />
        ) : list.data.items.length === 0 ? (
          <EmptyState title="Nothing to show">
            {status === 'path'
              ? 'No identity can reach administrator access with the data imported so far.'
              : 'No identity holds administrator access itself.'}
          </EmptyState>
        ) : (
          <>
            <Table label="Identities that can reach administrator access">
              <thead>
                <tr>
                  <Th>Identity</Th>
                  <Th>Distance</Th>
                  <Th>Through</Th>
                  <Th>Path</Th>
                </tr>
              </thead>
              <tbody>
                {list.data.items.map((i) => (
                  <tr key={i.identity_id} className="hover:bg-surface-2">
                    <Td>
                      <Button
                        variant="ghost"
                        className="h-auto min-h-0 px-1 py-0.5 font-medium text-accent"
                        aria-label={`Show the path of ${i.name}`}
                        aria-pressed={selected === i.identity_id}
                        onClick={() => choose(i.identity_id)}
                      >
                        {i.name}
                      </Button>
                      <div className="text-xs text-muted">
                        {i.source} · {i.external_id}{' '}
                        {!i.enabled && <Badge tone="neutral">disabled</Badge>}
                      </div>
                    </Td>
                    <Td>{pluralize(i.length, 'step')}</Td>
                    <Td>{i.via}</Td>
                    <Td className="text-muted">{i.summary}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
            <Pagination page={page} pageSize={PAGE_SIZE} total={list.data.total} onPage={setPage} />
          </>
        )}
      </div>
    </>
  )
}
