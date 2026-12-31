import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useMemo, useRef, useState } from 'react'
import { api } from '@/api/client'
import { isSupplyQuery, useSupplyProject } from '@/api/supply'
import type { SupplyPackage, SupplyProjectDetail } from '@/api/supply'
import { useAuth } from '@/auth/AuthProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { SelectField, TextField } from '@/components/ui/Field'
import { Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { formatDateTime, pluralize } from '@/lib/format'
import { useOrganizationName } from '../incidents/hooks'
import { Problem, Refused } from '../incidents/parts'
import { Certainty, LinesLeftOut, PackageName, PackagePath, Weakness } from './parts'
import { KIND_LABEL, ecosystemText, fixText, unreadText } from './text'

const STEP = 50

function Packages({ project }: { project: SupplyProjectDetail }) {
  const [q, setQ] = useState('')
  const [only, setOnly] = useState('')
  const [limit, setLimit] = useState(STEP)
  const rows = useMemo(() => {
    const text = q.trim().toLowerCase()
    const fits = (p: SupplyPackage) =>
      (only === '' || (only === 'direct' ? p.direct : !p.pinned)) &&
      (text === '' || p.name.toLowerCase().includes(text))
    return project.items.filter(fits)
  }, [project.items, q, only])
  return (
    <section aria-label="Packages">
      <h3 className="mb-2 text-sm font-semibold">Packages</h3>
      {project.items.length === 0 ? (
        <p className="text-sm text-muted">The file names no packages.</p>
      ) : (
        <>
          <div className="mb-3 grid gap-3 sm:grid-cols-2">
            <TextField
              label="Find a package"
              type="search"
              maxLength={255}
              value={q}
              onChange={(e) => {
                setQ(e.target.value)
                setLimit(STEP)
              }}
            />
            <SelectField
              label="Show"
              value={only}
              onChange={(e) => {
                setOnly(e.target.value)
                setLimit(STEP)
              }}
            >
              <option value="">All packages</option>
              <option value="direct">Direct only</option>
              <option value="unpinned">Not pinned only</option>
            </SelectField>
          </div>
          <p className="mb-2 text-xs text-muted" aria-live="polite">
            {rows.length === 0
              ? 'No packages match.'
              : `Showing ${Math.min(limit, rows.length).toLocaleString()} of ${pluralize(rows.length, 'package')}`}
          </p>
          {rows.length > 0 && (
            <Table compact label="Packages">
              <thead>
                <tr>
                  <Th>Package</Th>
                  <Th>Path</Th>
                </tr>
              </thead>
              <tbody>
                {rows.slice(0, limit).map((p, i) => (
                  <tr key={i}>
                    <Td>
                      <PackageName pkg={p} />
                      {!p.pinned && <Badge tone="warn">not pinned</Badge>}
                    </Td>
                    <Td>{p.direct ? 'Direct' : <PackagePath project={project.name} pkg={p} />}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
          {rows.length > limit && (
            <Button className="mt-2" onClick={() => setLimit(limit + STEP)}>
              Show more packages
            </Button>
          )}
        </>
      )}
    </section>
  )
}

function Forget({ project, onGone }: { project: SupplyProjectDetail; onGone: () => void }) {
  const queryClient = useQueryClient()
  const [asking, setAsking] = useState(false)
  const box = useRef<HTMLElement>(null)
  const remove = useMutation({
    mutationFn: () =>
      api<void>(`/supply/projects/${project.id}`, {
        method: 'DELETE',
        organization: project.organization_id,
      }),
    onSuccess: () => {
      onGone()
      // Its own query is left out: it would only be told that the application is gone.
      void queryClient.invalidateQueries({
        predicate: (q) => isSupplyQuery(q.queryKey) && q.queryKey[0] !== 'supply-project',
      })
    },
  })
  return (
    <section ref={box} aria-label="Delete" className="space-y-2">
      <Button aria-expanded={asking} onClick={() => setAsking(!asking)}>
        Delete this application
      </Button>
      {asking && (
        <div className="rounded-md border border-danger/40 p-3 text-sm">
          <p>
            Its dependency list and findings are deleted, and “Are we affected?” no longer covers
            it. The application itself is not touched.
          </p>
          <div className="mt-2 flex flex-wrap gap-2">
            <Button variant="danger" disabled={remove.isPending} onClick={() => remove.mutate()}>
              {remove.isPending ? 'Deleting…' : 'Yes, delete it'}
            </Button>
            <Button
              autoFocus
              onClick={() => {
                setAsking(false)
                remove.reset()
                box.current?.querySelector('button')?.focus()
              }}
            >
              Keep it
            </Button>
          </div>
          {remove.isError && (
            <div className="mt-2">
              <Refused error={remove.error} />
            </div>
          )}
        </div>
      )}
    </section>
  )
}

function Details({
  project: p,
  unread,
  onGone,
}: {
  project: SupplyProjectDetail
  /** Advisory records that could not be read. */
  unread: number
  onGone: () => void
}) {
  const { can } = useAuth()
  return (
    <div className="space-y-5">
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm wrap-anywhere">
        <dt className="text-muted">Owner</dt>
        <dd>{p.owner ?? <span className="text-muted">No owner recorded</span>}</dd>
        <dt className="text-muted">Read from</dt>
        <dd>
          {p.manifest} · {KIND_LABEL[p.kind] ?? p.kind}
        </dd>
        <dt className="text-muted">Packages from</dt>
        <dd>{ecosystemText(p.ecosystem)}</dd>
        <dt className="text-muted">Packages</dt>
        <dd>
          {p.packages.toLocaleString()}, {p.direct.toLocaleString()} direct,{' '}
          {p.unpinned.toLocaleString()} not pinned
        </dd>
        <dt className="text-muted">List sent in</dt>
        <dd>{formatDateTime(p.updated_at)}</dd>
        {p.synthetic && (
          <>
            <dt className="text-muted">Data</dt>
            <dd>Synthetic demo data</dd>
          </>
        )}
      </dl>
      {!p.complete && (
        <p className="rounded-md bg-warn-soft px-3 py-2 text-sm text-warn wrap-anywhere">
          <span className="font-medium">This list is incomplete.</span> {p.incomplete_reason}
          <span className="block">A package that is not listed here may still be in use.</span>
        </p>
      )}
      <section aria-label="Findings">
        <h3 className="mb-2 text-sm font-semibold">Findings</h3>
        {p.project_findings.length === 0 ? (
          <p className="text-sm text-muted">
            No package here matches an advisory held here.
            {!p.complete || unread > 0
              ? ` Not everything could be checked: ${[!p.complete && 'the list is incomplete', unread > 0 && unreadText(unread)].filter(Boolean).join('; ')}.`
              : ' New advisories can change that.'}
          </p>
        ) : (
          <ul className="space-y-2">
            {p.project_findings.map((f, i) => (
              <li key={i} className="space-y-1 rounded-md border border-border p-3 text-sm">
                <PackageName pkg={f.package} />
                <Weakness finding={f} />
                <PackagePath project={p.name} pkg={f.package} />
                <p>
                  <Certainty certain={f.certain} pkg={f.package} />
                </p>
                <p className="wrap-anywhere">
                  <span className="font-medium">What to do: </span>
                  {fixText(f)}
                </p>
              </li>
            ))}
          </ul>
        )}
      </section>
      {p.problems.length > 0 && (
        <section aria-label="Lines left out">
          <h3 className="mb-2 text-sm font-semibold">Lines that were left out</h3>
          <p className="mb-2 text-sm text-muted">
            These were not read as packages, so they are not checked.
            {p.problem_count > p.problems.length &&
              ` The first ${p.problems.length.toLocaleString()} of ${p.problem_count.toLocaleString()}.`}
          </p>
          <LinesLeftOut problems={p.problems} />
        </section>
      )}
      <Packages project={p} />
      {can('datasets.purge') && <Forget project={p} onGone={onGone} />}
    </div>
  )
}

export function ProjectDrawer({
  id,
  onClose,
  onDeleted,
  returnFocus,
  unread,
}: {
  id: string
  unread: number
  onClose: () => void
  onDeleted: () => void
  returnFocus: () => HTMLElement | null
}) {
  const detail = useSupplyProject(id)
  const nameOf = useOrganizationName()
  const p = detail.data
  return (
    <Dialog
      side
      open
      onOpenChange={(open) => !open && onClose()}
      returnFocus={returnFocus}
      title={p?.name ?? 'Application'}
      description={(p && nameOf?.(p.organization_id)) || undefined}
    >
      {detail.isPending ? (
        <Skeleton rows={6} label="Loading application" />
      ) : detail.isError ? (
        <Problem
          error={detail.error}
          onRetry={() => void detail.refetch()}
          missing="There is no such application here. It may belong to another organization, or its list was deleted."
        />
      ) : (
        <Details project={detail.data} unread={unread} onGone={onDeleted} />
      )}
    </Dialog>
  )
}
