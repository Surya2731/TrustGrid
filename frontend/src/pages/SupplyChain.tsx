import { useRef, useState } from 'react'
import { useSupplyProjects } from '@/api/supply'
import { useAuth } from '@/auth/AuthProvider'
import { Button } from '@/components/ui/Button'
import { PageHeader } from '@/components/ui/Card'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { Tabs } from '@/components/ui/Tabs'
import { useFilters } from './incidents/hooks'
import { Problem } from './incidents/parts'
import { Applications } from './supply/Applications'
import { Findings } from './supply/Findings'
import { ManifestDialog } from './supply/ManifestDialog'
import { ProjectDrawer } from './supply/ProjectDrawer'
import { Review } from './supply/Review'
import { UnreadAdvisories } from './supply/parts'

function Stat({ label, value, note }: { label: string; value: number; note?: string }) {
  return (
    <div className="rounded-lg border border-border bg-surface px-4 py-3">
      <dt className="text-xs font-semibold uppercase tracking-wide text-muted">{label}</dt>
      <dd className="mt-1 text-2xl font-semibold">{value.toLocaleString()}</dd>
      {note && <dd className="text-xs text-muted">{note}</dd>}
    </div>
  )
}

export function SupplyChainPage() {
  const { can } = useAuth()
  const { get, pick, set, close } = useFilters()
  const projects = useSupplyProjects()
  const [sending, setSending] = useState(false)
  const body = useRef<HTMLDivElement>(null)
  const open = get('project')
  // Focus goes back to the link that opened the drawer. Two cases have none to go back to: the
  // page was opened with the drawer already in its address, or the application was just deleted.
  const [linked] = useState(open)
  const deleted = useRef(false)
  const tab = pick('tab', ['findings', 'review']) || 'applications'
  const items = projects.data?.items ?? []
  const sum = (pickOne: (p: (typeof items)[number]) => number) =>
    items.reduce((total, p) => total + pickOne(p), 0)
  const none = projects.isSuccess && items.length === 0

  return (
    <>
      <PageHeader
        title="Supply chain"
        description="The packages your applications are built from, compared with known vulnerable and malicious ones."
        actions={
          can('imports.write') && (
            <Button variant="primary" onClick={() => setSending(true)}>
              Send in a dependency list
            </Button>
          )
        }
      />
      <div ref={body} tabIndex={-1} className="focus:outline-none">
        {projects.isPending ? (
          <Skeleton rows={8} label="Loading applications" />
        ) : projects.isError ? (
          <Problem error={projects.error} onRetry={() => void projects.refetch()} />
        ) : (
          <>
            {!none && (
              <dl className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                <Stat label="Applications" value={items.length} />
                <Stat label="With findings" value={projects.data.affected_projects} />
                <Stat label="Packages" value={projects.data.packages} />
                <Stat
                  label="Not pinned"
                  value={sum((p) => p.unpinned)}
                  note="Their version can change from one build to the next"
                />
              </dl>
            )}
            <Tabs
              label="Supply chain"
              value={tab}
              onValueChange={(value) =>
                set({
                  tab: value === 'applications' ? null : value,
                  q: null,
                  severity: null,
                  code: null,
                  app: null,
                })
              }
              tabs={[
                {
                  value: 'applications',
                  label: 'Applications',
                  count: items.length,
                  content: none ? (
                    <EmptyState title="No dependency lists yet">
                      {can('imports.write')
                        ? 'Send in a requirements file, an npm lockfile or a CycloneDX file to see what an application is built from.'
                        : 'Nobody has sent in an application’s dependency list. That is not the same as having no bad packages.'}
                    </EmptyState>
                  ) : (
                    <>
                      <UnreadAdvisories count={projects.data.advisory_problems} />
                      <Applications items={items} />
                    </>
                  ),
                },
                {
                  value: 'findings',
                  label: 'Findings',
                  count: sum((p) => p.findings),
                  content: (
                    <Findings
                      nothingLoaded={none}
                      incomplete={items.filter((p) => !p.complete).length}
                    />
                  ),
                },
                { value: 'review', label: 'Review', content: <Review projects={items} /> },
              ]}
            />
          </>
        )}
      </div>
      {can('imports.write') && (
        <ManifestDialog
          open={sending}
          onClose={() => setSending(false)}
          onOpenProject={(id) => {
            setSending(false)
            set({ project: id })
          }}
        />
      )}
      {open && (
        <ProjectDrawer
          key={open}
          id={open}
          unread={projects.data?.advisory_problems ?? 0}
          onClose={() => close('project')}
          onDeleted={() => {
            deleted.current = true
            close('project')
          }}
          returnFocus={() => {
            if (deleted.current) {
              deleted.current = false
              return body.current
            }
            return open === linked
              ? (document.getElementById(`application-${open}`) ?? body.current)
              : null
          }}
        />
      )}
    </>
  )
}
