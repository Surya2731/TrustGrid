import { Link } from 'react-router-dom'
import { useAttackCoverage } from '@/api/detection'
import type { AttackCoverage, AttackTechnique } from '@/api/detection'
import { useAuth } from '@/auth/AuthProvider'
import { SeverityBadge } from '@/components/ui/Badge'
import { Card } from '@/components/ui/Card'
import { Dialog } from '@/components/ui/Dialog'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { cn } from '@/lib/cn'
import { pluralize } from '@/lib/format'
import { useFilters } from '../incidents/hooks'
import { Problem } from '../incidents/parts'
import { sourceText } from '../timeline/text'
import { AllTogether, Figure, StatusMark } from './parts'
import { STATUS, STATUSES, byTactic } from './text'

const nameOf = (t: AttackTechnique) => `${t.id} ${t.name}`

function Cell({ technique: t, href }: { technique: AttackTechnique; href: string }) {
  return (
    // The whole cell can be clicked; the name is the link, so that is what gets read out.
    <li className="relative rounded-md border border-border bg-surface px-3 py-2 hover:bg-surface-2">
      <Link
        to={href}
        replace
        className="wrap-anywhere text-sm font-medium underline-offset-2 after:absolute after:inset-0 hover:underline"
      >
        {nameOf(t)}
      </Link>
      <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1">
        <StatusMark status={t.status} />
        {t.top && (
          <span className="rounded bg-accent-soft px-1.5 text-xs text-accent">In the report</span>
        )}
      </div>
      {t.rules.length > 0 && (
        <p className="wrap-anywhere mt-1 text-xs text-muted">
          {t.rules.map((r) => (r.enabled ? r.id : `${r.id} (off)`)).join(', ')}
        </p>
      )}
      {t.missing_sources.length > 0 && (
        <p className="wrap-anywhere mt-1 text-xs text-muted">
          Missing: {t.missing_sources.map(sourceText).join(', ')}
        </p>
      )}
    </li>
  )
}

function Technique({ technique: t }: { technique: AttackTechnique }) {
  const { can } = useAuth()
  return (
    <div className="space-y-5 text-sm">
      <div>
        <StatusMark status={t.status} />
        <p className="mt-1">{STATUS[t.status].meaning}</p>
        <p className="wrap-anywhere mt-1 text-muted">
          Tactic: {t.tactic}. {t.top && 'The threat report names this technique. '}
          {pluralize(t.alerts_30d, 'alert')} in the last 30 days.
        </p>
      </div>
      {t.missing_sources.length > 0 && (
        <section>
          <h3 className="mb-1 font-semibold">Missing logs</h3>
          <p className="text-muted">Its rules read these, and none has arrived:</p>
          <ul aria-label="Missing logs" className="my-1 list-disc pl-5">
            {t.missing_sources.map((source) => (
              <li key={source} className="wrap-anywhere">
                {sourceText(source)}
              </li>
            ))}
          </ul>
          {can('collectors.read') && (
            <Link to="/collectors" className="text-accent underline underline-offset-2">
              Open Collectors
            </Link>
          )}
        </section>
      )}
      <section>
        <h3 className="mb-1 font-semibold">Rules</h3>
        {t.rules.length === 0 ? (
          <p className="text-muted">No rule looks for this technique.</p>
        ) : (
          <Table compact label="Rules">
            <thead>
              <tr>
                <Th>Rule</Th>
                <Th>Severity</Th>
                <Th>State</Th>
              </tr>
            </thead>
            <tbody>
              {t.rules.map((r) => (
                <tr key={r.id}>
                  <Td className="wrap-anywhere">
                    {r.name}
                    <div className="text-xs text-muted">{r.id}</div>
                  </Td>
                  <Td>
                    <SeverityBadge severity={r.severity} />
                  </Td>
                  <Td>{r.enabled ? 'on' : 'switched off'}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </section>
    </div>
  )
}

function Matrix({ coverage }: { coverage: AttackCoverage }) {
  const filters = useFilters()
  const status = filters.pick('status', STATUSES)
  const onlyTop = filters.get('top') === 'yes'
  const all = coverage.techniques
  const inScope = all.filter((t) => !onlyTop || t.top)
  const shown = inScope.filter((t) => !status || t.status === status)
  const open = byTactic(all.filter((t) => t.top && t.status !== 'covered')).flatMap(
    (g) => g.techniques,
  )
  const wanted = filters.get('technique')
  const technique = all.find((t) => t.id === wanted)
  const own = coverage.rules_without_technique
  return (
    <div className="space-y-5">
      <AllTogether />
      <div className="grid gap-3 sm:grid-cols-2">
        <Figure
          label="Top techniques from the report"
          value={`${coverage.top_covered} of ${coverage.top_total} covered`}
        />
        <Figure label="All techniques" value={`${coverage.covered} of ${coverage.total} covered`} />
      </div>
      {open.length > 0 && (
        <Card title="Top techniques to work on">
          <ul aria-label="Top techniques not covered" className="space-y-1.5 text-sm">
            {open.map((t) => (
              <li key={`${t.tactic} ${t.id}`} className="flex flex-wrap items-center gap-x-3">
                <span className="wrap-anywhere">{nameOf(t)}</span>
                <StatusMark status={t.status} />
              </li>
            ))}
          </ul>
        </Card>
      )}

      <div>
        <div
          role="group"
          aria-label="Filter by status"
          className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4"
        >
          {STATUSES.map((s) => (
            <button
              key={s}
              type="button"
              aria-pressed={status === s}
              onClick={() => filters.set({ status: status === s ? null : s })}
              className={cn(
                'rounded-md border bg-surface px-3 py-2 text-left hover:bg-surface-2',
                status === s ? 'border-accent ring-1 ring-accent' : 'border-border',
              )}
            >
              <StatusMark status={s} />{' '}
              <span className="text-sm font-semibold">
                {inScope.filter((t) => t.status === s).length}
              </span>{' '}
              <span className="block text-xs text-muted">{STATUS[s].meaning}</span>
            </button>
          ))}
        </div>
        <label className="mt-3 flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={onlyTop}
            onChange={(e) => filters.set({ top: e.target.checked ? 'yes' : null })}
          />
          Only the report&apos;s top techniques
        </label>
      </div>

      <section aria-label="Techniques by tactic">
        {shown.length === 0 ? (
          <EmptyState title="No techniques match">Take a filter away to see more.</EmptyState>
        ) : (
          <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            {byTactic(shown).map((group) => (
              <div key={group.tactic} className="min-w-0">
                <h2 className="wrap-anywhere mb-2 text-sm font-semibold">{group.tactic}</h2>
                <ul aria-label={group.tactic} className="space-y-2">
                  {group.techniques.map((t) => (
                    <Cell key={t.id} technique={t} href={filters.href('technique', t.id)} />
                  ))}
                </ul>
              </div>
            ))}
          </div>
        )}
      </section>

      {own.length > 0 && (
        <p className="wrap-anywhere text-sm text-muted">
          {own.length} of your own rules {own.length === 1 ? 'names' : 'name'} no technique, so the
          figures above leave out what {own.length === 1 ? 'it finds' : 'they find'}:{' '}
          {own.join(', ')}
        </p>
      )}

      <Dialog
        side
        open={wanted !== ''}
        onOpenChange={(isOpen) => !isOpen && filters.close('technique')}
        title={technique ? nameOf(technique) : 'Technique not found'}
      >
        {technique ? (
          <Technique technique={technique} />
        ) : (
          <p className="text-sm">The coverage list has no technique with this id.</p>
        )}
      </Dialog>
    </div>
  )
}

export function Attack() {
  const coverage = useAttackCoverage()
  if (coverage.isPending) return <Skeleton rows={8} label="Loading coverage" />
  if (coverage.isError)
    return <Problem error={coverage.error} onRetry={() => void coverage.refetch()} />
  if (coverage.data.techniques.length === 0)
    return (
      <EmptyState title="No techniques yet">
        Techniques appear here once there are rules that name them.
      </EmptyState>
    )
  return <Matrix coverage={coverage.data} />
}
