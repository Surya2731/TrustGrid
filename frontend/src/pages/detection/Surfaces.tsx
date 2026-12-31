import { CircleCheck, Unplug } from 'lucide-react'
import { Link } from 'react-router-dom'
import { useSurfaceReport } from '@/api/detection'
import type { SurfaceCoverage } from '@/api/detection'
import { useCollectorPacks } from '@/api/queries'
import type { Pack } from '@/api/types'
import { useAuth } from '@/auth/AuthProvider'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { pluralize } from '@/lib/format'
import { Problem, Time, ZoneNote } from '../incidents/parts'
import { sourceText } from '../timeline/text'
import { AllTogether } from './parts'
import { SURFACE_SOURCES } from './text'

/** What to connect for one surface. packs is undefined while they are not known. */
function HowToClose({ surface, packs }: { surface: SurfaceCoverage; packs: Pack[] | undefined }) {
  const kinds = SURFACE_SOURCES[surface.surface] ?? []
  const fitting = packs?.filter((p) => kinds.includes(p.source_type))
  const silent = fitting?.filter((p) => p.collectors > 0) ?? []
  const names = (list: Pack[]) => list.map((p) => p.name).join(', ')
  return (
    <>
      {kinds.length > 0 && <p>Needs logs of this kind: {kinds.map(sourceText).join(' or ')}.</p>}
      {silent.length > 0 ? (
        <p>
          {names(silent)} {silent.length === 1 ? 'is' : 'are'} connected but silent: check the
          health of the source.
        </p>
      ) : fitting && fitting.length > 0 ? (
        <p>Packs that bring them in: {names(fitting)}.</p>
      ) : (
        fitting && <p>No pack brings these logs in yet.</p>
      )}
    </>
  )
}

function BlindSpots({ surfaces }: { surfaces: SurfaceCoverage[] }) {
  const { can } = useAuth()
  const packs = useCollectorPacks()
  return (
    <section aria-label="Blind spots">
      <h2 className="mb-2 text-sm font-semibold">Blind spots</h2>
      {surfaces.length === 0 ? (
        <p className="text-sm">No blind spots: every surface sends logs.</p>
      ) : (
        <ul className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
          {surfaces.map((s) => (
            <li
              key={s.surface}
              aria-label={s.label}
              className="wrap-anywhere space-y-1 rounded-lg border border-border bg-surface p-4 text-sm"
            >
              <h3 className="flex items-center gap-2 font-semibold">
                <Unplug size={16} aria-hidden className="shrink-0 text-warn" />
                {s.label}
              </h3>
              <p className="text-muted">
                {s.last_event_at ? (
                  <>
                    Silent since <Time value={s.last_event_at} />.
                  </>
                ) : (
                  'No logs have arrived.'
                )}
                {s.rules > 0 &&
                  ` ${pluralize(s.rules, 'rule')} ${s.rules === 1 ? 'is' : 'are'} waiting for these logs.`}
              </p>
              <HowToClose surface={s} packs={packs.data?.items} />
              {can('collectors.read') && (
                <Link
                  to="/collectors"
                  aria-label={`Open Collectors for ${s.label}`}
                  className="inline-block text-accent underline underline-offset-2"
                >
                  Open Collectors
                </Link>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

export function Surfaces() {
  const report = useSurfaceReport()
  if (report.isPending) return <Skeleton rows={8} label="Loading attack surfaces" />
  if (report.isError) return <Problem error={report.error} onRetry={() => void report.refetch()} />
  const { surfaces, covered, total, score } = report.data
  if (surfaces.length === 0) return <EmptyState title="No attack surfaces yet" />
  return (
    <div className="space-y-6">
      <AllTogether />
      <div className="max-w-md rounded-lg border border-border bg-surface px-4 py-3">
        <p className="text-xs text-muted">Coverage score</p>
        <p className="text-3xl font-semibold">
          {score} <span className="text-sm font-normal text-muted">out of 100</span>
        </p>
        <div
          role="meter"
          aria-label="Coverage score"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={score}
          className="my-2 h-2 overflow-hidden rounded-full bg-accent-soft"
        >
          <div className="h-full rounded-full bg-accent" style={{ width: `${score}%` }} />
        </div>
        <p className="text-sm">
          {covered} of {total} surfaces send logs
        </p>
        <p className="text-xs text-muted">
          A surface counts when events from it arrived in the last 30 days.
        </p>
      </div>

      <BlindSpots surfaces={surfaces.filter((s) => !s.covered)} />

      <section>
        <h2 className="mb-2 text-sm font-semibold">All surfaces, last 30 days</h2>
        <Table label="Attack surfaces">
          <thead>
            <tr>
              <Th>Surface</Th>
              <Th>Logs</Th>
              <Th>Events</Th>
              <Th>Newest event</Th>
              <Th>Sources</Th>
              <Th>Rules on</Th>
              <Th>Incidents</Th>
            </tr>
          </thead>
          <tbody>
            {surfaces.map((s) => (
              <tr key={s.surface}>
                <Td className="font-medium">{s.label}</Td>
                <Td>
                  <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium">
                    {s.covered ? (
                      <CircleCheck size={16} aria-hidden className="text-ok" />
                    ) : (
                      <Unplug size={16} aria-hidden className="text-warn" />
                    )}
                    {s.covered ? 'Arriving' : 'Blind spot'}
                  </span>
                </Td>
                <Td>{s.events_30d.toLocaleString()}</Td>
                <Td>
                  <Time value={s.last_event_at} />
                </Td>
                <Td className="wrap-anywhere">
                  {s.sources.length ? (
                    s.sources.join(', ')
                  ) : (
                    <span className="text-muted">none</span>
                  )}
                </Td>
                <Td>{s.rules}</Td>
                <Td>{s.incidents_30d}</Td>
              </tr>
            ))}
          </tbody>
        </Table>
        <ZoneNote className="mt-2" />
      </section>
    </div>
  )
}
