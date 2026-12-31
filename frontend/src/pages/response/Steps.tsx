import type { RunAction, RunDetail } from '@/api/response'
import { Table, Td, Th } from '@/components/ui/Table'
import { Time } from '../incidents/parts'
import { Reversible } from './Playbooks'
import { StepMark } from './parts'
import { KIND, actionText, isOver, stateRows } from './text'

function State({ action: a }: { action: RunAction }) {
  const rows = stateRows(a.before, a.after)
  if (rows.length === 0) return null
  return (
    <div className="mt-2">
      <Table compact label={`State of ${a.name}`}>
        <thead>
          <tr>
            <Th>State</Th>
            <Th>Before</Th>
            <Th>{a.status === 'planned' ? 'Would become' : 'After'}</Th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.name}>
              <Td className="wrap-anywhere">{row.name}</Td>
              <Td className="wrap-anywhere">{row.before}</Td>
              <Td className="wrap-anywhere">
                <span className={row.changed ? 'font-semibold' : undefined}>{row.after}</span>
                {row.changed && <span className="text-muted">, changed</span>}
              </Td>
            </tr>
          ))}
        </tbody>
      </Table>
    </div>
  )
}

const undoText = (a: RunAction): string => {
  const why = a.rollback_reason ? `: ${a.rollback_reason}` : ''
  if (a.rollback === 'done') return `Undone${why}`
  return a.rollback === 'failed' ? `Not undone${why}` : `Cannot be undone${why}`
}

/** What a step acts on, by kind and name. */
export function Target({ action: a }: { action: RunAction }) {
  if (a.target === null)
    return <span className="text-muted">{actionText(a.action)}, no target</span>
  return (
    <span className="wrap-anywhere">
      {actionText(a.action)}:{' '}
      {/* A message acts on nothing: what it names is the channel it goes to. */}
      {a.target_kind === 'none' ? 'channel' : KIND[a.target_kind].toLowerCase()}{' '}
      <strong>{a.target}</strong>
    </span>
  )
}

export function Steps({ run }: { run: RunDetail }) {
  const over = run.actions.filter((a) => isOver(a.status)).length
  // In a dry run or a rejected one every step is settled, but none of them was carried out.
  const started =
    !run.dry_run && ['running', 'done', 'failed', 'rolled_back'].includes(run.status) && over > 0
  return (
    <section>
      <div className="mb-2 flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="font-semibold">Steps</h3>
        <p role="status" className="text-xs text-muted">
          {started && `${over} of ${run.actions.length} steps finished`}
        </p>
      </div>
      {run.actions.length === 0 ? (
        <p className="text-muted">This run has no steps.</p>
      ) : (
        <ol aria-label="Steps" className="space-y-2">
          {run.actions.map((a) => (
            <li key={a.id} className="rounded-md border border-border p-3">
              <div className="flex flex-wrap items-start justify-between gap-x-3 gap-y-1">
                <p className="wrap-anywhere min-w-0 font-medium">
                  {a.position}. {a.name}
                </p>
                <StepMark status={a.status} run={run.status} />
              </div>
              <Target action={a} />
              {a.reason && <p className="wrap-anywhere mt-1">{a.reason}</p>}
              <State action={a} />
              {a.rollback === 'none' ? (
                <Reversible yes={a.reversible} />
              ) : (
                <p className="wrap-anywhere mt-1 font-medium">{undoText(a)}</p>
              )}
              {a.finished_at && !run.dry_run && (
                <p className="mt-1 text-xs text-muted">
                  Finished <Time value={a.finished_at} />
                </p>
              )}
            </li>
          ))}
        </ol>
      )}
    </section>
  )
}
