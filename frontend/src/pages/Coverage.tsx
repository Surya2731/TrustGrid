import { Info } from 'lucide-react'
import { useState } from 'react'
import { useProblemCoverage } from '@/api/platform'
import type { BuildStatus, ProblemCoverageBoard } from '@/api/platform'
import { Button } from '@/components/ui/Button'
import { PageHeader } from '@/components/ui/Card'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { cn } from '@/lib/cn'
import { Problem, StatusMark } from './coverage/Problem'
import { STATUS, STATUSES } from './coverage/text'
import { Problem as LoadProblem, Time } from './incidents/parts'

function Board({ board }: { board: ProblemCoverageBoard }) {
  const [status, setStatus] = useState<BuildStatus | null>(null)
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set())
  const { items } = board
  if (items.length === 0) return <EmptyState title="No problems to show" />
  const shown = status ? items.filter((p) => p.status === status) : items
  const allOpen = shown.every((p) => open.has(p.id))
  const toggle = (id: string) => {
    const next = new Set(open)
    if (!next.delete(id)) next.add(id)
    setOpen(next)
  }
  return (
    <>
      <div
        role="note"
        aria-label="What the numbers mean"
        className="mb-4 flex items-start gap-3 rounded-lg bg-info-soft px-4 py-3 text-sm text-info"
      >
        <Info size={18} aria-hidden className="mt-0.5 shrink-0" />
        <div className="wrap-anywhere min-w-0">
          <p>{board.note}</p>
          <p className="mt-1">
            As of <Time value={board.as_of} />.
          </p>
        </div>
      </div>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div role="group" aria-label="Filter by status" className="flex flex-wrap gap-2">
          {STATUSES.map((s) => (
            <button
              key={s}
              type="button"
              aria-pressed={status === s}
              title={STATUS[s].meaning}
              onClick={() => setStatus(status === s ? null : s)}
              className={cn(
                'flex min-h-9 items-center gap-2 rounded-md border bg-surface px-3 hover:bg-surface-2',
                status === s ? 'border-accent ring-1 ring-accent' : 'border-border',
              )}
            >
              <StatusMark status={s} />
              <strong>{items.filter((p) => p.status === s).length}</strong>
            </button>
          ))}
        </div>
        <Button onClick={() => setOpen(new Set(allOpen ? [] : items.map((p) => p.id)))}>
          {allOpen ? 'Hide' : 'Show'} all features
        </Button>
      </div>
      <p role="status" className={status ? 'mb-2 text-sm text-muted' : 'sr-only'}>
        {status && `Showing ${shown.length} of ${items.length} problems.`}
      </p>
      <ul aria-label="Problems" className="space-y-3">
        {shown.map((p) => (
          <li key={p.id}>
            <Problem problem={p} open={open.has(p.id)} onToggle={() => toggle(p.id)} />
          </li>
        ))}
      </ul>
    </>
  )
}

export function CoveragePage() {
  const board = useProblemCoverage()
  return (
    <>
      <PageHeader
        title="Problem coverage"
        description="The problems that the threat report describes, what it found, and what TRUSTGRID has built and tested for each."
      />
      {board.isPending ? (
        <Skeleton rows={8} label="Loading problem coverage" />
      ) : board.isError ? (
        <LoadProblem error={board.error} onRetry={() => void board.refetch()} />
      ) : (
        <Board board={board.data} />
      )}
    </>
  )
}
