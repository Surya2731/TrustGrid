import { useEffect, useRef } from 'react'
import { Link } from 'react-router-dom'
import { useRefreshAfterRun, useRun } from '@/api/response'
import type { RunDetail } from '@/api/response'
import { Dialog } from '@/components/ui/Dialog'
import { Skeleton } from '@/components/ui/States'
import { AfterRun } from '../incidents/Contain'
import { useOrganizationName } from '../incidents/hooks'
import { Problem, Refused, Time, ZoneNote } from '../incidents/parts'
import { Decide } from './Decide'
import { Steps } from './Steps'
import { AskedBy, RunBadge, RunMarks } from './parts'
import { REAL_ACCOUNTS } from './text'

/** What the state of the run means for the systems, in one line. */
const outcome = (run: RunDetail): string => {
  if (run.live && run.dry_run && run.status === 'done')
    return 'Dry run on the real systems: they were only read, and nothing was changed.'
  if (run.dry_run && run.status !== 'blocked')
    return 'Dry run: nothing was changed. This is what a full run would do.'
  if (run.actions.some((a) => a.rollback === 'failed'))
    return 'Not every step could be undone. The steps say which, and why.'
  switch (run.status) {
    case 'waiting_approval':
      return 'Nothing has been changed yet.'
    case 'rejected':
    case 'blocked':
      return 'Nothing was changed.'
    case 'failed':
      return 'It did not finish. The steps show what was done and what was not.'
    case 'rolled_back':
      return 'What could be undone is back as it was.'
    default:
      return ''
  }
}

function Details({ run, onOpen }: { run: RunDetail; onOpen: (run: RunDetail) => void }) {
  const status = useRef<HTMLDivElement>(null)
  const refresh = useRefreshAfterRun()
  // The list, the systems and the incident were read before the run moved on.
  const before = useRef(run.status)
  useEffect(() => {
    if (before.current === run.status) return
    before.current = run.status
    void refresh()
    // The button that had the focus went with the old status. Without this the keyboard is lost.
    if (!document.activeElement || document.activeElement === document.body) status.current?.focus()
  })
  return (
    <div className="space-y-5 text-sm">
      {run.live && !run.dry_run && (
        <p className="rounded-md bg-danger-soft px-3 py-2 font-medium text-danger">
          This run is on the real systems, not on simulated ones.
          {(run.status === 'waiting_approval' || run.status === 'running') && ` ${REAL_ACCOUNTS}`}
        </p>
      )}
      <div ref={status} tabIndex={-1} aria-live="polite" className="space-y-1 focus:outline-none">
        <div className="flex flex-wrap items-center gap-2">
          <RunBadge status={run.status} />
          <RunMarks run={run} />
        </div>
        <p>{outcome(run)}</p>
      </div>
      {run.blocked_reasons.length > 0 && (
        <div className="rounded-md bg-surface-2 p-3">
          <h3 className="font-semibold">
            {run.status === 'blocked' ? 'The guardrails stopped it' : 'What the guardrails found'}
          </h3>
          <ul className="list-disc pl-5">
            {run.blocked_reasons.map((reason) => (
              <li key={reason} className="wrap-anywhere">
                {reason}
              </li>
            ))}
          </ul>
          {run.status === 'waiting_approval' && (
            <p className="mt-1 text-muted">
              Approving does not lift the protection of a protected account.
            </p>
          )}
        </div>
      )}
      <AfterRun run={run} />
      <Decide run={run} status={status} onOpen={onOpen} />
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1">
        {run.incident_id && (
          <>
            <dt className="text-muted">Incident</dt>
            <dd>
              <Link to={`/incidents?incident=${run.incident_id}`} className="text-accent underline">
                {run.incident_reference ?? 'Open the incident'}
              </Link>
            </dd>
          </>
        )}
        <dt className="text-muted">Playbook</dt>
        <dd className="wrap-anywhere">
          {run.playbook_id}, version {run.playbook_version}
        </dd>
        <dt className="text-muted">Asked for by</dt>
        <dd>
          <AskedBy run={run} />, <Time value={run.created_at} />
        </dd>
        {run.decided_by && (
          <>
            <dt className="text-muted">Decided by</dt>
            <dd className="wrap-anywhere">{run.decided_by}</dd>
          </>
        )}
        {run.decision_reason && (
          <>
            <dt className="text-muted">Reason given</dt>
            <dd className="wrap-anywhere whitespace-pre-wrap">{run.decision_reason}</dd>
          </>
        )}
        {run.finished_at && (
          <>
            <dt className="text-muted">Finished</dt>
            <dd>
              <Time value={run.finished_at} />
            </dd>
          </>
        )}
      </dl>
      <Steps run={run} />
      <ZoneNote />
    </div>
  )
}

export function RunDrawer({
  id,
  onOpen,
  onClose,
  returnFocus,
}: {
  id: string
  onOpen: (run: RunDetail) => void
  onClose: () => void
  returnFocus: () => HTMLElement | null
}) {
  const detail = useRun(id)
  const nameOf = useOrganizationName()
  const run = detail.data
  return (
    <Dialog
      side
      open
      onOpenChange={(open) => !open && onClose()}
      returnFocus={returnFocus}
      title={run ? `${run.reference} ${run.playbook_name}` : 'Playbook run'}
      description={(run && nameOf?.(run.organization_id)) || undefined}
    >
      {detail.isPending ? (
        <Skeleton rows={6} label="Loading the run" />
      ) : !run ? (
        <Problem
          error={detail.error}
          onRetry={() => void detail.refetch()}
          missing="There is no such run here. It may belong to another organization, or its data was removed."
        />
      ) : (
        <>
          {/* What was read last stays: a dropped connection must not hide a run in progress. */}
          {detail.isError && (
            <div className="mb-3">
              <Refused error={detail.error} />
            </div>
          )}
          <Details key={run.id} run={run} onOpen={onOpen} />
        </>
      )}
    </Dialog>
  )
}
