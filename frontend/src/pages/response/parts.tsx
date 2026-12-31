import {
  Building2,
  CircleCheck,
  CircleDashed,
  CircleX,
  Clock,
  LoaderCircle,
  Minus,
  ShieldAlert,
  SkipForward,
  TimerOff,
} from 'lucide-react'
import type { LucideIcon } from 'lucide-react'
import { Link } from 'react-router-dom'
import type { RunAction, RunStatus, RunSummary } from '@/api/response'
import { usePlaybooks, useWaitingRuns } from '@/api/response'
import { reaches, useLiveConnections } from '@/api/live'
import { useOrganization } from '@/auth/OrganizationProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { cn } from '@/lib/cn'
import { MODE, RUN_STATUS, stepText } from './text'

/** Said on every tab: what an action can reach, and what may happen without asking anybody. */
export function About() {
  const { data, isError } = usePlaybooks()
  const connections = useLiveConnections()
  const connected = reaches(connections.data)
  const real = data?.simulated === false || connected
  return (
    <div
      role="note"
      aria-label="What actions reach"
      className={cn(
        'mb-4 flex items-start gap-3 rounded-lg px-4 py-3 text-sm',
        real ? 'bg-danger-soft text-danger' : 'bg-info-soft text-info',
      )}
    >
      <ShieldAlert size={18} aria-hidden className="mt-0.5 shrink-0" />
      <div>
        <p className="font-medium">
          {connected
            ? 'Runs marked “real systems” change real accounts. Check every target before you approve one. Every other run stays on the simulated systems.'
            : real
              ? 'Actions reach real systems. Check every target before you approve.'
              : connections.isError
                ? 'Whether a real system is connected could not be read. Unless one is, actions reach simulated systems only.'
                : 'Actions reach simulated systems only. No real account, device or network is touched.'}
        </p>
        <p>
          {data
            ? MODE[data.action_mode]
            : isError
              ? 'Which mode is on could not be read.'
              : 'Looking up which mode is on…'}
        </p>
      </div>
    </div>
  )
}

export function RunBadge({ status }: { status: RunStatus }) {
  return <Badge tone={RUN_STATUS[status].tone}>{RUN_STATUS[status].label}</Badge>
}

/** The marks that tell a run on real systems from a simulated one wherever a run is shown. */
export function RunMarks({ run }: { run: RunSummary }) {
  return (
    <>
      {run.live && (
        <Badge tone="danger">
          <Building2 size={12} aria-hidden className="mr-1" /> real systems
        </Badge>
      )}
      {run.dry_run && <Badge tone="info">dry run</Badge>}
    </>
  )
}

const STEP_ICON: Record<RunAction['status'], { Icon: LucideIcon; colour: string }> = {
  waiting: { Icon: Clock, colour: 'text-muted' },
  running: { Icon: LoaderCircle, colour: 'text-info animate-spin' },
  done: { Icon: CircleCheck, colour: 'text-ok' },
  no_change: { Icon: Minus, colour: 'text-muted' },
  skipped: { Icon: SkipForward, colour: 'text-muted' },
  failed: { Icon: CircleX, colour: 'text-danger' },
  timed_out: { Icon: TimerOff, colour: 'text-danger' },
  planned: { Icon: CircleDashed, colour: 'text-info' },
}
export function StepMark({ status, run }: { status: RunAction['status']; run: RunStatus }) {
  const { Icon, colour } = STEP_ICON[status]
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap text-xs font-medium">
      <Icon size={16} aria-hidden className={cn('shrink-0', colour)} />
      {stepText(status, run)}
    </span>
  )
}

export function AskedBy({ run }: { run: RunSummary }) {
  return (
    <span className="wrap-anywhere">
      {run.started_by_rule ? 'TRUSTGRID, by itself' : (run.requested_by ?? 'Unknown')}
    </span>
  )
}

/** Two runs of one playbook for one incident do the same thing twice. Said before a second is asked
 *  for; it can still be, when the first no longer fits. */
export function AlreadyWaiting({
  incidentId,
  organizationId,
  playbookId,
}: {
  incidentId: string
  organizationId: string
  playbookId: string
}) {
  const waiting = useWaitingRuns(playbookId && incidentId, organizationId).data?.items ?? []
  const same = waiting.filter((run) => run.playbook_id === playbookId)
  return (
    <div aria-live="polite">
      {same.length > 0 && (
        <p className="wrap-anywhere rounded-md bg-warn-soft px-3 py-2 text-sm text-warn">
          {same.map((run, n) => (
            <span key={run.id}>
              {n > 0 && ', '}
              <Link to={`/response?run=${run.id}`} className="font-medium underline">
                {run.reference}
              </Link>
            </span>
          ))}{' '}
          of this playbook already {same.length === 1 ? 'waits' : 'wait'} for approval for this
          incident. Look there before you ask for another.
        </p>
      )}
    </div>
  )
}

/** A run is asked for in one organization. Staff looking at all of them are offered the one that the
 *  thing in front of them belongs to; the address stays, so they come back to where they were. */
export function SwitchTo({ organizationId, what }: { organizationId: string; what: string }) {
  const { organizations, select } = useOrganization()
  const name = organizations.find((o) => o.id === organizationId)?.name ?? 'its organization'
  return (
    <div role="group" aria-label="Choose the organization" className="space-y-2 text-sm">
      <p className="wrap-anywhere">
        {what} belongs to {name}. You are looking at all organizations, and a run is asked for in
        one.
      </p>
      <Button variant="primary" onClick={() => select(organizationId)}>
        Switch to {name}
      </Button>
    </div>
  )
}
