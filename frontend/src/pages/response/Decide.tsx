import { useEffect, useId, useRef, useState } from 'react'
import type { ReactNode, RefObject } from 'react'
import { ApiError, messageOf } from '@/api/client'
import {
  useApproveRun,
  usePlaybooks,
  useRejectRun,
  useRollBackRun,
  useStartRun,
  useStopRun,
} from '@/api/response'
import type { RunAction, RunDetail } from '@/api/response'
import { useStop } from '@/api/stop'
import { useAuth } from '@/auth/AuthProvider'
import { Button } from '@/components/ui/Button'
import { cn } from '@/lib/cn'
import { pluralize } from '@/lib/format'
import { useTarget } from '../detection/hooks'
import { ReasonForm, Refused } from '../incidents/parts'
import { Reversible } from './Playbooks'
import { Target } from './Steps'
import { AlreadyWaiting, SwitchTo } from './parts'
import { NO_FULL_RUN, REAL_ACCOUNTS, nextText, overText } from './text'
import type { DecideForm } from './text'

function Failure({ error }: { error: unknown }) {
  if (!(error instanceof ApiError) || error.status !== 409) return <Refused error={error} />
  // The run is not what it was on the screen. It has been read again by now.
  return (
    <div role="alert" className="wrap-anywhere rounded-md bg-danger-soft px-3 py-2 text-danger">
      <p className="font-medium">{messageOf(error)}</p>
      <p>{nextText(error.code)}</p>
    </div>
  )
}

/** Says exactly what is about to be touched. Takes focus, so that it is read out. */
function Confirm({
  run,
  asking,
  busy,
  over,
  onApprove,
  onCancel,
}: {
  run: RunDetail
  /** Asks for the run on the real systems that this dry run was for, instead of approving one. */
  asking?: boolean
  busy: boolean
  /** Why there is nothing left to approve: somebody was quicker. */
  over?: string | null
  onApprove: () => void
  onCancel: () => void
}) {
  const box = useRef<HTMLElement>(null)
  useEffect(() => box.current?.focus(), [])
  const title = asking ? 'Ask for a run on the real systems?' : `Approve ${run.reference}?`
  const steps = run.actions.filter((a) => a.status !== 'skipped')
  const alone = run.actions.filter((a) => a.status === 'skipped')
  const systems = run.live ? 'in the real systems' : 'on simulated systems'
  const targets =
    run.affected === 0
      ? `no account, host or other target ${systems}`
      : `${pluralize(run.affected, 'target')} ${systems}`
  return (
    <section
      ref={box}
      tabIndex={-1}
      aria-label={title}
      className={cn(
        'space-y-3 rounded-md border p-3',
        run.live ? 'border-danger' : 'border-border',
      )}
    >
      <h3 className="font-semibold">{title}</h3>
      {run.live && (
        <p className="rounded-md bg-danger-soft px-3 py-2 font-medium text-danger">
          {REAL_ACCOUNTS}
        </p>
      )}
      {over && (
        <p role="alert" className="wrap-anywhere rounded-md bg-warn-soft px-3 py-2 text-warn">
          {over}
        </p>
      )}
      <p>
        {asking
          ? `Nothing happens yet: somebody has to approve it first. It would act on ${targets}.`
          : `It starts at once and acts on ${targets}.`}{' '}
        {steps.length === 0
          ? 'No step is left to do.'
          : asking
            ? 'These are its steps:'
            : 'Your approval covers exactly these steps:'}
      </p>
      {steps.length > 0 && (
        <ol aria-label="What it will act on" className="space-y-2">
          {steps.map((a) => (
            <li key={a.id} className="border-l-2 border-border pl-3">
              <p className="wrap-anywhere font-medium">{a.name}</p>
              <Target action={a} />
              <Reversible yes={a.reversible} />
            </li>
          ))}
        </ol>
      )}
      {alone.length > 0 && (
        <div className="rounded-md bg-surface-2 p-3">
          <h4 className="font-medium">Left alone</h4>
          <ul aria-label="Left alone" className="mt-1 space-y-2">
            {alone.map((a) => (
              <li key={a.id} className="wrap-anywhere">
                {a.name}
                {a.target && (
                  <>
                    {' '}
                    (<strong>{a.target}</strong>)
                  </>
                )}
                <span className="block text-muted">{a.reason ?? 'No reason was given.'}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      <div className="flex flex-wrap gap-2">
        <Button
          variant={run.live ? 'danger' : 'primary'}
          disabled={busy}
          // Not "disabled": that would take the place of the keyboard away.
          aria-disabled={over ? true : undefined}
          className={over ? 'cursor-not-allowed opacity-50' : undefined}
          onClick={() => !over && onApprove()}
        >
          {asking
            ? busy
              ? 'Asking…'
              : 'Ask for it'
            : busy
              ? 'Starting…'
              : run.live
                ? 'Approve and change real accounts'
                : 'Approve and start'}
        </Button>
        <Button onClick={onCancel}>Cancel</Button>
      </div>
    </section>
  )
}

function Undoing({ label, actions }: { label: string; actions: RunAction[] }) {
  if (actions.length === 0) return null
  return (
    <div>
      <h3 className="font-medium">{label}</h3>
      <ul aria-label={label} className="list-disc pl-5">
        {actions.map((a) => (
          <li key={a.id} className="wrap-anywhere">
            {a.name}
            {a.target && ` (${a.target})`}
          </li>
        ))}
      </ul>
    </div>
  )
}

/** Approve, reject or undo a run, or turn a dry run into one that changes something. */
export function Decide({
  run,
  status,
  onOpen,
}: {
  run: RunDetail
  /** Gets focus when a form here closes: the button that opened it may be gone. */
  status: RefObject<HTMLElement | null>
  onOpen: (run: RunDetail) => void
}) {
  const { can, user } = useAuth()
  const { needsOrganization } = useTarget()
  const mode = usePlaybooks().data?.action_mode
  const approve = useApproveRun(run)
  const reject = useRejectRun(run)
  const undo = useRollBackRun(run)
  const stop = useStopRun(run)
  const start = useStartRun()
  const all = [approve, reject, undo, stop, start]
  const allStopped = useStop().data?.stopped === true
  const whyOff = useId()
  // The server answers at once and the run goes on until its present step is over.
  const [stopping, setStopping] = useState(false)
  const busy = all.some((m) => m.isPending)
  const failed = all.find((m) => m.isError)
  const [form, setForm] = useState<DecideForm | 'live' | null>(null)
  const open = (which: typeof form) => {
    for (const change of all) change.reset()
    setForm(which)
  }
  const close = () => {
    setForm(null)
    status.current?.focus()
  }
  // Somebody else may decide while a form is open here. It stays, with what was typed.
  const over = form && form !== 'live' && !busy ? overText(run, form) : null
  const reason = (
    which: 'reject' | 'withdraw' | 'stop',
    words: { label: string; missing: string; submit: string },
  ) => (
    <ReasonForm
      {...words}
      maxLength={500}
      busy={busy}
      over={over}
      danger={which === 'stop'}
      onSubmit={(text) =>
        (which === 'reject' ? reject : stop).mutate(text, {
          onSuccess: () => {
            setStopping(which === 'stop')
            close()
          },
        })
      }
      onCancel={close}
    />
  )
  const ask = (live: boolean) =>
    start.mutate(
      {
        playbookId: run.playbook_id,
        incidentId: run.incident_id!,
        organization: run.organization_id,
        dryRun: false,
        live,
      },
      { onSuccess: onOpen },
    )
  const buttons = (children: ReactNode) => <div className="flex flex-wrap gap-2">{children}</div>
  const waiting = run.status === 'waiting_approval'
  const mayDecide = can('response.approve')
  const mayWithdraw = waiting && can('response.run') && run.requested_by === user?.email
  const mayAskForMore =
    run.dry_run &&
    run.status === 'done' &&
    run.incident_id !== null &&
    can('response.run') &&
    (mode === 'approval' || mode === 'auto')

  return (
    <section aria-label="Actions" className="space-y-3">
      {/* A run that was refused before it began says nothing about the one on the screen. */}
      {failed &&
        (failed === start ? <Refused error={start.error} /> : <Failure error={failed.error} />)}
      {waiting && !mayDecide && (
        <p>Someone who may approve has to decide. Nothing has been changed yet.</p>
      )}
      {waiting && mayDecide && mode === 'dry_run' && <p>It cannot be approved: {NO_FULL_RUN}</p>}
      {waiting && mayDecide && mode !== 'dry_run' && allStopped && (
        <p id={whyOff}>All containment is stopped, so nothing can be approved now.</p>
      )}
      {form === null &&
        waiting &&
        (mayDecide || mayWithdraw) &&
        buttons(
          <>
            {mayDecide && mode !== 'dry_run' && (
              <Button
                variant="primary"
                disabled={busy || allStopped}
                aria-describedby={allStopped ? whyOff : undefined}
                onClick={() => open('approve')}
              >
                Approve
              </Button>
            )}
            {mayDecide && (
              <Button disabled={busy} onClick={() => open('reject')}>
                Reject
              </Button>
            )}
            {mayWithdraw && (
              <Button disabled={busy} onClick={() => open('withdraw')}>
                Withdraw
              </Button>
            )}
          </>,
        )}
      {form === 'approve' && (
        <Confirm
          run={run}
          busy={busy}
          over={over}
          onApprove={() =>
            approve.mutate(undefined, {
              onSuccess: close,
              // The plan on the screen was not the one there is now: it has to be looked at first.
              onError: (error) => {
                if (error instanceof ApiError && error.status === 409) close()
              },
            })
          }
          onCancel={close}
        />
      )}
      {form === 'reject' &&
        reason('reject', {
          label: 'Why is it rejected?',
          missing: 'Say why, so that the person who asked knows.',
          submit: 'Reject the run',
        })}
      {form === 'withdraw' &&
        reason('withdraw', {
          label: 'Why is it withdrawn?',
          missing: 'Say why, so that whoever was going to approve it knows.',
          submit: 'Withdraw the run',
        })}
      {stopping && run.status === 'running' && (
        <p role="status">Stopping after the present step.</p>
      )}
      {form === null &&
        run.status === 'running' &&
        mayDecide &&
        !stopping &&
        buttons(
          <Button variant="danger" disabled={busy} onClick={() => open('stop')}>
            Stop this run
          </Button>,
        )}
      {form === 'stop' && (
        <div className="space-y-3">
          <p>
            It ends after its present step. The steps that have not begun are not done. What was
            done already stays done: once the run has ended you can undo what can be undone.
          </p>
          {reason('stop', {
            label: 'Why is it stopped?',
            missing: 'Say why it is stopped.',
            submit: 'Stop now',
          })}
        </div>
      )}
      {(run.can_roll_back || form === 'undo') &&
        mayDecide &&
        (mode === 'dry_run' ? (
          <p>It cannot be undone now: {NO_FULL_RUN}</p>
        ) : form === 'undo' ? (
          <div className="space-y-3">
            <Undoing
              label="Will be undone"
              actions={run.actions.filter(
                (a) => a.reversible && a.status === 'done' && a.rollback !== 'done',
              )}
            />
            <Undoing
              label="Cannot be undone"
              actions={run.actions.filter((a) => !a.reversible && a.status === 'done')}
            />
            {run.live && <p className="font-medium">This changes the real systems again.</p>}
            <p className="text-muted">
              A target that something else changed since is left as it is, and the step says so.
            </p>
            <ReasonForm
              label="Why is it undone?"
              missing="Say why it is undone."
              submit="Undo now"
              maxLength={500}
              busy={busy}
              over={over}
              onSubmit={(text) => undo.mutate(text, { onSuccess: close })}
              onCancel={close}
            />
          </div>
        ) : (
          buttons(
            <Button disabled={busy} onClick={() => open('undo')}>
              Undo this run
            </Button>,
          )
        ))}
      {mayAskForMore && (
        <AlreadyWaiting
          incidentId={run.incident_id!}
          organizationId={run.organization_id}
          playbookId={run.playbook_id}
        />
      )}
      {mayAskForMore &&
        (needsOrganization ? (
          <SwitchTo organizationId={run.organization_id} what={run.reference} />
        ) : run.live ? (
          form === 'live' ? (
            <Confirm run={run} asking busy={busy} onApprove={() => ask(true)} onCancel={close} />
          ) : (
            buttons(
              <Button variant="danger" disabled={busy} onClick={() => open('live')}>
                Ask for a run on the real systems
              </Button>,
            )
          )
        ) : (
          buttons(
            <Button variant="primary" disabled={busy} onClick={() => ask(false)}>
              Ask for the full run
            </Button>,
          )
        ))}
    </section>
  )
}
