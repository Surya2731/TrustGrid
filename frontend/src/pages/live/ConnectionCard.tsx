import { useId, useState } from 'react'
import { useCheckConnection, useRemoveConnection, useSwitchConnection } from '@/api/live'
import type { LiveConnection } from '@/api/live'
import { useAuth } from '@/auth/AuthProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { Refused, Time } from '../incidents/parts'
import { SYSTEM, settingLabel } from './text'

export function ConnectionCard({
  connection: c,
  organization,
  allowed,
  onDone,
}: {
  connection: LiveConnection
  organization: string
  /** False while live actions are off for the whole installation. */
  allowed: boolean
  /** Says what happened, and takes focus when the button that was used is gone. */
  onDone: (message: string, gone?: boolean) => void
}) {
  const { can } = useAuth()
  const title = useId()
  const [asking, setAsking] = useState<'on' | 'remove' | null>(null)
  const check = useCheckConnection(c)
  const turn = useSwitchConnection(c)
  const remove = useRemoveConnection(c)
  const all = [check, turn, remove]
  const passed = c.checked_at !== null && !c.problem
  const busy = all.some((m) => m.isPending)
  const system = SYSTEM[c.kind].name
  const begin = () => {
    for (const change of all) change.reset()
    onDone('')
  }
  const close = () => {
    for (const change of all) change.reset()
    setAsking(null)
  }
  return (
    <section
      aria-labelledby={title}
      className="space-y-3 rounded-lg border border-border bg-surface p-4 text-sm"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <h2 id={title} className="wrap-anywhere text-base font-semibold">
            {c.name}
          </h2>
          <p className="wrap-anywhere text-muted">
            {system}, {organization}
          </p>
        </div>
        {!c.enabled ? (
          <Badge>switched off</Badge>
        ) : allowed ? (
          <Badge tone="danger">on: changes real accounts</Badge>
        ) : (
          <Badge tone="warn">on, but live actions are off</Badge>
        )}
      </div>
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1">
        {Object.entries(c.settings).map(([key, value]) => (
          <div key={key} className="contents">
            <dt className="text-muted">{settingLabel(c.kind, key)}</dt>
            <dd className="wrap-anywhere">{value}</dd>
          </div>
        ))}
        <dt className="text-muted">Credential</dt>
        <dd>Stored encrypted. It cannot be shown.</dd>
        <dt className="text-muted">Last good check</dt>
        <dd>{c.checked_at ? <Time value={c.checked_at} /> : 'Never checked'}</dd>
        <dt className="text-muted">Added by</dt>
        <dd className="wrap-anywhere">
          {c.created_by}, <Time value={c.created_at} />
        </dd>
      </dl>
      {c.problem && (
        <p className="wrap-anywhere rounded-md bg-warn-soft px-3 py-2 text-warn">
          The last check found a problem: {c.problem}
        </p>
      )}
      {can('live.manage') && (
        <>
          {asking === null && check.isError && <Refused error={check.error} />}
          {asking === null && turn.isError && <Refused error={turn.error} />}
          <div className="flex flex-wrap gap-2">
            {allowed && (
              <Button
                aria-label={`Check ${c.name}`}
                disabled={busy}
                onClick={() => {
                  begin()
                  check.mutate(undefined, {
                    onSuccess: (now) =>
                      onDone(
                        now.problem
                          ? `${c.name} was checked, and there is a problem: ${now.problem}`
                          : `${c.name} answered. Nothing was changed there.`,
                      ),
                  })
                }}
              >
                {check.isPending ? 'Checking…' : 'Check'}
              </Button>
            )}
            {c.enabled ? (
              // The safe direction: no question first.
              <Button
                aria-label={`Switch off ${c.name}`}
                disabled={busy}
                onClick={() => {
                  begin()
                  turn.mutate(undefined, {
                    onSuccess: () =>
                      onDone(`${c.name} is off. No run can reach it any more.`, true),
                  })
                }}
              >
                Switch off
              </Button>
            ) : (
              allowed && (
                <Button
                  aria-label={`Switch on ${c.name}…`}
                  aria-describedby={passed ? undefined : `${title}-first`}
                  disabled={busy || !passed}
                  onClick={() => {
                    begin()
                    setAsking('on')
                  }}
                >
                  Switch on…
                </Button>
              )
            )}
            <Button
              aria-label={`Remove ${c.name}…`}
              disabled={busy}
              onClick={() => {
                begin()
                setAsking('remove')
              }}
            >
              Remove…
            </Button>
          </div>
          {allowed && !c.enabled && !passed && (
            <p id={`${title}-first`} className="text-muted">
              Check it first. It can be switched on once a check has found no problem.
            </p>
          )}
        </>
      )}
      <Dialog
        open={asking === 'on'}
        onOpenChange={(next) => !next && close()}
        title={`Switch on ${c.name}?`}
        description={`From then on, runs in ${organization} can change real accounts in ${system}.`}
      >
        <div className="space-y-3 text-sm">
          <p className="rounded-md bg-danger-soft px-3 py-2 font-medium text-danger">
            Real accounts will be changed: people can lose access to their work.
          </p>
          <ul className="list-disc space-y-1 pl-5">
            <li>
              Every such run first needs a dry run on the real system, and then the approval of a
              person.
            </li>
            <li>Protected and emergency accounts are never touched.</li>
            <li>You can switch it off again at any time.</li>
          </ul>
          {turn.isError && <Refused error={turn.error} />}
          <div className="flex justify-end gap-2">
            <Button onClick={close}>Cancel</Button>
            <Button
              variant="danger"
              disabled={busy}
              onClick={() =>
                turn.mutate(undefined, {
                  onSuccess: () => {
                    setAsking(null)
                    onDone(`${c.name} is on. Approved live runs change real accounts there.`, true)
                  },
                })
              }
            >
              {turn.isPending ? 'Switching on…' : 'Switch on for real accounts'}
            </Button>
          </div>
        </div>
      </Dialog>
      <Dialog
        open={asking === 'remove'}
        onOpenChange={(next) => !next && close()}
        title={`Remove ${c.name}?`}
        description="The connection and its stored credential are deleted. This cannot be undone."
      >
        <div className="space-y-3 text-sm">
          <p>
            While it is gone, runs that already changed something in {system} cannot be undone from
            here. Also withdraw the credential in {system} itself: removing it here does not stop it
            from working.
          </p>
          {remove.isError && <Refused error={remove.error} />}
          <div className="flex justify-end gap-2">
            <Button onClick={close}>Cancel</Button>
            <Button
              variant="danger"
              disabled={busy}
              onClick={() =>
                remove.mutate(undefined, {
                  onSuccess: () => onDone(`${c.name} and its credential were removed.`, true),
                })
              }
            >
              {remove.isPending ? 'Removing…' : 'Remove it'}
            </Button>
          </div>
        </div>
      </Dialog>
    </section>
  )
}
