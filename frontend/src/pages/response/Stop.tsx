import { OctagonX } from 'lucide-react'
import { useSetStop, useStop } from '@/api/stop'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { ReasonForm, Refused, Time } from '../incidents/parts'

/** Shown while the emergency stop is on, wherever somebody would wonder why nothing happens. */
export function StopBanner({
  onLift,
  tellUnknown,
}: {
  /** Left out for those who may not lift it. */
  onLift?: () => void
  /** Say so when it could not be read. Only where runs are started. */
  tellUnknown?: boolean
}) {
  const { data, isError } = useStop()
  if (!data)
    return isError && tellUnknown ? (
      <p className="mb-4 text-sm text-muted">
        Whether all containment is stopped could not be read. The server refuses runs while it is.
      </p>
    ) : null
  if (!data.stopped) return null
  return (
    <section
      aria-label="All containment is stopped"
      className="mb-4 flex flex-wrap items-start gap-3 rounded-lg border border-danger bg-danger-soft px-4 py-3 text-sm text-danger"
    >
      <OctagonX size={18} aria-hidden className="mt-0.5 shrink-0" />
      <div className="min-w-0 flex-1 basis-56">
        <p className="font-semibold">All containment is stopped</p>
        <p>
          No playbook run changes anything, in any organization, until an administrator of the
          platform lifts the stop. Dry runs on simulated systems and undoing still work.
        </p>
        <p className="wrap-anywhere mt-1">
          {data.by ? `Stopped by ${data.by}` : 'Stopped'}
          {data.since && (
            <>
              , <Time value={data.since} />
            </>
          )}
          {data.reason && `: ${data.reason}`}
        </p>
      </div>
      {onLift && <Button onClick={onLift}>Lift the stop</Button>}
    </section>
  )
}

/** Confirms the stop, or the lifting of it. Both need a reason: it is in the audit log. */
export function StopDialog({
  stopped,
  onClose,
  returnFocus,
}: {
  /** What it will be afterwards. */
  stopped: boolean
  onClose: () => void
  returnFocus: () => HTMLElement | null
}) {
  const set = useSetStop()
  return (
    <Dialog
      open
      onOpenChange={(open) => !open && onClose()}
      returnFocus={returnFocus}
      title={stopped ? 'Stop all containment?' : 'Lift the stop?'}
    >
      <div className="space-y-3 text-sm">
        <p>
          {stopped
            ? 'This is for every organization, on simulated and on real systems. A run that is going ends after its present step, and nothing can be approved. What was done already stays done, and can still be undone. Only an administrator of the platform can lift the stop.'
            : 'Playbook runs can change things again, in every organization, and automatic playbooks can start again where that is allowed. A run that was approved and had not begun has ended as failed: it does not come back, so ask for it again if it is still needed.'}
        </p>
        {set.isError && <Refused error={set.error} />}
        <ReasonForm
          label={stopped ? 'Why is everything stopped?' : 'Why is it lifted?'}
          missing="Say why, so that everybody knows."
          submit={stopped ? 'Stop all containment' : 'Lift the stop'}
          maxLength={500}
          busy={set.isPending}
          danger={stopped}
          onSubmit={(reason) => set.mutate({ stopped, reason }, { onSuccess: onClose })}
          onCancel={onClose}
        />
      </div>
    </Dialog>
  )
}
