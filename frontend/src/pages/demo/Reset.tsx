import type { useResetDemo } from '@/api/platform'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { Refused } from '../incidents/parts'

export function Reset({
  played,
  reset,
  asking,
  onAsking,
  returnFocus,
}: {
  played: string[]
  reset: ReturnType<typeof useResetDemo>
  asking: boolean
  onAsking: (asking: boolean) => void
  /** Where the keyboard goes once this button is gone; null while it is still there. */
  returnFocus: () => HTMLElement | null | undefined
}) {
  return (
    <>
      <Button
        onClick={() => {
          reset.reset()
          onAsking(true)
        }}
      >
        Reset the demo
      </Button>
      <Dialog
        open={asking}
        onOpenChange={onAsking}
        title="Reset the guided demo?"
        returnFocus={returnFocus}
      >
        <div className="wrap-anywhere space-y-3 text-sm">
          <p>
            This removes everything that the demo made in the organization “Guided demo”
            {played.length > 0 && ` when these were played: ${played.join(', ')}`}.
          </p>
          <ul className="list-inside list-disc">
            <li>
              the made-up events, accounts, devices and connected apps, and the simulated systems
            </li>
            <li>the alerts and incidents that came of them, with their notes</li>
            <li>the playbook runs that were started on those incidents</li>
            <li>the organization itself, unless somebody has an account in it</li>
          </ul>
          <p>
            Nothing of any other organization is touched, and the audit log keeps its record. It
            cannot be undone, but every scenario can be played again.
          </p>
          {reset.isError && <Refused error={reset.error} />}
          <div className="flex flex-wrap gap-2">
            <Button variant="danger" disabled={reset.isPending} onClick={() => reset.mutate()}>
              {reset.isPending ? 'Removing…' : 'Remove it all'}
            </Button>
            <Button onClick={() => onAsking(false)}>Keep it</Button>
          </div>
        </div>
      </Dialog>
    </>
  )
}
