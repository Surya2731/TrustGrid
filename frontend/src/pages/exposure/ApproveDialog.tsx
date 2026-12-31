import { useState } from 'react'
import { useApproveTool } from '@/api/exposure'
import type { RemoteTool } from '@/api/exposure'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { TextField } from '@/components/ui/Field'
import { Refused } from '../incidents/parts'

/** One host unless "every host" is chosen: an approval stops the alerts about the tool. */
export function ApproveDialog({
  tool,
  onClose,
  onApproved,
  returnFocus,
}: {
  tool: RemoteTool
  onClose: () => void
  onApproved: (message: string) => void
  returnFocus: () => HTMLElement | null
}) {
  const [everywhere, setEverywhere] = useState(false)
  const [note, setNote] = useState('')
  const approve = useApproveTool()
  return (
    <Dialog
      open
      returnFocus={returnFocus}
      onOpenChange={(open) => !open && onClose()}
      title={`Approve ${tool.tool}`}
      description="Approve a tool only when you know who put it there and why."
    >
      <form
        className="space-y-4 text-sm"
        onSubmit={(e) => {
          e.preventDefault()
          approve.mutate(
            {
              tool,
              scope: everywhere ? undefined : tool.host,
              note: note.trim() || undefined,
            },
            {
              onSuccess: () =>
                onApproved(
                  `${tool.tool} is now approved on ${everywhere ? 'every host' : tool.host}.`,
                ),
            },
          )
        }}
      >
        <fieldset disabled={approve.isPending}>
          <legend className="font-medium">Where may it be used?</legend>
          {[false, true].map((all) => (
            <label key={String(all)} className="mt-1 flex min-h-8 items-center gap-2 wrap-anywhere">
              <input
                type="radio"
                name="scope"
                checked={everywhere === all}
                onChange={() => setEverywhere(all)}
              />
              <span className="min-w-0">{all ? 'On every host' : `Only on ${tool.host}`}</span>
            </label>
          ))}
        </fieldset>
        <p className="text-muted wrap-anywhere">
          TRUSTGRID no longer raises an alert for it on{' '}
          {everywhere ? 'any host of this organization' : 'this host'}. You can undo this.
        </p>
        <TextField
          label="Note (optional)"
          hint="Who uses it, and what for"
          maxLength={500}
          value={note}
          disabled={approve.isPending}
          onChange={(e) => setNote(e.target.value)}
        />
        {approve.isError && <Refused error={approve.error} />}
        <div className="flex flex-wrap gap-2">
          <Button type="submit" variant="primary" disabled={approve.isPending}>
            Approve
          </Button>
          <Button onClick={onClose}>Cancel</Button>
        </div>
      </form>
    </Dialog>
  )
}
