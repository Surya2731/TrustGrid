import { useState } from 'react'
import { useDecideElevation } from '@/api/access'
import type { Elevation, Move } from '@/api/access'
import { Dialog } from '@/components/ui/Dialog'
import { TextArea } from '../incidents/parts'
import { durationText } from '../incidents/text'
import { Form } from './form'
import { scopeText } from './text'

const MOVE: Record<Move, { title: string; submit: string; about: string; done: string }> = {
  approve: {
    title: 'Approve this access?',
    submit: 'Approve',
    about: 'The time counts from now, not from when it was asked for.',
    done: 'was approved.',
  },
  reject: {
    title: 'Reject this request?',
    submit: 'Reject',
    about: 'Whoever asked for it can read your reason.',
    done: 'was rejected.',
  },
  revoke: {
    title: 'End this access now?',
    submit: 'End the access',
    about: 'The role is taken away before its time is over.',
    done: 'was ended.',
  },
}

/** Shows exactly what is decided on, then does it. */
export function DecideDialog({
  item,
  move,
  onClose,
  onDone,
  returnFocus,
}: {
  item: Elevation
  move: Move
  onClose: () => void
  onDone: (message: string) => void
  returnFocus: () => HTMLElement | null
}) {
  const [reason, setReason] = useState('')
  const decide = useDecideElevation()
  const text = MOVE[move]
  const needsReason = move !== 'approve'
  return (
    <Dialog
      open
      onOpenChange={(open) => !open && onClose()}
      title={text.title}
      description={text.about}
      returnFocus={returnFocus}
    >
      <Form
        submit={text.submit}
        danger={needsReason}
        busy={decide.isPending}
        error={decide.error}
        valid={!needsReason || reason.trim() !== ''}
        onCancel={onClose}
        onSubmit={() =>
          decide.mutate(
            { item, move, reason: reason.trim() },
            { onSuccess: () => onDone(`${item.role} for ${item.identity_name} ${text.done}`) },
          )
        }
      >
        {(tried) => (
          <>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 wrap-anywhere">
              <dt className="text-muted">Who</dt>
              <dd className="font-medium">{item.identity_name}</dd>
              <dt className="text-muted">Role</dt>
              <dd className="font-medium">
                {item.role}, {scopeText(item.scope)}
              </dd>
              <dt className="text-muted">For</dt>
              <dd>{durationText(item.duration_minutes)}</dd>
              <dt className="text-muted">Reason given</dt>
              <dd>{item.reason}</dd>
              <dt className="text-muted">Asked by</dt>
              <dd>{item.requested_by}</dd>
            </dl>
            {needsReason && (
              <TextArea
                label="Why"
                required
                maxLength={500}
                value={reason}
                error={tried && !reason.trim() ? 'Say why, in a few words.' : undefined}
                onChange={(e) => setReason(e.target.value)}
              />
            )}
          </>
        )}
      </Form>
    </Dialog>
  )
}
