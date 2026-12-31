import { useId, useRef, useState } from 'react'
import { useReviewPerson } from '@/api/exposure'
import type { PersonReview, PersonRisk } from '@/api/exposure'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { Refused, TextArea } from '../incidents/parts'
import { DECISIONS } from './text'

export function ReviewDialog({
  person,
  onClose,
  onSaved,
}: {
  person: PersonRisk
  onClose: () => void
  onSaved: () => void
}) {
  const [review, setReview] = useState<PersonReview['review'] | null>(null)
  const [note, setNote] = useState('')
  const [tried, setTried] = useState(false)
  const save = useReviewPerson()
  const form = useRef<HTMLFormElement>(null)
  const missing = useId()
  return (
    <Dialog
      open
      onOpenChange={(open) => !open && onClose()}
      title={`Review ${person.name}`}
      description="This records what a person decided. TRUSTGRID tells nobody and changes nothing else."
    >
      <form
        ref={form}
        noValidate
        className="space-y-4 text-sm"
        onSubmit={(e) => {
          e.preventDefault()
          setTried(true)
          if (!review) form.current?.querySelector<HTMLInputElement>('input')?.focus()
          else if (!note.trim()) form.current?.querySelector('textarea')?.focus()
          else
            save.mutate({ person, review: { review, note: note.trim() } }, { onSuccess: onSaved })
        }}
      >
        <fieldset
          disabled={save.isPending}
          aria-describedby={tried && !review ? missing : undefined}
        >
          <legend className="font-medium">What did you decide?</legend>
          {DECISIONS.map((d) => (
            <label key={d.value} className="mt-2 flex items-start gap-2">
              <input
                type="radio"
                name="review"
                className="mt-1"
                checked={review === d.value}
                onChange={() => setReview(d.value)}
              />
              <span>
                <span className="font-medium">{d.label}</span>
                <span className="block text-muted">{d.about}</span>
              </span>
            </label>
          ))}
          {tried && !review && (
            <p id={missing} role="alert" className="mt-1 text-xs text-danger">
              Choose what you decided.
            </p>
          )}
        </fieldset>
        <div>
          <TextArea
            label="Why"
            required
            maxLength={500}
            value={note}
            disabled={save.isPending}
            onChange={(e) => setNote(e.target.value)}
            error={tried && review && !note.trim() ? 'Say why, in a few words.' : undefined}
          />
          <p className="mt-1 text-xs text-muted">
            Everyone who can open this page can read it. Write facts, and no more about the person
            than is needed.
          </p>
        </div>
        {save.isError && <Refused error={save.error} />}
        <div className="flex flex-wrap gap-2">
          <Button type="submit" variant="primary" disabled={save.isPending}>
            Save the review
          </Button>
          <Button onClick={onClose}>Cancel</Button>
        </div>
      </form>
    </Dialog>
  )
}
