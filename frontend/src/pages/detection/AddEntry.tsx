import { useRef, useState } from 'react'
import type { FormEvent } from 'react'
import { useAddEntry } from '@/api/detection'
import type { ReferenceEntry, ReferenceList } from '@/api/detection'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { TextField } from '@/components/ui/Field'
import { Refused, TextArea, ZoneNote } from '../incidents/parts'
import { fromLocalInput } from '../timeline/time'
import { useTarget } from './hooks'
import { VALUE_LABEL, matchText } from './text'

export function AddEntry({
  list,
  onClose,
  onAdded,
  returnFocus,
}: {
  list: ReferenceList
  onClose: () => void
  onAdded: (entry: ReferenceEntry) => void
  /** Needed because the first box takes focus before the dialog can see what had it. */
  returnFocus: () => HTMLElement | null
}) {
  const { name } = useTarget()
  const add = useAddEntry(list.name)
  const form = useRef<HTMLFormElement>(null)
  const [typed, setTyped] = useState({ value: '', scope: '', from: '', until: '', note: '' })
  const [tried, setTried] = useState(false)
  const field = (key: keyof typeof typed) => ({
    value: typed[key],
    onChange: (e: { target: { value: string } }) => setTyped({ ...typed, [key]: e.target.value }),
  })
  const value = typed.value.trim()
  const from = fromLocalInput(typed.from)
  const until = fromLocalInput(typed.until, true)
  const valueError = tried && !value ? 'Give a value.' : undefined
  const backwards = from !== '' && until !== '' && until < from
  const submit = (e: FormEvent) => {
    e.preventDefault()
    setTried(true)
    if (!value || backwards) {
      form.current?.querySelectorAll('input')[value ? 3 : 0]?.focus()
      return
    }
    const scope = typed.scope.trim()
    const note = typed.note.trim()
    add.mutate(
      {
        value,
        ...(scope && { scope }),
        ...(from && { starts_at: from }),
        ...(until && { ends_at: until }),
        ...(note && { note }),
      },
      {
        onSuccess: (entry) => {
          onAdded(entry)
          onClose()
        },
      },
    )
  }
  return (
    <Dialog
      open
      onOpenChange={(open) => !open && onClose()}
      returnFocus={returnFocus}
      title={`Add to ${list.label}`}
      description={name ? `For ${name}. ${list.description}` : list.description}
    >
      <form ref={form} noValidate onSubmit={submit} className="space-y-3 text-sm">
        <TextField
          autoFocus
          required
          label={VALUE_LABEL[list.name]}
          maxLength={255}
          autoComplete="off"
          spellCheck={false}
          hint={matchText(list.name, value)}
          error={valueError}
          {...field('value')}
        />
        <TextField
          label="Only on this device (optional)"
          maxLength={255}
          autoComplete="off"
          hint="Left empty, it applies everywhere."
          {...field('scope')}
        />
        <div className="grid gap-3 sm:grid-cols-2">
          <TextField label="From (optional)" type="datetime-local" {...field('from')} />
          <TextField
            label="Until (optional)"
            type="datetime-local"
            error={tried && backwards ? 'The end is before the start.' : undefined}
            {...field('until')}
          />
        </div>
        <ZoneNote />
        <TextArea label="Note (optional)" maxLength={500} {...field('note')} />
        {add.isError && <Refused error={add.error} />}
        <div className="flex flex-wrap gap-2">
          <Button type="submit" variant="primary" disabled={add.isPending}>
            {add.isPending ? 'Adding…' : 'Add'}
          </Button>
          <Button onClick={onClose}>Cancel</Button>
        </div>
      </form>
    </Dialog>
  )
}
