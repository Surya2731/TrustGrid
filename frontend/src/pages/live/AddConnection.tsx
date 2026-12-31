import { useState } from 'react'
import { useAddConnection } from '@/api/live'
import type { LiveConnection, LiveKind } from '@/api/live'
import { Dialog } from '@/components/ui/Dialog'
import { SelectField, TextField } from '@/components/ui/Field'
import { Form } from '../access/form'
import { SYSTEM } from './text'
import type { Part } from './text'

function Fields({
  kinds,
  onAdded,
  onCancel,
}: {
  kinds: LiveKind[]
  onAdded: (made: LiveConnection) => void
  onCancel: () => void
}) {
  const [kind, setKind] = useState<LiveKind>(kinds[0]!)
  const [name, setName] = useState('')
  const [values, setValues] = useState<Record<string, string>>({})
  const system = SYSTEM[kind]
  const typed = (parts: Part[]) =>
    Object.fromEntries(parts.map((p) => [p.key, (values[p.key] ?? '').trim()]))
  const add = useAddConnection(() => ({
    kind,
    name: name.trim(),
    settings: typed(system.settings),
    credential: typed(system.credential),
  }))
  const problemOf = (part: Part): string | undefined => {
    const value = (values[part.key] ?? '').trim()
    return value ? part.problem?.(value) : `Fill in the ${part.label.toLowerCase()}.`
  }
  const field = (part: Part, secret: boolean, tried: boolean) => (
    <TextField
      key={`${kind} ${part.key}`}
      label={part.label}
      hint={part.hint}
      type={secret ? 'password' : 'text'}
      // A browser must neither offer to keep this secret nor fill in somebody's own password.
      autoComplete={secret ? 'new-password' : 'off'}
      spellCheck={false}
      maxLength={secret ? 4096 : 255}
      required
      value={values[part.key] ?? ''}
      error={tried ? problemOf(part) : undefined}
      onChange={(e) => setValues({ ...values, [part.key]: e.target.value })}
    />
  )
  const parts = [...system.settings, ...system.credential]
  return (
    <Form
      submit={add.isPending ? 'Connecting…' : 'Connect'}
      busy={add.isPending}
      error={add.error}
      valid={name.trim() !== '' && parts.every((p) => !problemOf(p))}
      onSubmit={() => add.mutate(undefined, { onSuccess: onAdded })}
      onCancel={onCancel}
    >
      {(tried) => (
        <>
          <SelectField
            label="System"
            value={kind}
            onChange={(e) => {
              setKind(e.target.value as LiveKind)
              setValues({}) // a secret typed for one system must not be sent to another
              add.reset()
            }}
          >
            {kinds.map((k) => (
              <option key={k} value={k}>
                {SYSTEM[k].name}
              </option>
            ))}
          </SelectField>
          <TextField
            label="Name"
            hint="How your team will know it, for example Test tenant"
            maxLength={120}
            required
            autoComplete="off"
            value={name}
            error={tried && !name.trim() ? 'Give it a name.' : undefined}
            onChange={(e) => setName(e.target.value)}
          />
          {system.settings.map((p) => field(p, false, tried))}
          <fieldset className="space-y-4 rounded-md border border-border p-3">
            <legend className="px-1 font-medium">Credential</legend>
            <p className="text-xs text-muted">
              Typed here once, stored encrypted, and never shown again. Use one made for TRUSTGRID
              alone, with only the rights that the playbooks need.
            </p>
            {system.credential.map((p) => field(p, true, tried))}
          </fieldset>
        </>
      )}
    </Form>
  )
}

/** The form lives only while the dialog is open, so what was typed goes when it closes. */
export function AddConnection({
  open,
  kinds,
  organization,
  returnFocus,
  onAdded,
  onClose,
}: {
  open: boolean
  kinds: LiveKind[]
  organization: string
  returnFocus: () => HTMLElement | null
  onAdded: (made: LiveConnection) => void
  onClose: () => void
}) {
  return (
    <Dialog
      open={open}
      onOpenChange={(next) => !next && onClose()}
      title="Connect a real system"
      description={`For ${organization}. It starts switched off, so nothing can be changed yet.`}
      returnFocus={returnFocus}
    >
      {open && <Fields kinds={kinds} onAdded={onAdded} onCancel={onClose} />}
    </Dialog>
  )
}
