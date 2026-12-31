import { useEffect, useId, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { Button } from '@/components/ui/Button'
import { Refused } from '../incidents/parts'

/** A form that says what is missing only once it was sent, and takes the keyboard there. */
export function Form({
  submit,
  busy,
  error,
  valid,
  danger,
  onSubmit,
  onCancel,
  children,
}: {
  submit: string
  busy: boolean
  error: unknown
  valid: boolean
  danger?: boolean
  onSubmit: () => void
  onCancel: () => void
  /** Gets whether to show what is missing. */
  children: (tried: boolean) => ReactNode
}) {
  const [tries, setTries] = useState(0)
  const form = useRef<HTMLFormElement>(null)
  useEffect(() => {
    if (tries > 0)
      form.current
        ?.querySelector<HTMLElement>('[data-missing] input, [aria-invalid="true"]')
        ?.focus()
  }, [tries])
  return (
    <form
      ref={form}
      noValidate
      className="space-y-4 text-sm"
      onSubmit={(e) => {
        e.preventDefault()
        if (busy) return
        if (valid) onSubmit()
        else setTries(tries + 1)
      }}
    >
      {children(tries > 0)}
      {error ? <Refused error={error} /> : null}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" variant={danger ? 'danger' : 'primary'} disabled={busy}>
          {submit}
        </Button>
        <Button onClick={onCancel}>Cancel</Button>
      </div>
    </form>
  )
}

export function Choices<T extends string>({
  legend,
  options,
  value,
  error,
  onChange,
}: {
  legend: string
  options: { value: T; label: string; about?: ReactNode }[]
  value: T | null
  error?: string | false
  onChange: (value: T) => void
}) {
  const id = useId()
  return (
    <fieldset data-missing={error ? true : undefined} aria-describedby={error ? id : undefined}>
      <legend className="font-medium">{legend}</legend>
      {options.map((o) => (
        <label key={o.value} className="mt-1.5 flex items-start gap-2">
          <input
            type="radio"
            name={legend}
            className="mt-1"
            checked={value === o.value}
            onChange={() => onChange(o.value)}
          />
          <span className="min-w-0 wrap-anywhere">
            {o.label}
            {o.about && <span className="block text-xs text-muted">{o.about}</span>}
          </span>
        </label>
      ))}
      {error && (
        <p id={id} role="alert" className="mt-1 text-xs text-danger">
          {error}
        </p>
      )}
    </fieldset>
  )
}
