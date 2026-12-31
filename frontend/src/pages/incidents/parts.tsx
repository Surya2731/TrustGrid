import { useEffect, useId, useRef, useState } from 'react'
import type { ReactNode, TextareaHTMLAttributes } from 'react'
import { ApiError, messageOf } from '@/api/client'
import type { IncidentSeverity } from '@/api/incidents'
import { Badge, SeverityBadge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { TextField } from '@/components/ui/Field'
import { ErrorState } from '@/components/ui/States'
import { cn } from '@/lib/cn'
import { formatDateTime, pluralize } from '@/lib/format'
import { zoneText } from '../timeline/time'
import { bonusLevels, surfaceText } from './text'

export function Surfaces({ surfaces }: { surfaces: string[] }) {
  if (surfaces.length === 0) return <span className="text-muted">None recorded</span>
  return (
    <ul aria-label="Surfaces" className="flex flex-wrap gap-1">
      {surfaces.map((surface) => (
        <li key={surface}>
          <Badge tone="accent">{surfaceText(surface)}</Badge>
        </li>
      ))}
    </ul>
  )
}

/** The severity, and where it came from when being seen on several surfaces raised it. */
export function RaisedSeverity({
  base,
  severity,
  surfaces,
}: {
  base: IncidentSeverity
  severity: IncidentSeverity
  surfaces: number
}) {
  const levels = bonusLevels(base, severity)
  return (
    <div>
      <SeverityBadge severity={severity} />
      {base !== severity && (
        <div className="mt-1 text-xs text-muted">
          Base {base}
          {levels > 0 && `, +${pluralize(levels, 'level')} for ${pluralize(surfaces, 'surface')}`}
        </div>
      )}
    </div>
  )
}

/** Local time; the exact UTC time is in the tooltip. ZoneNote says which zone local is. Sentences
 *  that the server wrote hold UTC times, and say so themselves. */
export function Time({ value }: { value: string | null }) {
  if (!value) return <span className="text-muted">—</span>
  return (
    <time dateTime={value} title={new Date(value).toISOString()}>
      {formatDateTime(value)}
    </time>
  )
}

export function ZoneNote({ className }: { className?: string }) {
  return (
    <p className={cn('text-xs text-muted', className)}>
      Times are in your time zone, {zoneText()}, unless “UTC” stands next to them.
    </p>
  )
}

/** A failed load. Asking again helps with most, but not when it is refused or not there. */
export function Problem({
  error,
  onRetry,
  missing,
}: {
  error: unknown
  onRetry: () => void
  missing?: ReactNode
}) {
  const status = error instanceof ApiError ? error.status : 0
  if (status !== 403 && !(status === 404 && missing))
    return <ErrorState error={error} onRetry={onRetry} />
  return (
    <div role="alert" className="rounded-lg border border-border bg-surface-2 px-4 py-4">
      <p className="font-medium">
        {status === 403 ? 'You do not have access to this' : 'Not found'}
      </p>
      <div className="mt-1 text-sm text-muted">{status === 403 ? messageOf(error) : missing}</div>
    </div>
  )
}

export function Refused({ error }: { error: unknown }) {
  return (
    <p role="alert" className="rounded-md bg-danger-soft px-3 py-2 text-sm text-danger">
      {messageOf(error)}
    </p>
  )
}

/** A search box whose text goes to the address once typing pauses. */
export function SearchBox({
  label,
  value,
  placeholder,
  maxLength,
  onSearch,
}: {
  label: string
  value: string
  placeholder?: string
  maxLength: number
  onSearch: (text: string) => void
}) {
  const [typed, setTyped] = useState(value)
  const [shown, setShown] = useState(value)
  if (value !== shown) {
    // The address changed: by this box, by "Clear filters" or by the Back button.
    setShown(value)
    setTyped(value)
  }
  const search = useRef(onSearch)
  useEffect(() => {
    search.current = onSearch
  })
  useEffect(() => {
    if (typed === value) return
    const timer = setTimeout(() => search.current(typed), 300)
    return () => clearTimeout(timer)
  }, [typed, value])
  return (
    <TextField
      label={label}
      type="search"
      placeholder={placeholder}
      maxLength={maxLength}
      value={typed}
      onChange={(e) => setTyped(e.target.value)}
    />
  )
}

export function TextArea({
  label,
  error,
  className,
  ...props
}: { label: string; error?: string } & TextareaHTMLAttributes<HTMLTextAreaElement>) {
  const id = useId()
  return (
    <div className={className}>
      <label htmlFor={id} className="mb-1 block text-sm font-medium">
        {label}
      </label>
      <textarea
        id={id}
        rows={3}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-e` : undefined}
        className={cn(
          'w-full rounded-md border border-border bg-surface px-3 py-2 text-sm text-text placeholder:text-muted disabled:opacity-60',
          error && 'border-danger',
        )}
        {...props}
      />
      {error && (
        <p id={`${id}-e`} role="alert" className="mt-1 text-xs text-danger">
          {error}
        </p>
      )}
    </div>
  )
}

/** Asks for a reason that must be given: why an alert is dismissed, how an incident ended. */
export function ReasonForm({
  label,
  missing,
  submit,
  maxLength,
  busy,
  over,
  danger,
  onSubmit,
  onCancel,
}: {
  label: string
  missing: string
  submit: string
  maxLength: number
  busy: boolean
  /** Why it cannot be sent any more. What was typed stays, and so does the place of the keyboard. */
  over?: string | null
  danger?: boolean
  onSubmit: (text: string) => void
  onCancel: () => void
}) {
  const [text, setText] = useState('')
  const [tried, setTried] = useState(false)
  const box = useRef<HTMLFormElement>(null)
  return (
    <form
      ref={box}
      noValidate
      className="rounded-md border border-border p-3"
      onSubmit={(e) => {
        e.preventDefault()
        if (over) return
        setTried(true)
        if (text.trim()) onSubmit(text.trim())
        else box.current?.querySelector('textarea')?.focus()
      }}
    >
      {over && (
        <p
          role="alert"
          className="wrap-anywhere mb-3 rounded-md bg-warn-soft px-3 py-2 text-sm text-warn"
        >
          {over}
        </p>
      )}
      <TextArea
        autoFocus
        required
        label={label}
        maxLength={maxLength}
        value={text}
        disabled={busy}
        onChange={(e) => setText(e.target.value)}
        error={tried && !text.trim() ? missing : undefined}
      />
      <div className="mt-2 flex flex-wrap gap-2">
        <Button
          type="submit"
          variant={danger ? 'danger' : 'primary'}
          disabled={busy}
          aria-disabled={over ? true : undefined}
          className={over ? 'cursor-not-allowed opacity-50' : undefined}
        >
          {submit}
        </Button>
        <Button onClick={onCancel}>Cancel</Button>
      </div>
    </form>
  )
}
