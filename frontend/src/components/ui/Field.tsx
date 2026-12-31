import { useId } from 'react'
import type { InputHTMLAttributes, ReactNode, SelectHTMLAttributes } from 'react'
import { cn } from '@/lib/cn'

const control =
  'min-h-9 w-full rounded-md border border-border bg-surface px-3 text-sm text-text placeholder:text-muted disabled:opacity-60'

interface FieldProps {
  label: string
  error?: string
  hint?: string
}

export function TextField({
  label,
  error,
  hint,
  className,
  ...props
}: FieldProps & InputHTMLAttributes<HTMLInputElement>) {
  const id = useId()
  return (
    <div className={className}>
      <label htmlFor={id} className="mb-1 block text-sm font-medium">
        {label}
      </label>
      <input
        id={id}
        className={cn(control, error && 'border-danger')}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-e` : hint ? `${id}-h` : undefined}
        {...props}
      />
      {hint && !error && (
        <p id={`${id}-h`} className="wrap-anywhere mt-1 text-xs text-muted">
          {hint}
        </p>
      )}
      {error && (
        <p id={`${id}-e`} role="alert" className="wrap-anywhere mt-1 text-xs text-danger">
          {error}
        </p>
      )}
    </div>
  )
}

export function SelectField({
  label,
  children,
  className,
  hideLabel,
  ...props
}: {
  label: string
  children: ReactNode
  hideLabel?: boolean
} & SelectHTMLAttributes<HTMLSelectElement>) {
  const id = useId()
  return (
    <div className={className}>
      <label htmlFor={id} className={hideLabel ? 'sr-only' : 'mb-1 block text-sm font-medium'}>
        {label}
      </label>
      <select id={id} className={control} {...props}>
        {children}
      </select>
    </div>
  )
}
