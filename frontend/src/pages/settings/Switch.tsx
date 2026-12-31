import { cn } from '@/lib/cn'

/** Its name comes from the label with `htmlFor`. The word next to it says the same as the colour. */
export function Switch({
  id,
  on,
  busy,
  describedBy,
  onSwitch,
}: {
  id: string
  on: boolean
  busy: boolean
  describedBy: string
  onSwitch: (on: boolean) => void
}) {
  return (
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={on}
      aria-describedby={describedBy}
      aria-disabled={busy}
      onClick={() => !busy && onSwitch(!on)}
      className={cn(
        'flex h-6 w-11 items-center rounded-full border p-0.5',
        on ? 'border-accent bg-accent' : 'border-muted bg-surface-2',
        busy && 'opacity-60',
      )}
    >
      <span
        aria-hidden
        className={cn(
          'size-4 rounded-full transition',
          on ? 'translate-x-5 bg-accent-contrast' : 'bg-muted',
        )}
      />
    </button>
  )
}
