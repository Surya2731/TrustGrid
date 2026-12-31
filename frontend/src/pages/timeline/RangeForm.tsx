import { useState } from 'react'
import { Button } from '@/components/ui/Button'
import { TextField } from '@/components/ui/Field'
import { fromLocalInput, toLocalInput } from './time'

const DAY = 86_400_000
const QUICK: [string, number][] = [
  ['Last 24 hours', 1],
  ['Last 7 days', 7],
  ['Last 30 days', 30],
]

/** Typed in local time, kept in UTC. Nothing changes until it is applied, so a half-typed date
 *  never empties the page. */
export function RangeForm({
  from,
  to,
  onRange,
}: {
  from: string
  to: string
  onRange: (range: { from: string | null; to: string | null }) => void
}) {
  const [start, setStart] = useState(toLocalInput(from))
  const [end, setEnd] = useState(toLocalInput(to))
  const [error, setError] = useState<string>()
  const [shown, setShown] = useState({ from, to })
  const show = (range: { from: string | null; to: string | null }) => {
    setStart(toLocalInput(range.from ?? ''))
    setEnd(toLocalInput(range.to ?? ''))
    setError(undefined)
  }
  if (from !== shown.from || to !== shown.to) {
    // The address changed: by this form, a link or the Back button. The form is not remounted for
    // it, because that would drop the focus.
    setShown({ from, to })
    show({ from, to })
  }
  const pick = (range: { from: string | null; to: string | null }) => {
    show(range)
    onRange(range)
  }
  return (
    <form
      aria-label="Time range"
      noValidate
      className="flex min-w-0 flex-wrap items-end gap-3"
      onSubmit={(e) => {
        e.preventDefault()
        const range = { from: fromLocalInput(start), to: fromLocalInput(end, true) }
        if (range.from && range.to && range.from > range.to)
          return setError('The start must be before the end.')
        setError(undefined)
        onRange(range)
      }}
    >
      <TextField
        label="From"
        type="datetime-local"
        value={start}
        error={error}
        onChange={(e) => setStart(e.target.value)}
      />
      <TextField
        label="To"
        type="datetime-local"
        value={end}
        onChange={(e) => setEnd(e.target.value)}
      />
      <Button type="submit">Apply range</Button>
      <div role="group" aria-label="Quick ranges" className="flex flex-wrap gap-2">
        {QUICK.map(([label, days]) => (
          <Button
            key={label}
            variant="ghost"
            onClick={() =>
              pick({ from: new Date(Date.now() - days * DAY).toISOString(), to: null })
            }
          >
            {label}
          </Button>
        ))}
        <Button variant="ghost" onClick={() => pick({ from: null, to: null })}>
          All time
        </Button>
      </div>
    </form>
  )
}
