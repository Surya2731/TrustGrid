import { sourceText } from './text'

/** Which kinds of log to show, with how many events each has in this period. */
export function SourceFilter({
  counts,
  chosen,
  onChange,
}: {
  counts: Record<string, number>
  chosen: string[]
  onChange: (sources: string[]) => void
}) {
  // A chosen source with nothing in this period stays, so it can be switched off again.
  const names = [...new Set([...Object.keys(counts), ...chosen])].sort(
    (a, b) => (counts[b] ?? 0) - (counts[a] ?? 0) || a.localeCompare(b),
  )
  if (names.length === 0) return null
  return (
    <fieldset className="min-w-0">
      <legend className="mb-1 text-sm font-medium">
        Sources{' '}
        <span className="font-normal text-muted">
          {chosen.length === 0 ? '(all shown; tick some to see only those)' : '(only those ticked)'}
        </span>
      </legend>
      <div className="flex flex-wrap gap-2">
        {names.map((name) => (
          <label
            key={name}
            className="flex min-h-9 items-center gap-2 rounded-md border border-border bg-surface px-3 text-sm wrap-anywhere"
          >
            <input
              type="checkbox"
              checked={chosen.includes(name)}
              onChange={(e) =>
                onChange(e.target.checked ? [...chosen, name] : chosen.filter((c) => c !== name))
              }
            />
            {sourceText(name)}{' '}
            <span className="text-muted">{(counts[name] ?? 0).toLocaleString()}</span>
          </label>
        ))}
      </div>
    </fieldset>
  )
}
