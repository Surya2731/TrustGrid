import { Button } from '@/components/ui/Button'
import { download } from '@/lib/download'
import type { Layout } from './layouts'

function Columns({ title, columns }: { title: string; columns: Layout['required'] }) {
  return (
    <div>
      <p className="font-medium text-text">{title}</p>
      <dl className="space-y-0.5">
        {columns.map(([name, about]) => (
          <div key={name}>
            <dt className="inline font-mono text-xs text-text">{name}</dt>
            <dd className="inline">: {about}</dd>
          </div>
        ))}
      </dl>
    </div>
  )
}

export function LayoutHelp({ type, layout }: { type: string; layout: Layout }) {
  return (
    <div className="space-y-3 text-sm text-muted wrap-anywhere">
      <p>{layout.about}</p>
      {layout.privacy && (
        <p className="rounded-md bg-info-soft px-3 py-2 text-info">{layout.privacy}</p>
      )}
      <Columns title="Required columns" columns={layout.required} />
      <Columns title="Optional columns" columns={layout.optional} />
      <p>
        Any other column is ignored and never stored. A column left out keeps what is stored; an
        empty cell clears it. In a CSV file, separate the items of a list with spaces, commas or
        semicolons. A JSON file is an array of objects with the same names.
      </p>
      <section aria-label="Example file">
        <p className="mb-1 font-medium text-text">Example</p>
        {/* Wrapped, not scrolled: a box that only scrolls cannot be read with the keyboard. */}
        <pre className="rounded-md bg-surface-2 p-2 text-xs whitespace-pre-wrap">
          {layout.example}
        </pre>
        <Button
          className="mt-2"
          onClick={() =>
            download(new Blob([layout.example], { type: 'text/csv' }), `${type}-example.csv`)
          }
        >
          Download the example
        </Button>
      </section>
    </div>
  )
}
