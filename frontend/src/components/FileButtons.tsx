import { Download } from 'lucide-react'
import { useRef } from 'react'
import type { FileRequest } from '@/api/files'
import { useFileDownload } from '@/lib/useFileDownload'
import { cn } from '@/lib/cn'
import { Button } from './ui/Button'

/** Buttons that each fetch one file. They share one line that says how it is going. */
export function FileButtons({
  files,
  note,
  className,
}: {
  files: { label: string; request: FileRequest }[]
  /** What the file holds, when the page shows something else. */
  note?: string | false
  className?: string
}) {
  const { state, start, cancel } = useFileDownload()
  const box = useRef<HTMLDivElement>(null)
  const busy = state.is === 'busy'
  return (
    <div ref={box} className={cn('max-w-sm space-y-1 text-sm', className)}>
      <div className="flex flex-wrap items-center gap-2">
        {files.map(({ label, request }) => (
          // Not `disabled`: that would drop the keyboard focus while the file is made.
          <Button
            key={label}
            aria-disabled={busy || undefined}
            className="aria-disabled:cursor-progress aria-disabled:opacity-60"
            onClick={() => void start(request)}
          >
            <Download size={16} aria-hidden /> {label}
          </Button>
        ))}
        {busy && (
          <Button
            aria-label="Cancel the download"
            onClick={() => {
              cancel()
              box.current?.querySelector('button')?.focus()
            }}
          >
            Cancel
          </Button>
        )}
      </div>
      {note && <p className="text-xs text-muted">{note}</p>}
      <p role="status" className="wrap-anywhere text-xs text-muted">
        {busy &&
          (state.slow
            ? 'Still working on it. A long list takes a while. You can go on using this page.'
            : 'Preparing the file…')}
        {state.is === 'saved' && `Saved as ${state.name}.`}
      </p>
      {state.is === 'failed' && (
        <p
          role="alert"
          className="wrap-anywhere rounded-md bg-danger-soft px-3 py-2 text-xs text-danger"
        >
          {state.message}
        </p>
      )}
    </div>
  )
}
