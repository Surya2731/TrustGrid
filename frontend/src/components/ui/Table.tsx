import { ArrowDown, ArrowUp } from 'lucide-react'
import { useEffect, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { cn } from '@/lib/cn'

/** compact: for a drawer or a dialog, where the table fits the box instead of scrolling. */
export function Table({
  children,
  label,
  compact,
}: {
  children: ReactNode
  label: string
  compact?: boolean
}) {
  const box = useRef<HTMLDivElement>(null)
  const [scrolls, setScrolls] = useState(false)
  // Without a mouse the box can only be scrolled once it has the focus. One that fits is no stop.
  useEffect(() => {
    const element = box.current
    if (!element) return
    const measure = () => setScrolls(element.scrollWidth > element.clientWidth)
    measure()
    const watcher = new ResizeObserver(measure)
    watcher.observe(element)
    if (element.firstElementChild) watcher.observe(element.firstElementChild)
    return () => watcher.disconnect()
  }, [])
  // relative: a visually hidden header would otherwise sit outside this box and widen the page
  return (
    <div
      ref={box}
      {...(scrolls && { role: 'region', 'aria-label': `${label}, scrolls sideways`, tabIndex: 0 })}
      className="relative overflow-x-auto rounded-lg border border-border bg-surface"
    >
      <table
        className={cn('w-full border-collapse text-left text-sm', !compact && 'min-w-[640px]')}
        aria-label={label}
      >
        {children}
      </table>
    </div>
  )
}

export function Th({
  children,
  sort,
  onSort,
  className,
}: {
  children: ReactNode
  sort?: 'asc' | 'desc' | null
  onSort?: () => void
  className?: string
}) {
  const aria = sort === 'asc' ? 'ascending' : sort === 'desc' ? 'descending' : 'none'
  return (
    <th
      scope="col"
      aria-sort={onSort ? aria : undefined}
      className={cn(
        'border-b border-border bg-surface-2 px-3 py-2 text-xs font-semibold uppercase tracking-wide text-muted',
        className,
      )}
    >
      {onSort ? (
        <button type="button" onClick={onSort} className="inline-flex items-center gap-1 uppercase">
          {children}
          {sort === 'asc' && <ArrowUp size={12} aria-hidden />}
          {sort === 'desc' && <ArrowDown size={12} aria-hidden />}
        </button>
      ) : (
        children
      )}
    </th>
  )
}

export const Td = ({ children, className }: { children: ReactNode; className?: string }) => (
  <td className={cn('border-b border-border px-3 py-2 align-top', className)}>{children}</td>
)
