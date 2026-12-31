import type { ReactNode } from 'react'
import { cn } from '@/lib/cn'
import { LOOK } from './verdict'
import type { Shown } from './verdict'

/** The answer, before anything else: a word, a shape and a colour, then one sentence. */
export function Answer({
  shown,
  message,
  reading,
  children,
}: {
  shown: Shown
  message: string
  /** "a vendor": which reading of the text this answers, when there are two. */
  reading: string | null
  children?: ReactNode
}) {
  const { icon: Icon, word, box, ink } = LOOK[shown]
  return (
    <section
      aria-label={reading ? `Answer as ${reading}` : 'Answer'}
      data-verdict={shown}
      className={cn('flex gap-3 rounded-lg border-2 px-4 py-4', box)}
    >
      <Icon size={28} aria-hidden className={cn('shrink-0', ink)} />
      <div className="min-w-0 wrap-anywhere">
        {reading && <p className="text-xs text-muted">Looked up as {reading}</p>}
        <p className={cn('font-semibold', ink)}>{word}</p>
        <h2 className="text-lg font-semibold">{message}</h2>
        {children && <div className="mt-1 space-y-1 text-sm">{children}</div>}
      </div>
    </section>
  )
}
