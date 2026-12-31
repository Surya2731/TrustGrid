import { cn } from '@/lib/cn'
import { minutesText, scaleFor } from '../detection/text'
import { clockText } from './story'
import type { Step } from './story'

/** The minutes of the story, where it is now, and a mark for every alert so far. An image to a
 *  screen reader: the list of steps below says the same in words. */
export function Track({
  steps,
  shown,
  minutes,
  clock,
  benign,
}: {
  steps: Step[]
  shown: number
  minutes: number
  clock: number
  benign: boolean
}) {
  const scale = scaleFor(steps.map((s) => s.minutes))
  const place = (at: number) => `${((at - scale.min) / (scale.max - scale.min)) * 100}%`
  const count = (some: Step[]) => some.reduce((sum, s) => sum + s.alerts.length, 0)
  const last = steps.at(-1)?.minutes ?? 0
  return (
    <div>
      <div
        role="img"
        aria-label={`${clockText(clock)} of ${minutesText(last)}, ${count(steps.slice(0, shown))} of ${count(steps)} alerts so far`}
        className="text-xs"
      >
        <div className="relative mx-4 h-10">
          {scale.ticks.map((tick) => (
            <span
              key={tick}
              className="absolute inset-y-0 w-px bg-border"
              style={{ left: place(tick) }}
            />
          ))}
          <span className="absolute inset-x-0 top-1/2 h-0.5 -translate-y-1/2 rounded bg-border" />
          <span
            className="absolute left-0 top-1/2 h-0.5 -translate-y-1/2 rounded bg-accent"
            style={{ width: place(minutes) }}
          />
          <span
            data-now
            className="absolute inset-y-0 w-0.5 -translate-x-1/2 rounded bg-text"
            style={{ left: place(minutes) }}
          />
          {steps
            .slice(0, shown)
            .map(
              (step, i) =>
                step.alerts.length > 0 && (
                  <span
                    key={i}
                    data-mark
                    className={cn(
                      'absolute top-1/2 size-3 -translate-x-1/2 -translate-y-1/2 ring-2 ring-surface',
                      step.alerts.some((a) => a.kind !== 'false_alarm')
                        ? 'rounded-full bg-accent'
                        : 'rotate-45 bg-warn',
                    )}
                    style={{ left: place(step.minutes) }}
                  />
                ),
            )}
        </div>
        <div className="relative mx-4 h-5">
          {scale.ticks.map((tick) => (
            <span
              key={tick}
              className="absolute top-1 -translate-x-1/2 tabular-nums text-muted"
              style={{ left: place(tick) }}
            >
              {minutesText(tick)}
            </span>
          ))}
        </div>
        <p className="text-center text-muted">
          Minutes after the first {benign ? 'event' : 'attack event'}
        </p>
      </div>
      <ul className="mt-2 flex flex-wrap gap-x-4 text-xs text-muted">
        {!benign && (
          <li className="flex items-center gap-1.5">
            <span aria-hidden className="size-2.5 rounded-full bg-accent" /> Alert
          </li>
        )}
        <li className="flex items-center gap-1.5">
          <span aria-hidden className="size-2.5 rotate-45 bg-warn" /> False alarm
        </li>
      </ul>
    </div>
  )
}
