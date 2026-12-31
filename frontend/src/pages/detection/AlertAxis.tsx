import { useState } from 'react'
import type { ReplayAlert, ReplayResult } from '@/api/detection'
import { SeverityBadge } from '@/components/ui/Badge'
import { Table, Td, Th } from '@/components/ui/Table'
import { cn } from '@/lib/cn'
import { pluralize } from '@/lib/format'
import { durationText } from '../incidents/text'
import { minutesText, scaleFor } from './text'

interface Mark {
  at: number
  alerts: ReplayAlert[]
}

/** Alerts that would be drawn on top of each other become one mark with a count. */
const marksOf = (alerts: ReplayAlert[], place: (minutes: number) => number): Mark[] => {
  const marks: Mark[] = []
  for (const alert of alerts) {
    const at = place(alert.minutes)
    const last = marks.at(-1)
    if (last && at - last.at < 2) last.alerts.push(alert)
    else marks.push({ at, alerts: [alert] })
  }
  return marks
}

/** Held inside the plot, or a phone's page would grow wider when a dot is touched. */
function Tooltip({ mark: { at, alerts } }: { mark: Mark }) {
  const first = alerts[0]!
  return (
    <div
      data-tooltip
      className="wrap-anywhere pointer-events-none absolute top-8 z-20 w-52 max-w-full rounded-md border border-border bg-surface px-3 py-2 text-xs text-text shadow-lg"
      style={{ left: `clamp(0px, calc(${at}% - 6.5rem), max(0px, calc(100% - 13rem)))` }}
    >
      <div className="text-sm font-semibold">{minutesText(first.minutes)} min</div>
      <div>{first.rule_name}</div>
      <div className="text-muted">
        {first.severity} · {first.entity}
      </div>
      {alerts.length > 1 && (
        <div className="text-muted">
          and {pluralize(alerts.length - 1, 'more alert')} close to it
        </div>
      )}
    </div>
  )
}

/** One row for each rule and one dot for each alert, along the minutes since the attack began. An
 *  expected rule that stayed quiet keeps its row, so what is missing can be seen too. */
export function AlertAxis({ result }: { result: ReplayResult }) {
  const [over, setOver] = useState<string | null>(null)
  const { alerts, missed_rules: missed } = result
  const first = alerts[0]
  const last = alerts.at(-1)
  if (!first || !last) return null
  const fired = [...new Set(alerts.map((a) => a.rule_id))]
  // In the order they fired, which tells the attack as a story; the quiet ones come last. Which are
  // quiet is for the server to say: a variant (DR-016B) counts for the rule it belongs to (DR-016).
  const rows = [...fired, ...missed.filter((id) => !fired.includes(id))]
  const scale = scaleFor(alerts.map((a) => a.minutes))
  const place = (minutes: number) => ((minutes - scale.min) / (scale.max - scale.min)) * 100
  return (
    <div>
      <h4 className="font-semibold">Alerts by minute</h4>
      <ul className="mb-2 mt-1 flex flex-wrap gap-x-4 text-xs text-muted">
        <li className="flex items-center gap-1.5">
          <span aria-hidden className="size-2.5 rounded-full bg-accent" /> Expected rule
        </li>
        <li className="flex items-center gap-1.5">
          <span aria-hidden className="size-2.5 rotate-45 bg-warn" /> Not expected
        </li>
      </ul>
      {/* An image to a screen reader: the table below is the way in for it and for the keyboard. */}
      <div
        role="img"
        aria-label={`Alerts by minute: ${pluralize(alerts.length, 'alert')} from ${pluralize(fired.length, 'rule')}, the first at ${minutesText(first.minutes)} min and the last at ${minutesText(last.minutes)} min after the first attack event`}
        className="text-xs"
      >
        {rows.map((id) => {
          const marks = marksOf(
            alerts.filter((a) => a.rule_id === id),
            place,
          )
          const shown = marks.find((mark) => over === `${id} ${mark.at}`)
          return (
            <div key={id} data-row className="flex items-stretch">
              <span className="w-20 shrink-0 truncate py-1.5 pr-2 text-muted">{id}</span>
              <div className="relative min-w-0 flex-1 border-b border-border">
                <div className="absolute inset-y-0 left-3 right-3">
                  {scale.ticks.map((tick) => (
                    <span
                      key={tick}
                      className="absolute inset-y-0 w-px bg-border"
                      style={{ left: `${place(tick)}%` }}
                    />
                  ))}
                  {marks.length === 0 && (
                    <span className="absolute left-2 top-1.5 bg-surface px-1 text-muted">
                      missed
                    </span>
                  )}
                  {marks.map((mark) => {
                    const key = `${id} ${mark.at}`
                    const top = mark.alerts[0]!
                    return (
                      // The target is larger than the dot, so it can be hit.
                      <span
                        key={key}
                        data-mark
                        className={cn(
                          'absolute top-1/2 flex size-6 -translate-x-1/2 -translate-y-1/2 items-center justify-center',
                          over === key && 'z-10',
                        )}
                        style={{ left: `${mark.at}%` }}
                        onPointerEnter={() => setOver(key)}
                        onPointerLeave={() => setOver(null)}
                      >
                        <span
                          className={cn(
                            'size-2.5 ring-2 ring-surface',
                            top.expected ? 'rounded-full bg-accent' : 'rotate-45 bg-warn',
                            over === key && 'scale-125',
                          )}
                        />
                        {mark.alerts.length > 1 && (
                          <span
                            className={cn(
                              'absolute top-1 bg-surface px-0.5 text-muted',
                              mark.at > 50 ? 'right-5' : 'left-5',
                            )}
                          >
                            ×{mark.alerts.length}
                          </span>
                        )}
                      </span>
                    )
                  })}
                  {shown && <Tooltip mark={shown} />}
                </div>
              </div>
            </div>
          )
        })}
        <div className="flex">
          <span className="w-20 shrink-0" />
          <div className="relative h-5 min-w-0 flex-1">
            <div className="absolute inset-y-0 left-3 right-3">
              {scale.ticks.map((tick) => (
                <span
                  key={tick}
                  className="absolute top-1 -translate-x-1/2 tabular-nums text-muted"
                  style={{ left: `${place(tick)}%` }}
                >
                  {minutesText(tick)}
                </span>
              ))}
            </div>
          </div>
        </div>
        <p className="pl-20 text-center text-muted">Minutes after the first attack event</p>
      </div>
      <details className="mt-2 text-sm">
        <summary className="cursor-pointer font-medium text-accent">Show as a table</summary>
        <div className="mt-2">
          <Table label="Alerts by minute">
            <thead>
              <tr>
                <Th>Minute</Th>
                <Th>Rule</Th>
                <Th>Severity</Th>
                <Th>About</Th>
                <Th>What happened</Th>
              </tr>
            </thead>
            <tbody>
              {alerts.map((a, i) => (
                <tr key={i}>
                  <Td>
                    {minutesText(a.minutes)}
                    {a.minutes >= 60 && (
                      <div className="text-xs text-muted">{durationText(a.minutes)}</div>
                    )}
                  </Td>
                  <Td className="wrap-anywhere">
                    {a.rule_name}
                    <div className="text-xs text-muted">
                      {a.rule_id}
                      {!a.expected && ', not expected'}
                    </div>
                  </Td>
                  <Td>
                    <SeverityBadge severity={a.severity} />
                  </Td>
                  <Td className="wrap-anywhere">{a.entity}</Td>
                  <Td className="wrap-anywhere">{a.message}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      </details>
      {alerts.length >= 200 && (
        <p className="mt-2 text-xs text-muted">Only the first 200 alerts are shown.</p>
      )}
    </div>
  )
}
