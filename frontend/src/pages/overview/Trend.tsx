import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { Table, Td, Th } from '@/components/ui/Table'
import { pluralize } from '@/lib/format'
import { durationText } from '../incidents/text'
import { ticksFor, unitFor, weekText } from './metrics'
import type { MetricsWeek } from './metrics'

type Measure = 'mttd_minutes' | 'mttr_minutes'
const shown = (minutes: number | null) => (minutes === null ? 'No data' : durationText(minutes))

function Panel({
  title,
  explain,
  weeks,
  measure,
}: {
  title: string
  explain: string
  weeks: MetricsWeek[]
  measure: Measure
}) {
  const values = weeks.map((w) => w[measure])
  const unit = unitFor(values)
  const known = weeks.filter((w) => w[measure] !== null)
  const last = known[known.length - 1]
  // null stays null: a week with nothing to average is a gap in the line, not a zero.
  const points = weeks.map((w) => {
    const minutes = w[measure]
    return { week: w.week_start, value: minutes === null ? null : minutes / unit.size }
  })
  const ticks = ticksFor(points.map((p) => p.value))
  return (
    <div className="min-w-0">
      <h3 className="text-sm font-medium">
        {title} <span className="font-normal text-muted">({unit.name})</span>
      </h3>
      <p className="mb-2 text-xs text-muted">{explain}</p>
      {!last ? (
        <p className="rounded-md bg-surface-2 px-3 py-8 text-center text-sm text-muted">
          No data yet
        </p>
      ) : (
        <div
          className="h-52"
          role="img"
          aria-label={`${title} by week, in ${unit.name}. Latest: ${durationText(last[measure] ?? 0)} in the week of ${weekText(last.week_start)}. ${pluralize(weeks.length - known.length, 'week')} of ${weeks.length} without data.`}
        >
          <ResponsiveContainer width="100%" height="100%">
            <LineChart
              data={points}
              margin={{ top: 8, right: 24, bottom: 0, left: 0 }}
              accessibilityLayer={false} // the table below is the way in for the keyboard
            >
              <CartesianGrid vertical={false} stroke="var(--border)" />
              <XAxis
                dataKey="week"
                tickFormatter={weekText}
                stroke="var(--border)"
                tick={{ fill: 'var(--muted)' }}
                tickLine={false}
                fontSize={12}
                minTickGap={16}
              />
              <YAxis
                ticks={ticks}
                domain={[0, ticks[ticks.length - 1] ?? 1]}
                width={36}
                stroke="var(--border)"
                tick={{ fill: 'var(--muted)' }}
                axisLine={false}
                tickLine={false}
                fontSize={12}
              />
              <Tooltip
                cursor={{ stroke: 'var(--muted)', strokeWidth: 1 }}
                filterNull={false}
                content={({ active, label }) => {
                  const week = active && weeks.find((w) => w.week_start === label)
                  return week ? (
                    <div className="rounded-md border border-border bg-surface px-3 py-2 text-xs text-text shadow-lg">
                      <div className="text-sm font-semibold">{shown(week[measure])}</div>
                      <div className="text-muted">
                        Week of {weekText(week.week_start)} ·{' '}
                        {pluralize(week.incidents, 'incident')}
                      </div>
                    </div>
                  ) : null
                }}
              />
              <Line
                dataKey="value"
                stroke="var(--accent)"
                strokeWidth={2}
                strokeLinecap="round"
                strokeLinejoin="round"
                connectNulls={false}
                isAnimationActive={false}
                dot={{ r: 4, fill: 'var(--accent)', stroke: 'var(--surface)', strokeWidth: 2 }}
                activeDot={{ r: 5, fill: 'var(--accent)', stroke: 'var(--surface)' }}
              />
            </LineChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  )
}

/** Two charts, not one with two scales: detecting takes minutes where containing takes days. */
export function Trend({ weeks }: { weeks: MetricsWeek[] }) {
  return (
    <>
      <div className="grid gap-6 lg:grid-cols-2">
        <Panel
          title="Time to detect"
          explain="Start of the attack to the first alert, on average. Lower is better."
          weeks={weeks}
          measure="mttd_minutes"
        />
        <Panel
          title="Time to contain"
          explain="First alert to contained, on average. Lower is better."
          weeks={weeks}
          measure="mttr_minutes"
        />
      </div>
      <p className="mt-3 text-xs text-muted">
        A week with nothing to average is left as a gap. It does not mean zero minutes.
      </p>
      <details className="mt-3 text-sm">
        <summary className="cursor-pointer font-medium text-accent">Show as a table</summary>
        <div className="mt-2">
          <Table compact label="Time to detect and contain by week">
            <thead>
              <tr>
                <Th>Week of</Th>
                <Th>Incidents</Th>
                <Th>Time to detect</Th>
                <Th>Time to contain</Th>
              </tr>
            </thead>
            <tbody>
              {weeks.map((w) => (
                <tr key={w.week_start}>
                  <Td className="whitespace-nowrap">{weekText(w.week_start)}</Td>
                  <Td>{w.incidents}</Td>
                  <Td>{shown(w.mttd_minutes)}</Td>
                  <Td>{shown(w.mttr_minutes)}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      </details>
    </>
  )
}
