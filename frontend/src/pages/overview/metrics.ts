import { useQuery } from '@tanstack/react-query'
import { api } from '@/api/client'
import type { Query } from '@/api/client'
import type { components } from '@/api/schema'
import { useOrganization } from '@/auth/OrganizationProvider'

export type IncidentMetrics = components['schemas']['IncidentMetrics']
export type MetricsWeek = components['schemas']['MetricsWeek']

/** The same key as the incidents pages use, so both read one cached answer. The organization is in
 *  it, so the figures of one are never shown as another's while a switch is loading. */
export const useIncidentMetrics = (enabled: boolean) => {
  const { selectedId } = useOrganization()
  const params: Query = {} // the server's own number of weeks
  return useQuery({
    queryKey: ['incident-metrics', selectedId, params],
    queryFn: ({ signal }) =>
      api<IncidentMetrics>('/incidents/metrics', {
        query: params,
        signal,
        organization: selectedId ?? undefined,
      }),
    enabled,
  })
}

/** No incident in these weeks and nothing open: a zero would read as "all clear". It does not mean
 *  that nothing was raised: an alert that was dismissed is in none of these numbers. */
export const noIncidents = (m: IncidentMetrics): boolean =>
  m.open_incidents === 0 &&
  m.open_alerts === 0 &&
  m.detected === 0 &&
  m.contained === 0 &&
  m.weeks.every((w) => w.incidents === 0)

const weekFormat = new Intl.DateTimeFormat('en-GB', {
  day: 'numeric',
  month: 'short',
  timeZone: 'UTC', // the server cuts the weeks in UTC; local time would name the day before
})
export const weekText = (start: string): string => weekFormat.format(new Date(start))

export interface Unit {
  name: 'minutes' | 'hours' | 'days'
  size: number
}
/** Axis marks at round steps from zero: 0, 0.5, 1 rather than 0, 0.55, 1.1. */
export function ticksFor(values: (number | null)[]): number[] {
  const top = Math.max(0, ...values.map((v) => v ?? 0))
  if (top === 0) return [0, 1]
  const size = 10 ** Math.floor(Math.log10(top / 4))
  const step = [1, 2, 5, 10].map((n) => n * size).find((s) => top / s <= 5) ?? top
  const count = Math.ceil(top / step - 1e-9)
  return Array.from({ length: count + 1 }, (_, i) => Number((i * step).toPrecision(6)))
}

/** The unit that keeps the axis in small round numbers. */
export function unitFor(values: (number | null)[]): Unit {
  const top = Math.max(0, ...values.map((v) => v ?? 0))
  if (top >= 2880) return { name: 'days', size: 1440 }
  if (top >= 120) return { name: 'hours', size: 60 }
  return { name: 'minutes', size: 1 }
}
