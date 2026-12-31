import { useEffect } from 'react'
import { useSearchParams } from 'react-router-dom'
import type { IncidentDetail } from '@/api/incidents'
import { useRuns } from '@/api/response'
import type { RunSummary } from '@/api/response'
import { useAuth } from '@/auth/AuthProvider'
import { useOrganization } from '@/auth/OrganizationProvider'

/** The name of an item's organization, for staff looking at every organization; otherwise null. */
export const useOrganizationName = () => {
  const { isStaff, selectedId, organizations } = useOrganization()
  return isStaff && !selectedId
    ? (id: string) => organizations.find((o) => o.id === id)?.name ?? ''
    : null
}

/** Filters live in the address, so a view can be linked to and survives a reload. A change of
 *  filter goes back to the first page. */
export const useFilters = () => {
  const [params, setParams] = useSearchParams()
  const change = (changes: Record<string, string | null>) => {
    const next = new URLSearchParams(params)
    for (const [key, value] of Object.entries(changes)) {
      if (value) next.set(key, value)
      else next.delete(key)
    }
    setParams(next, { replace: true })
  }
  return {
    get: (key: string) => params.get(key) ?? '',
    /** The value when it is one of these, else nothing: anyone can type in the address bar. */
    pick: <T extends string>(key: string, allowed: readonly T[]): T | '' =>
      allowed.find((value) => value === params.get(key)) ?? '',
    page: Math.max(1, Math.floor(Number(params.get('page') ?? 1)) || 1),
    set: (changes: Record<string, string | null>) => change({ page: null, ...changes }),
    /** Close the drawer: the page of the list stays where it was. */
    close: (key: string) => change({ [key]: null }),
    /** The same view with one thing changed, for a link. */
    href: (key: string, value: string) => {
      const next = new URLSearchParams(params)
      next.set(key, value)
      return `?${next}`
    },
  }
}

/** A list gets shorter while it is worked on, and a link can name a page that is gone: go to the
 *  last page there is. True while that is happening, so an empty page is never read as an empty
 *  list. The total must be that of the page asked for, and is undefined until it is known. */
export const usePastTheEnd = (
  page: number,
  pageSize: number,
  total: number | undefined,
  onPage: (page: number) => void,
): boolean => {
  const last = total === undefined ? page : Math.max(1, Math.ceil(total / pageSize))
  const past = page > last
  useEffect(() => {
    if (past) onPage(last)
  })
  return past
}

/** A run that changed something and has finished. */
export const contains = (run: RunSummary): boolean =>
  run.status === 'done' && !run.dry_run && run.affected > 0
export const goesOn = (incident: IncidentDetail): boolean =>
  incident.status === 'open' || incident.status === 'investigating'

/** The last finished run of an incident that is still worked on, unless the attack went on after
 *  it: then it contained nothing. */
export const useContainingRun = (incident: IncidentDetail): RunSummary | undefined => {
  const { can } = useAuth()
  const wanted = goesOn(incident) && can('response.read')
  const runs = useRuns({ incident_id: incident.id, status: 'done', page: 1, page_size: 25 }, wanted)
  if (!wanted) return undefined
  return runs.data?.items.find(
    (run) =>
      contains(run) &&
      run.finished_at !== null &&
      Date.parse(run.finished_at) > Date.parse(incident.last_seen),
  )
}
