// Alerts, incidents and the timeline: types from the API's own document, and the calls the three
// screens make. Reads always name the organization being viewed and keep it in the cache key, so
// rows of one organization are never shown as another's while a switch is loading.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useOrganization } from '@/auth/OrganizationProvider'
import { ApiError, api, messageOf } from './client'
import type { Query } from './client'
import type { components } from './schema'

type S = components['schemas']

export type StoredAlert = S['StoredAlert']
export type AlertPage = S['AlertPage']
export type AlertPatch = S['AlertPatch']
export type AlertStatus = StoredAlert['status']
export type DetectionRun = S['DetectionRun']
export type IncidentSummary = S['IncidentSummary']
export type IncidentPage = S['IncidentPage']
export type IncidentDetail = S['IncidentDetail']
export type IncidentSurface = S['IncidentSurface']
export type IncidentPatch = S['IncidentPatch']
export type IncidentStatus = IncidentSummary['status']
export type IncidentSeverity = IncidentSummary['severity']
export type IncidentMetrics = S['IncidentMetrics']
export type Assignee = S['Assignee']
export type Timeline = S['Timeline']
export type TimelineEntry = S['TimelineEntry']

/** Ids in links come from the address bar. Only a real one is put in a request path. */
export const isId = (text: string): boolean => /^[0-9a-f-]{36}$/i.test(text)

/** A read of the organization being viewed. `every` says how soon to ask again, if at all. */
export const useScoped = <T>(
  key: string,
  path: string,
  params: Query = {},
  every: (data: T | undefined) => number | false = () => false,
  enabled = true,
) => {
  const { selectedId } = useOrganization()
  return useQuery({
    queryKey: [key, selectedId, params],
    queryFn: ({ signal }) =>
      api<T>(path, { query: params, signal, organization: selectedId ?? undefined }),
    placeholderData: (previous, query) =>
      query?.queryKey[1] === selectedId ? previous : undefined,
    refetchInterval: (query) => every(query.state.data as T | undefined),
    enabled,
  })
}

const useOne = <T>(
  key: string,
  path: string,
  id: string,
  what: string,
  { enabled = true, organization = '' } = {},
) => {
  const { selectedId } = useOrganization()
  const scope = organization || selectedId
  return useQuery({
    queryKey: [key, scope, id],
    queryFn: ({ signal }) => {
      if (!isId(id)) throw new ApiError(404, 'not_found', `No such ${what}`)
      return api<T>(path, { signal, organization: scope ?? undefined })
    },
    enabled,
  })
}

export const useIncidents = (params: Query) =>
  useScoped<IncidentPage>('incidents', '/incidents', params)
export const useIncidentMetrics = () =>
  useScoped<IncidentMetrics>('incident-metrics', '/incidents/metrics')
/** With an organization, for a link that names one. An empty id asks for nothing. */
export const useIncident = (id: string, organization = '') =>
  useOne<IncidentDetail>('incident', `/incidents/${id}`, id, 'incident', {
    enabled: id !== '',
    organization,
  })
export const useAssignees = (id: string, enabled: boolean) =>
  useOne<Assignee[]>('incident-assignees', `/incidents/${id}/assignees`, id, 'incident', {
    enabled,
  })
export const useAlerts = (params: Query) => useScoped<AlertPage>('alerts', '/alerts', params)
export const useAlert = (id: string) => useOne<StoredAlert>('alert', `/alerts/${id}`, id, 'alert')

/** An alert and its incident change together, so a change to either refreshes both. The change
 *  counts as finished only once what is on the screen is fresh: also after a 409, which means it
 *  was out of date. */
const useChange = <T, V>(mutationFn: (input: V) => Promise<T>) => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn,
    onSettled: () =>
      Promise.all(
        ['alerts', 'alert', 'incidents', 'incident', 'incident-metrics'].map((key) =>
          queryClient.invalidateQueries({ queryKey: [key] }),
        ),
      ),
  })
}

type Owned = { id: string; organization_id: string }

export const useUpdateAlert = (alert: Owned) =>
  useChange((json: AlertPatch) =>
    api<StoredAlert>(`/alerts/${alert.id}`, {
      method: 'PATCH',
      json,
      organization: alert.organization_id,
    }),
  )
export const useOpenIncident = () =>
  useChange(({ alerts, title }: { alerts: Owned[]; title?: string }) =>
    api<IncidentDetail>('/incidents', {
      method: 'POST',
      json: { alert_ids: alerts.map((a) => a.id), ...(title ? { title } : {}) },
      organization: alerts[0]?.organization_id,
    }),
  )
export const useRunDetection = () => {
  const { selectedId } = useOrganization()
  return useChange(() =>
    api<DetectionRun>('/alerts/detect', {
      method: 'POST',
      organization: selectedId ?? undefined,
    }),
  )
}

/** One line of `details.changes` in the 409 `incident_changed`. */
export interface ChangedField {
  field: string
  at: string
  text: string
  author_email: string | null
}

/** What the person saw when they decided. The server refuses a change of anything newer. */
type Seen = Owned & Pick<IncidentDetail, 'updated_at'>
const patchIncident = (incident: Seen, json: IncidentPatch) =>
  api<IncidentDetail>(`/incidents/${incident.id}`, {
    method: 'PATCH',
    json: { ...json, seen_updated_at: incident.updated_at } satisfies IncidentPatch,
    organization: incident.organization_id,
  })
export const useUpdateIncident = (incident: Seen) =>
  useChange((json: IncidentPatch) => patchIncident(incident, json))

/** An open incident is investigated before it can be contained, so for one it takes two steps. */
export const useContainIncident = (incident: IncidentDetail) =>
  useChange(async () => {
    if (incident.next_statuses.includes('contained'))
      return patchIncident(incident, { status: 'contained' })
    const moved = await patchIncident(incident, { status: 'investigating' })
    try {
      return await patchIncident(moved, { status: 'contained' })
    } catch (error) {
      const why = `The incident is now “investigating”, but could not be marked as contained: ${messageOf(error)}`
      throw error instanceof ApiError
        ? new ApiError(error.status, 'not_contained', why, error.details, error.requestId)
        : new Error(why, { cause: error })
    }
  })

export type BulkTriage = S['AlertsTriage']
export type BulkResult = S['AlertsTriaged']
/** All of one organization: a change names the one it is for. */
export const useTriageAlerts = (organization: string) =>
  useChange((json: BulkTriage) =>
    api<BulkResult>('/alerts/bulk', { method: 'POST', json, organization }),
  )
export const useAddNote = (incident: Owned) =>
  useChange((text: string) =>
    api<IncidentDetail>(`/incidents/${incident.id}/notes`, {
      method: 'POST',
      json: { text },
      organization: incident.organization_id,
    }),
  )
export const useKeepEvidence = (incident: Owned) =>
  useChange(({ eventId, note }: { eventId: string; note: string }) =>
    api<IncidentDetail>(`/incidents/${incident.id}/evidence`, {
      method: 'POST',
      json: { event_ids: [eventId], ...(note ? { note } : {}) },
      organization: incident.organization_id,
    }),
  )

export interface TimelineQuery {
  entity: string
  type: string
  from: string
  to: string
  sources: string[]
  order: 'asc' | 'desc'
  aliases: boolean
  page: number
  pageSize: number
  /** The organization a link names; otherwise the one being viewed. */
  organization: string
}

export const useTimeline = (query: TimelineQuery) => {
  const { selectedId } = useOrganization()
  const organization = query.organization || selectedId
  const about = `${organization} ${query.type} ${query.entity}`
  return useQuery({
    queryKey: ['timeline', about, query],
    queryFn: ({ signal }) => {
      // The client's query helper takes one value per name; sources can be several.
      const params = new URLSearchParams({ entity: query.entity, order: query.order })
      if (query.type) params.set('entity_type', query.type)
      if (query.from) params.set('from', query.from)
      if (query.to) params.set('to', query.to)
      if (!query.aliases) params.set('aliases', 'false')
      for (const source of query.sources) params.append('sources', source)
      params.set('page', String(query.page))
      params.set('page_size', String(query.pageSize))
      return api<Timeline>(`/timeline?${params}`, {
        signal,
        organization: organization ?? undefined,
      })
    },
    // Never one entity's events under another's name.
    placeholderData: (previous, last) => (last?.queryKey[1] === about ? previous : undefined),
    enabled: query.entity !== '',
  })
}
