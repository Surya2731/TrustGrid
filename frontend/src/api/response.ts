// Playbooks, their runs and the simulated systems they act on: types from the API's own document,
// and the calls the Response page makes.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useOrganization } from '@/auth/OrganizationProvider'
import { ApiError, api } from './client'
import type { Query } from './client'
import { isId, useScoped } from './incidents'
import type { components } from './schema'

type S = components['schemas']

export type Playbook = S['Playbook']
export type PlaybookList = S['PlaybookList']
export type PlaybookStep = S['PlaybookStep']
export type ActionMode = PlaybookList['action_mode']
export type RunSummary = S['RunSummary']
export type RunDetail = S['RunDetail']
export type RunPage = S['RunPage']
export type RunAction = S['RunAction']
export type RunStatus = RunSummary['status']
export type SimulatedTarget = S['SimulatedTarget']
export type SimulatedTargetPage = S['SimulatedTargetPage']

const POLL_MS = 1500
/** Somebody else may decide on a waiting run, or its time may run out. */
const WAITING_MS = 5000
/** How soon to ask again. Neither goes on in a hidden tab: that is how the query library works. */
const every = (statuses: RunStatus[]): number | false =>
  statuses.includes('running')
    ? POLL_MS
    : statuses.includes('waiting_approval')
      ? WAITING_MS
      : false

export const usePlaybooks = () => useScoped<PlaybookList>('playbooks', '/playbooks')
export const useSimulatedTargets = (params: Query) =>
  useScoped<SimulatedTargetPage>('simulated-targets', '/simulated-targets', params)

/** Asked again while one on the page is running or waiting, so the list and the drawer agree. */
export const useRuns = (params: Query, enabled = true) =>
  useScoped<RunPage>(
    'runs',
    '/runs',
    params,
    (page) => every(page?.items.map((run) => run.status) ?? []),
    enabled,
  )

/** Those that wait for this incident, asked before another of the same playbook is. */
export const useWaitingRuns = (incidentId: string, organization: string) =>
  useQuery({
    queryKey: ['runs', organization, 'waiting', incidentId],
    queryFn: ({ signal }) =>
      api<RunPage>('/runs', {
        query: { incident_id: incidentId, status: 'waiting_approval', page_size: 100 },
        signal,
        organization,
      }),
    enabled: incidentId !== '',
  })

/** Followed while it waits and while it runs, and left alone once it has finished. */
export const useRun = (id: string) => {
  const { selectedId } = useOrganization()
  return useQuery({
    queryKey: ['run', selectedId, id],
    queryFn: ({ signal }) => {
      if (!isId(id)) throw new ApiError(404, 'not_found', 'No such run')
      return api<RunDetail>(`/runs/${id}`, { signal, organization: selectedId ?? undefined })
    },
    refetchInterval: (query) => every(query.state.data ? [query.state.data.status] : []),
  })
}

/** What a run touches elsewhere: the list, the systems, and the incident that names it. */
const AFFECTED = ['runs', 'simulated-targets', 'incident', 'incidents']
export const useRefreshAfterRun = () => {
  const queryClient = useQueryClient()
  return () =>
    Promise.all(AFFECTED.map((key) => queryClient.invalidateQueries({ queryKey: [key] })))
}

/** Finished only once the screen is fresh, also after a 409, which means that it was not. */
const useRunChange = <V>(mutationFn: (input: V) => Promise<RunDetail>) => {
  const queryClient = useQueryClient()
  const refresh = useRefreshAfterRun()
  return useMutation({
    mutationFn,
    onSettled: () => Promise.all([refresh(), queryClient.invalidateQueries({ queryKey: ['run'] })]),
  })
}

export const useStartRun = () =>
  useRunChange(
    (input: {
      playbookId: string
      incidentId: string
      organization: string
      dryRun: boolean
      /** On the connected real systems. Left out, the server uses the simulated ones. */
      live?: boolean
    }) =>
      api<RunDetail>(`/playbooks/${encodeURIComponent(input.playbookId)}/run`, {
        method: 'POST',
        json: {
          incident_id: input.incidentId,
          dry_run: input.dryRun,
          ...(input.live && { live: true }),
        },
        organization: input.organization,
      }),
  )

type Decided = Pick<RunSummary, 'id' | 'organization_id'>
export const useApproveRun = (run: Decided) =>
  useRunChange(() =>
    api<RunDetail>(`/runs/${run.id}/approve`, {
      method: 'POST',
      organization: run.organization_id,
    }),
  )
const useWithReason = (run: Decided, what: 'reject' | 'rollback' | 'stop') =>
  useRunChange((reason: string) =>
    api<RunDetail>(`/runs/${run.id}/${what}`, {
      method: 'POST',
      json: { reason },
      organization: run.organization_id,
    }),
  )
export const useRejectRun = (run: Decided) => useWithReason(run, 'reject')
/** Ends one that is running. Whoever asked for one that still waits withdraws it this way. */
export const useStopRun = (run: Decided) => useWithReason(run, 'stop')
export const useRollBackRun = (run: Decided) => useWithReason(run, 'rollback')
