// Detection coverage, attack scenarios and reference lists: types from the API's own document, and
// the calls the Detection page makes.
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useOrganization } from '@/auth/OrganizationProvider'
import { api } from './client'
import { useScoped } from './incidents'
import type { components } from './schema'

type S = components['schemas']

export type AttackCoverage = S['AttackCoverage']
export type AttackTechnique = S['AttackTechnique']
export type TechniqueStatus = AttackTechnique['status']
export type SurfaceReport = S['SurfaceReport']
export type SurfaceCoverage = S['SurfaceCoverage']
export type ScenarioInfo = S['ScenarioInfo']
export type ScenarioList = S['ScenarioList']
export type ReplayResult = S['ReplayResult']
export type ReplayAlert = S['ReplayAlert']
export type ScenarioPlay = S['ScenarioPlay']
export type ReferenceLists = S['ReferenceLists']
export type ReferenceList = S['ReferenceList']
export type ReferenceEntry = S['ReferenceEntry']
export type ReferenceEntryCreate = S['ReferenceEntryCreate']

export const useAttackCoverage = () =>
  useScoped<AttackCoverage>('coverage-attack', '/coverage/attack')
export const useSurfaceReport = () =>
  useScoped<SurfaceReport>('coverage-surfaces', '/coverage/surfaces')
export const useScenarios = () => useScoped<ScenarioList>('scenarios', '/scenarios')
export const useReferenceLists = () =>
  useScoped<ReferenceLists>('reference-lists', '/reference-lists')

const scenarioPath = (id: string) => `/scenarios/${encodeURIComponent(id)}`

/** In memory: it changes nothing, so nothing on the screen has to be read again. */
export const useReplay = (scenarioId: string) => {
  const { selectedId } = useOrganization()
  return useMutation({
    mutationFn: () =>
      api<ReplayResult>(`${scenarioPath(scenarioId)}/replay`, {
        method: 'POST',
        organization: selectedId ?? undefined,
      }),
  })
}

/** Adds events, alerts and incidents, which nearly every page counts: all of it is read again. */
export const usePlay = (scenarioId: string) => {
  const { selectedId } = useOrganization()
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: () =>
      api<ScenarioPlay>(`${scenarioPath(scenarioId)}/play`, {
        method: 'POST',
        organization: selectedId ?? undefined,
      }),
    onSettled: () => queryClient.invalidateQueries(),
  })
}

/** Also after a refusal: "already on the list" or "not found" means the screen was out of date. */
const useListChange = <T, V>(mutationFn: (input: V) => Promise<T>) => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn,
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['reference-lists'] }),
  })
}

export const useAddEntry = (list: ReferenceList['name']) => {
  const { selectedId } = useOrganization()
  return useListChange((json: ReferenceEntryCreate) =>
    api<ReferenceEntry>(`/reference-lists/${list}/entries`, {
      method: 'POST',
      json,
      organization: selectedId ?? undefined,
    }),
  )
}
export const useRemoveEntry = (entry: ReferenceEntry) =>
  useListChange(() =>
    api<void>(`/reference-lists/${entry.list_name}/entries/${encodeURIComponent(entry.id)}`, {
      method: 'DELETE',
      organization: entry.organization_id,
    }),
  )
