// Remote access tools, infrastructure and contractor risk: types from the API's own document,
// queries and changes.
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from './client'
import type { Query } from './client'
import type { components } from './schema'
import { useScoped } from './supply'

type S = components['schemas']

export type RemoteTool = S['RemoteTool']
export type RemoteToolList = S['RemoteToolList']
export type ReferenceEntry = S['ReferenceEntry']
export type InfraAsset = S['InfraAsset']
export type InfraAssetList = S['InfraAssetList']
export type ExposureRanking = S['ExposureRanking']
export type DeletedCount = S['DeletedCount']
export type PersonRisk = S['PersonRisk']
export type PersonRiskList = S['PersonRiskList']
export type PersonReview = S['PersonReview']

const APPROVED = 'approved_remote_tools'
const ENTRIES = `/reference-lists/${APPROVED}/entries`

export const useRemoteTools = (days: number) =>
  useScoped<RemoteToolList>('remote-tools', '/remote-tools', { days })
export const useInfrastructure = () =>
  useScoped<InfraAssetList>('infrastructure', '/infrastructure', {})
export const useExposureRanking = () =>
  useScoped<ExposureRanking>('exposure-ranking', '/exposure', { limit: 200 }) // the most there is
export const usePeopleRisk = (params: Query, enabled = true) =>
  useScoped<PersonRiskList>('people-risk', '/people-risk', params, { keep: true, enabled })

/** The approvals people made. Only read by those who can undo one. */
export const useApprovals = (enabled: boolean) => {
  const lists = useScoped<S['ReferenceLists']>(
    'reference-lists',
    '/reference-lists',
    {},
    { enabled },
  )
  return lists.data?.items.find((l) => l.name === APPROVED)?.entries ?? []
}

/** A change to the approved tools changes what every list and page about them says. */
const useToolChange = <T, R>(change: (input: T) => Promise<R>) => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: change,
    onSettled: () =>
      Promise.all(
        ['remote-tools', 'reference-lists'].map((key) =>
          queryClient.invalidateQueries({ queryKey: [key] }),
        ),
      ),
  })
}

export const useApproveTool = () =>
  useToolChange(({ tool, scope, note }: { tool: RemoteTool; scope?: string; note?: string }) =>
    api<ReferenceEntry>(ENTRIES, {
      method: 'POST',
      json: { value: tool.key, scope, note },
      organization: tool.organization_id,
    }),
  )
export const useUndoApproval = () =>
  useToolChange((entry: ReferenceEntry) =>
    api<undefined>(`${ENTRIES}/${encodeURIComponent(entry.id)}`, {
      method: 'DELETE',
      organization: entry.organization_id,
    }),
  )

export const useReviewPerson = () => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ person, review }: { person: PersonRisk; review: PersonReview }) =>
      api<PersonRisk>(`/people-risk/${encodeURIComponent(person.id)}`, {
        method: 'PATCH',
        json: review,
        organization: person.organization_id,
      }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['people-risk'] }),
  })
}
