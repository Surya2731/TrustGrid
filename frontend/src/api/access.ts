// Temporary access and second-channel checks: types from the API's own document, queries, changes.
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { api } from './client'
import type { Query } from './client'
import type { components } from './schema'
import { useScoped } from './supply'
import type { IdentityPage } from './types'

type S = components['schemas']

export type Elevation = S['Elevation']
export type ElevationPage = S['ElevationPage']
export type ElevationCreate = S['ElevationCreate']
export type Verification = S['Verification']
export type VerificationPage = S['VerificationPage']
export type VerificationCreate = S['VerificationCreate']
export type VerificationComplete = S['VerificationComplete']

export const useElevations = (params: Query) =>
  useScoped<ElevationPage>('elevations', '/elevations', params, { keep: true })
export const useVerifications = (params: Query) =>
  useScoped<VerificationPage>('verifications', '/verifications', params, { keep: true })
export const useIdentitySearch = (search: string) =>
  useScoped<IdentityPage>(
    'identity-search',
    '/identities',
    { search, page_size: 8 },
    { enabled: search.length > 1 },
  )

/** Also after a refusal: "too late" means that the list on the screen is out of date. */
const useChange = <T, R>(key: string, change: (input: T) => Promise<R>) => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: change,
    onSettled: () => queryClient.invalidateQueries({ queryKey: [key] }),
  })
}
const at = (list: string, id: string, move: string) => `/${list}/${encodeURIComponent(id)}/${move}`

export const useAskElevation = (organization: string | undefined) =>
  useChange('elevations', (json: ElevationCreate) =>
    api<Elevation>('/elevations', { method: 'POST', json, organization }),
  )
export type Move = 'approve' | 'reject' | 'revoke'
export const useDecideElevation = () =>
  useChange(
    'elevations',
    ({ item, move, reason }: { item: Elevation; move: Move; reason?: string }) =>
      api<Elevation>(at('elevations', item.id, move), {
        method: 'POST',
        json: move === 'approve' ? undefined : { reason },
        organization: item.organization_id,
      }),
  )

export const useStartVerification = (organization: string | undefined) =>
  useChange('verifications', (json: VerificationCreate) =>
    api<Verification>('/verifications', { method: 'POST', json, organization }),
  )
export const useCompleteVerification = () =>
  useChange('verifications', ({ item, json }: { item: Verification; json: VerificationComplete }) =>
    api<Verification>(at('verifications', item.id, 'complete'), {
      method: 'POST',
      json,
      organization: item.organization_id,
    }),
  )
export const usePerformVerified = () =>
  useChange('verifications', (item: Verification) =>
    api<Verification>(at('verifications', item.id, 'perform'), {
      method: 'POST',
      organization: item.organization_id,
    }),
  )
