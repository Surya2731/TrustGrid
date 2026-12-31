// The emergency stop: for the whole installation, and for one run.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useAuth } from '@/auth/AuthProvider'
import { api } from './client'
import type { components } from './schema'

export type ContainmentStop = components['schemas']['ResponseStop']
type StopChange = components['schemas']['ResponseStopChange']

const KEY = ['containment-stop']
const EVERY_MS = 15_000

/** Asked again now and then: somebody else can stop everything while a page is open. */
export const useStop = () => {
  const { can } = useAuth()
  return useQuery({
    queryKey: KEY,
    queryFn: ({ signal }) => api<ContainmentStop>('/response/stop', { signal }),
    enabled: can('response.read'),
    refetchInterval: EVERY_MS,
  })
}

export const useSetStop = () => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (json: StopChange) =>
      api<ContainmentStop>('/response/stop', { method: 'PUT', json }),
    // Also after a refusal: somebody may have been quicker. Runs that were going have ended.
    onSettled: () =>
      Promise.all(
        [KEY, ['runs'], ['run']].map((queryKey) => queryClient.invalidateQueries({ queryKey })),
      ),
  })
}
