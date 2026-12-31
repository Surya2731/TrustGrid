// The real systems that approved runs may reach (RSP-10), and the calls that change them.
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useOrganization } from '@/auth/OrganizationProvider'
import { api } from './client'
import type { components } from './schema'

type S = components['schemas']
export type LiveConnection = S['LiveConnection']
export type LiveConnectionList = S['LiveConnectionList']
export type LiveConnectionCreate = S['LiveConnectionCreate']
export type LiveKind = LiveConnection['kind']

const KEY = 'live-connections'

export const useLiveConnections = () => {
  const { selectedId } = useOrganization()
  return useQuery({
    queryKey: [KEY, selectedId],
    queryFn: ({ signal }) =>
      api<LiveConnectionList>('/live-connections', {
        signal,
        organization: selectedId ?? undefined,
      }),
  })
}

/** Whether a run in this organization (or in any, when none is given) can reach a real system. */
export const reaches = (list: LiveConnectionList | undefined, organization?: string): boolean =>
  Boolean(
    list?.allowed &&
    list.items.some((c) => c.enabled && (!organization || c.organization_id === organization)),
  )

/** The list is read again after a refusal too: that often means that it was out of date. */
const useChange = <T>(call: () => Promise<T>) => {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: call,
    // Forgotten as soon as the form is gone, and called without arguments: a credential must not
    // stay behind in the cache of past calls.
    gcTime: 0,
    onSettled: () => queryClient.invalidateQueries({ queryKey: [KEY] }),
  })
}

/** `body` is asked for only when the form is sent. */
export const useAddConnection = (body: () => LiveConnectionCreate) => {
  const { selectedId } = useOrganization()
  return useChange(() =>
    api<LiveConnection>('/live-connections', {
      method: 'POST',
      json: body(),
      organization: selectedId ?? undefined,
    }),
  )
}

const at = (c: LiveConnection) => `/live-connections/${encodeURIComponent(c.id)}`
export const useCheckConnection = (c: LiveConnection) =>
  useChange(() =>
    api<LiveConnection>(`${at(c)}/check`, { method: 'POST', organization: c.organization_id }),
  )
export const useSwitchConnection = (c: LiveConnection) =>
  useChange(() =>
    api<LiveConnection>(at(c), {
      method: 'PATCH',
      json: { enabled: !c.enabled },
      organization: c.organization_id,
    }),
  )
export const useRemoveConnection = (c: LiveConnection) =>
  useChange(() => api<void>(at(c), { method: 'DELETE', organization: c.organization_id }))
