import { useQuery } from '@tanstack/react-query'
import { API_BASE, api } from '@/api/client'
import type { components } from '@/api/schema'

/** Not a call but a visit: the server sends the browser on to the identity provider. */
export const SSO_LOGIN = `${API_BASE}/auth/sso/login`

/** No answer counts as switched off: the password form must work whatever happens here. */
export const useSsoInfo = () =>
  useQuery({
    queryKey: ['sso-info'],
    queryFn: ({ signal }) =>
      api<components['schemas']['SsoInfo']>('/auth/sso', { auth: false, signal }),
    retry: false,
  }).data
