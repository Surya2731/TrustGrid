import { useQuery, useQueryClient } from '@tanstack/react-query'
import {
  createContext,
  useCallback,
  useContext,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from 'react'
import type { ReactNode } from 'react'
import { api, session } from '@/api/client'
import type { Organization } from '@/api/types'
import { Skeleton } from '@/components/ui/States'
import { prefs } from '@/lib/prefs'
import { useAuth } from './AuthProvider'

interface OrgApi {
  /** Organizations platform staff can look at. Empty for a customer. */
  organizations: Organization[]
  /** The one being viewed: null means all of them (staff only). */
  selectedId: string | null
  selectedName: string
  select: (id: string | null) => void
  isStaff: boolean
}

const OrgContext = createContext<OrgApi | null>(null)

export function OrganizationProvider({ children }: { children: ReactNode }) {
  const { user, can } = useAuth()
  const queryClient = useQueryClient()
  const isStaff = user !== null && user.organization_id === null
  const [selectedId, setSelectedId] = useState<string | null>(() => prefs.organization())

  const list = useQuery({
    queryKey: ['organizations'],
    queryFn: () => api<{ items: Organization[] }>('/organizations'),
    enabled: isStaff && can('organizations.read'),
    staleTime: 60_000,
  })
  const organizations = useMemo(() => list.data?.items ?? [], [list.data])

  // A saved choice that no longer exists (or a customer) must not leak into requests.
  const effective =
    isStaff && selectedId && organizations.some((o) => o.id === selectedId) ? selectedId : null
  // Until the list says whether the saved choice still exists, a page would ask about every
  // organization and then show those answers under one organization's name.
  const checkingSaved = isStaff && selectedId !== null && list.isLoading

  // A layout effect, because it runs before any page below sends its first request. On a change,
  // what is held is dropped, not only refreshed: it belongs to another organization.
  const applied = useRef<string | null | undefined>(undefined)
  useLayoutEffect(() => {
    if (checkingSaved || applied.current === effective) return
    session.setOrganization(effective)
    if (applied.current !== undefined) {
      void queryClient.resetQueries({ predicate: (q) => q.queryKey[0] !== 'organizations' })
    }
    applied.current = effective
  }, [checkingSaved, effective, queryClient])

  const select = useCallback((id: string | null) => {
    prefs.setOrganization(id)
    setSelectedId(id)
  }, [])

  const value = useMemo<OrgApi>(() => {
    const name = !isStaff
      ? (user?.organization_name ?? '')
      : effective
        ? (organizations.find((o) => o.id === effective)?.name ?? '')
        : 'All organizations'
    return { organizations, selectedId: effective, selectedName: name, select, isStaff }
  }, [organizations, effective, select, isStaff, user])
  return (
    <OrgContext.Provider value={value}>
      {checkingSaved ? <Skeleton label="Loading your organizations" /> : children}
    </OrgContext.Provider>
  )
}

// eslint-disable-next-line react-refresh/only-export-components
export function useOrganization(): OrgApi {
  const value = useContext(OrgContext)
  if (!value) throw new Error('useOrganization must be used inside OrganizationProvider')
  return value
}
