import { useEffect, useState } from 'react'
import { useOrganization } from '@/auth/OrganizationProvider'

/** The organization a change goes to. Staff have to choose one first; the server refuses to guess. */
export const useTarget = (): { needsOrganization: boolean; name: string } => {
  const { isStaff, selectedId, selectedName, organizations } = useOrganization()
  if (!isStaff || selectedId) return { needsOrganization: false, name: selectedName }
  // With only one there is nothing to choose.
  const [only, ...others] = organizations
  return only && others.length === 0
    ? { needsOrganization: false, name: only.name }
    : { needsOrganization: true, name: '' }
}

/** The time now, kept fresh: an entry can expire while the page is open. */
export const useNow = (): number => {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 30_000)
    return () => clearInterval(timer)
  }, [])
  return now
}
