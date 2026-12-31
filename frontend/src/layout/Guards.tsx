import { Navigate, Outlet, useLocation } from 'react-router-dom'
import { Link } from 'react-router-dom'
import { useAuth } from '@/auth/AuthProvider'
import type { PermissionName } from '@/auth/permissions'
import { Skeleton } from '@/components/ui/States'
import { ForcedStep } from '@/pages/ForcedStep'

export function RequireAuth() {
  const { state } = useAuth()
  const location = useLocation()
  if (state.status === 'loading') {
    return (
      <div className="mx-auto max-w-md p-10">
        <Skeleton rows={3} label="Signing you in" />
      </div>
    )
  }
  if (state.status === 'anonymous') {
    return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />
  }
  // Someone who must set a new password or enrol MFA can do nothing else until they have.
  if (state.user.restriction) return <ForcedStep restriction={state.user.restriction} />
  return <Outlet />
}

export function NotAllowed() {
  return (
    <div className="mx-auto max-w-lg py-16 text-center">
      <h1 className="text-xl font-semibold">You do not have access to this page</h1>
      <p className="mt-2 text-muted">
        Your role does not include it. If you need it, ask an administrator.
      </p>
      <Link className="mt-4 inline-block text-accent underline" to="/">
        Back to the overview
      </Link>
    </div>
  )
}

/** A page for users who hold the permission; everyone else sees the not-allowed page. */
export function Guard({
  permission,
  children,
}: {
  permission: PermissionName
  children: React.ReactNode
}) {
  const { can } = useAuth()
  return can(permission) ? <>{children}</> : <NotAllowed />
}
