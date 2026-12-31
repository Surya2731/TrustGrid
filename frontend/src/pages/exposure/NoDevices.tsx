import { Link } from 'react-router-dom'
import { useAuth } from '@/auth/AuthProvider'
import { EmptyState } from '@/components/ui/States'

export function NoDevices() {
  const { can } = useAuth()
  return (
    <EmptyState title="No devices loaded">
      <p>That is not the same as having none.</p>
      {can('imports.write') && (
        <p className="mt-2">
          <Link to="/import?type=infrastructure" className="font-medium text-accent underline">
            Import a device list
          </Link>
        </p>
      )}
    </EmptyState>
  )
}
