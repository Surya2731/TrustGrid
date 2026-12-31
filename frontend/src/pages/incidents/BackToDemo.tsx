import { ArrowLeft } from 'lucide-react'
import { Link, useLocation } from 'react-router-dom'
import { useOrganization } from '@/auth/OrganizationProvider'
import { readFromDemo } from './demoLink'

/** Only on an incident that was opened from the guided demo. */
export function BackToDemo() {
  const { select } = useOrganization()
  const from = readFromDemo(useLocation().state)
  if (!from) return null
  return (
    <Link
      to="/demo"
      onClick={() => select(from.organization)}
      className="mb-4 inline-flex items-center gap-1.5 text-sm text-accent underline"
    >
      <ArrowLeft size={14} aria-hidden /> Back to the guided demo
    </Link>
  )
}
