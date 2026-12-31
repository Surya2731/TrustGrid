import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useBlastRadius } from '@/api/queries'
import { PageHeader } from '@/components/ui/Card'
import { TextField } from '@/components/ui/Field'
import { EmptyState, ErrorState, Skeleton } from '@/components/ui/States'
import { Radius } from './blast/Radius'

export function BlastRadiusPage() {
  const [params, setParams] = useSearchParams()
  const vendor = params.get('vendor') ?? ''
  const integration = params.get('integration') ?? ''
  const [typed, setTyped] = useState(vendor)
  const result = useBlastRadius(vendor || null, integration || null)
  const orgs = result.data?.organizations ?? []

  return (
    <>
      <PageHeader
        title="Blast radius"
        description="If a vendor's integrations were compromised, what could be reached: the data, the systems and the people, including what they can create."
      />
      <form
        role="search"
        aria-label="Find a vendor"
        className="mb-4 flex flex-wrap items-end gap-3"
        onSubmit={(e) => {
          e.preventDefault()
          const next = new URLSearchParams()
          if (typed.trim()) next.set('vendor', typed.trim())
          setParams(next, { replace: true })
        }}
      >
        <TextField
          label="Vendor"
          placeholder="e.g. Zapier"
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
        />
        <button
          type="submit"
          className="min-h-9 rounded-md bg-accent px-4 text-sm font-medium text-accent-contrast"
        >
          Show blast radius
        </button>
        <Link to="/integrations" className="text-sm text-accent underline">
          Back to integrations
        </Link>
      </form>
      {!vendor && !integration ? (
        <EmptyState title="Choose a vendor">
          Type a vendor name, or open an integration and choose “See what it could reach”.
        </EmptyState>
      ) : result.isPending ? (
        <Skeleton rows={5} label="Loading blast radius" />
      ) : result.isError ? (
        <ErrorState error={result.error} onRetry={() => void result.refetch()} />
      ) : !result.data.found ? (
        <EmptyState title="Nothing found">{result.data.message}</EmptyState>
      ) : (
        <div className="space-y-4">
          {orgs.map((org) => (
            <Radius key={org.organization_id} org={org} several={orgs.length > 1} />
          ))}
        </div>
      )}
    </>
  )
}
