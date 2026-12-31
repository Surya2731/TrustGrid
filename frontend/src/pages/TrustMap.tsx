import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useBlastRadius, useTrustMap } from '@/api/queries'
import { SeverityBadge, Badge } from '@/components/ui/Badge'
import { Card, PageHeader } from '@/components/ui/Card'
import { SelectField, TextField } from '@/components/ui/Field'
import { EmptyState, ErrorState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { useDebounced } from '@/lib/useDebounced'
import { Radius } from './blast/Radius'
import { ACCESS_WORD, isOrphan, ownershipWords, type MapNode } from './trustmap/graph'
import { TrustGraph } from './trustmap/TrustGraph'

const CATEGORIES = [
  'mail',
  'files',
  'calendar',
  'chat',
  'code',
  'directory',
  'cloud',
  'data',
  'profile',
  'offline',
  'full_access',
]

export function TrustMapPage() {
  const [params, setParams] = useSearchParams()
  const [typed, setTyped] = useState(params.get('vendor') ?? '')
  const vendor = useDebounced(typed)
  const risk = params.get('risk') ?? ''
  const category = params.get('category') ?? ''
  const [selected, setSelected] = useState<string | null>(null)

  const set = (changes: Record<string, string | null>) => {
    const next = new URLSearchParams(params)
    for (const [key, value] of Object.entries(changes)) {
      if (value) next.set(key, value)
      else next.delete(key)
    }
    setParams(next, { replace: true })
  }
  const map = useTrustMap({
    vendor: vendor.trim() || undefined,
    risk: risk || undefined,
    category: category || undefined,
  })
  const blast = useBlastRadius(null, selected)
  const nodes = map.data?.nodes ?? []
  const integrations = nodes.filter((n) => n.type === 'integration')
  const dataOf = (n: MapNode) =>
    (map.data?.edges ?? [])
      .filter((e) => e.kind === 'reaches' && e.source === n.key)
      .map((e) => {
        const target = nodes.find((t) => t.key === e.target)
        return target ? `${target.label}: ${ACCESS_WORD[e.access ?? 'read']}` : null
      })
      .filter(Boolean)
  const ownerOf = (n: MapNode) => {
    const edge = (map.data?.edges ?? []).find((e) => e.kind === 'owns' && e.target === n.key)
    return nodes.find((o) => o.key === edge?.source)?.label ?? null
  }

  return (
    <>
      <PageHeader
        title="Trust map"
        description="Who owns each integration, and what it can reach. An integration with no owner, or whose owner has left, is drawn with a dashed red outline. Choose one to see what it could reach if it were compromised."
      />
      <form
        role="search"
        aria-label="Filter the trust map"
        className="mb-4 grid gap-3 sm:grid-cols-3"
        onSubmit={(e) => e.preventDefault()}
      >
        <TextField
          label="Vendor"
          placeholder="e.g. Zapier"
          value={typed}
          onChange={(e) => setTyped(e.target.value)}
        />
        <SelectField
          label="Scope risk"
          value={risk}
          onChange={(e) => set({ risk: e.target.value })}
        >
          <option value="">All risks</option>
          <option value="critical">Critical</option>
          <option value="high">High or worse</option>
          <option value="medium">Medium or worse</option>
        </SelectField>
        <SelectField
          label="Reaches"
          value={category}
          onChange={(e) => set({ category: e.target.value })}
        >
          <option value="">Any data</option>
          {CATEGORIES.map((c) => (
            <option key={c} value={c}>
              {c.replace('_', ' ')}
            </option>
          ))}
        </SelectField>
      </form>
      {map.isPending ? (
        <Skeleton rows={8} label="Loading trust map" />
      ) : map.isError ? (
        <ErrorState error={map.error} onRetry={() => void map.refetch()} />
      ) : integrations.length === 0 ? (
        <EmptyState title="No integrations to show">
          {map.data.total_integrations === 0 && !vendor && !risk && !category ? (
            <>
              Nothing has been imported.{' '}
              <Link to="/import" className="font-medium text-accent underline">
                Import integrations
              </Link>
            </>
          ) : (
            'No integration matches the filters.'
          )}
        </EmptyState>
      ) : (
        <div className="space-y-5">
          {map.data.truncated && (
            <p role="status" className="rounded-md bg-surface-2 p-3 text-sm">
              Showing the {map.data.shown_integrations} riskiest of{' '}
              {map.data.total_integrations.toLocaleString()} integrations. Narrow it by vendor, risk
              or data to see the rest.
            </p>
          )}
          <TrustGraph
            nodes={nodes}
            edges={map.data.edges}
            selected={selected}
            onSelect={setSelected}
          />
          {selected && (
            <section aria-label="What it could reach">
              {blast.isPending ? (
                <Skeleton rows={4} label="Loading blast radius" />
              ) : blast.isError ? (
                <ErrorState error={blast.error} onRetry={() => void blast.refetch()} />
              ) : !blast.data.found ? (
                <EmptyState title="Nothing found">{blast.data.message}</EmptyState>
              ) : (
                <div className="space-y-4">
                  {blast.data.organizations.map((org) => (
                    <Radius
                      key={org.organization_id}
                      org={org}
                      several={blast.data.organizations.length > 1}
                    />
                  ))}
                </div>
              )}
            </section>
          )}
          <Card title="The same map as a table">
            <Table label="Integrations on the trust map">
              <thead>
                <tr>
                  <Th>Integration</Th>
                  <Th>Owner</Th>
                  <Th>Data it reaches</Th>
                  <Th>Scope risk</Th>
                </tr>
              </thead>
              <tbody>
                {integrations.map((n) => (
                  <tr key={n.key}>
                    <Td>
                      <button
                        type="button"
                        className="text-left font-medium text-accent hover:underline"
                        aria-label={`Show what ${n.label} could reach`}
                        onClick={() => setSelected(n.integration_id)}
                      >
                        {n.label}
                      </button>
                    </Td>
                    <Td>
                      {ownerOf(n) ?? <span className="text-muted">No owner recorded</span>}
                      {isOrphan(n) && n.ownership === 'departed' && (
                        <div>
                          <Badge tone="danger">{ownershipWords(n)}</Badge>
                        </div>
                      )}
                    </Td>
                    <Td className="text-sm">{dataOf(n).join('; ') || 'None known'}</Td>
                    <Td>
                      {n.risk && <SeverityBadge severity={n.risk} />}
                      {n.severity && (
                        <div className="mt-1">
                          <SeverityBadge severity={n.severity} />
                          <span className="ml-1 text-xs text-muted">worst finding</span>
                        </div>
                      )}
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </Card>
        </div>
      )}
    </>
  )
}
