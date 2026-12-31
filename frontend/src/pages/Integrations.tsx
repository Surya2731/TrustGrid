import { useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { useIntegrations, useIntegrationSummary } from '@/api/queries'
import { ExportButton } from '@/components/ExportButton'
import { Badge, SeverityBadge } from '@/components/ui/Badge'
import { PageHeader } from '@/components/ui/Card'
import { SelectField, TextField } from '@/components/ui/Field'
import { Pagination } from '@/components/ui/Pagination'
import { EmptyState, ErrorState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { timeAgo } from '@/lib/format'
import { useDebounced } from '@/lib/useDebounced'
import { IntegrationDrawer } from './integrations/IntegrationDrawer'
import { lastUsedText } from './integrations/text'

const PAGE_SIZE = 25
const KINDS = ['oauth_app', 'api_key', 'service_principal', 'connector', 'webhook', 'other']

function Stat({ label, value, note }: { label: string; value: string; note?: string }) {
  return (
    <div className="rounded-lg border border-border bg-surface px-4 py-3">
      <dt className="text-xs font-semibold uppercase tracking-wide text-muted">{label}</dt>
      <dd className="mt-1 text-2xl font-semibold">{value}</dd>
      {note && <dd className="text-xs text-muted">{note}</dd>}
    </div>
  )
}

export function IntegrationsPage() {
  const [params, setParams] = useSearchParams()
  const page = Math.max(1, Number(params.get('page') ?? 1) || 1)
  const [typed, setTyped] = useState(params.get('search') ?? '')
  const search = useDebounced(typed)
  const risk = params.get('risk') ?? ''
  const kind = params.get('kind') ?? ''
  const source = params.get('source') ?? ''
  const flagged = params.get('flagged') ?? ''
  const [selected, setSelected] = useState<string | null>(null)

  const set = (changes: Record<string, string | null>) => {
    const next = new URLSearchParams(params)
    for (const [key, value] of Object.entries(changes)) {
      if (value) next.set(key, value)
      else next.delete(key)
    }
    if (!('page' in changes)) next.delete('page')
    setParams(next, { replace: true })
  }

  const summary = useIntegrationSummary()
  const q = search.trim() || undefined
  const result = useIntegrations({
    page,
    page_size: PAGE_SIZE,
    search: q,
    risk: risk || undefined,
    kind: kind || undefined,
    source: source || undefined,
    flagged: flagged || undefined,
  })
  const rows = result.data?.items ?? []
  const s = summary.data

  return (
    <>
      <PageHeader
        title="Integrations"
        description="Every app, OAuth grant and API key that has been given access, with what its scopes allow. A scope we do not recognise is shown as unknown, never as low."
        actions={
          <ExportButton
            kind="integrations"
            filters={{
              q,
              source,
              type: kind,
              severity: risk,
              status: flagged && (flagged === 'true' ? 'flagged' : 'not_flagged'),
            }}
          />
        }
      />
      {s && (
        <dl className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Stat
            label="Integrations"
            value={s.total.toLocaleString()}
            note={`${s.vendors.toLocaleString()} vendors`}
          />
          <Stat
            label="High-risk scopes"
            value={((s.by_risk.critical ?? 0) + (s.by_risk.high ?? 0)).toLocaleString()}
            note={`${(s.by_risk.critical ?? 0).toLocaleString()} critical`}
          />
          <Stat
            label="No owner recorded"
            value={(s.total - s.owner_recorded).toLocaleString()}
            note="Nobody is known to answer for them"
          />
          <Stat
            label="Scopes not recognised"
            value={s.scopes_unrecognised.toLocaleString()}
            note={`of ${s.scopes_total.toLocaleString()} scopes: risk unknown`}
          />
          <Stat
            label="With findings"
            value={s.flagged.toLocaleString()}
            note={`${s.findings_by_rule['integration.owner_departed'] ?? 0} owners have left`}
          />
          <Stat
            label="Dormant"
            value={(s.findings_by_rule['integration.dormant'] ?? 0).toLocaleString()}
            note="Unused for too long, or never used"
          />
          <Stat
            label="More access than used"
            value={(s.findings_by_rule['integration.over_scoped'] ?? 0).toLocaleString()}
            note="Write access granted, only reading seen"
          />
        </dl>
      )}
      {s && !s.roster_loaded && (
        <p role="status" className="mb-4 rounded-md bg-surface-2 p-3 text-sm">
          No HR roster is loaded, so owners who have left cannot be found. That is not the same as
          none having left.{' '}
          <Link to="/import" className="font-medium text-accent underline">
            Import the roster
          </Link>
        </p>
      )}

      <form
        role="search"
        aria-label="Filter integrations"
        className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-5"
        onSubmit={(e) => e.preventDefault()}
      >
        <TextField
          label="Search"
          type="search"
          maxLength={100}
          placeholder="App or vendor"
          value={typed}
          onChange={(e) => {
            setTyped(e.target.value)
            if (page !== 1) set({ page: null })
          }}
        />
        <SelectField label="Risk" value={risk} onChange={(e) => set({ risk: e.target.value })}>
          <option value="">All risks</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="unknown">Unknown</option>
        </SelectField>
        <SelectField label="Kind" value={kind} onChange={(e) => set({ kind: e.target.value })}>
          <option value="">All kinds</option>
          {KINDS.map((k) => (
            <option key={k} value={k}>
              {k.replace('_', ' ')}
            </option>
          ))}
        </SelectField>
        <TextField
          label="Source"
          maxLength={64}
          placeholder="e.g. entra"
          value={source}
          onChange={(e) => set({ source: e.target.value })}
        />
        <SelectField
          label="Findings"
          value={flagged}
          onChange={(e) => set({ flagged: e.target.value })}
        >
          <option value="">All integrations</option>
          <option value="true">With findings</option>
          <option value="false">Without findings</option>
        </SelectField>
      </form>

      {result.isPending ? (
        <Skeleton rows={8} label="Loading integrations" />
      ) : result.isError ? (
        <ErrorState error={result.error} onRetry={() => void result.refetch()} />
      ) : rows.length === 0 ? (
        <EmptyState title="No integrations match">
          {s && s.total === 0 ? (
            <>
              No integrations have been imported.{' '}
              <Link to="/import" className="font-medium text-accent underline">
                Import integrations
              </Link>
            </>
          ) : (
            'Change the filters.'
          )}
        </EmptyState>
      ) : (
        <>
          <Table label="Integrations">
            <thead>
              <tr>
                <Th>App</Th>
                <Th>Kind</Th>
                <Th>Owner</Th>
                <Th>Last used</Th>
                <Th>Scope risk</Th>
                <Th>Findings</Th>
              </tr>
            </thead>
            <tbody>
              {rows.map((item) => (
                <tr key={item.id} className="hover:bg-surface-2">
                  <Td>
                    <button
                      type="button"
                      className="text-left font-medium text-accent hover:underline"
                      aria-label={`Open ${item.name}`}
                      onClick={() => setSelected(item.id)}
                    >
                      {item.name}
                    </button>
                    <div className="text-xs text-muted">
                      {item.vendor} · {item.source}{' '}
                      {!item.enabled && <Badge tone="neutral">disabled</Badge>}
                    </div>
                  </Td>
                  <Td>{item.kind.replace('_', ' ')}</Td>
                  <Td>{item.owner ?? <span className="text-muted">No owner recorded</span>}</Td>
                  <Td>
                    {lastUsedText(item)}
                    {item.last_used && (
                      <div className="text-xs text-muted">{timeAgo(item.last_used)}</div>
                    )}
                  </Td>
                  <Td>
                    <SeverityBadge severity={item.risk} />
                    <div className="text-xs text-muted">
                      {item.scope_count} scope{item.scope_count === 1 ? '' : 's'}
                      {item.unrecognised_scopes > 0 &&
                        `, ${item.unrecognised_scopes} not recognised`}
                    </div>
                  </Td>
                  <Td>
                    {item.worst_severity ? (
                      <>
                        <SeverityBadge severity={item.worst_severity} />
                        <div className="text-xs text-muted">
                          {item.finding_count} finding{item.finding_count === 1 ? '' : 's'}
                        </div>
                      </>
                    ) : (
                      <span className="text-muted">None</span>
                    )}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
          <Pagination
            page={page}
            pageSize={PAGE_SIZE}
            total={result.data?.total ?? 0}
            onPage={(p) => set({ page: p === 1 ? null : String(p) })}
          />
        </>
      )}
      <IntegrationDrawer id={selected} onClose={() => setSelected(null)} />
    </>
  )
}
