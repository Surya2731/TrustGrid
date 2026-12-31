import { useInfrastructure } from '@/api/exposure'
import type { InfraAsset, InfraAssetList } from '@/api/exposure'
import { ExportButton } from '@/components/ExportButton'
import { Badge, SeverityBadge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { SelectField } from '@/components/ui/Field'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { formatDate, pluralize, timeAgo } from '@/lib/format'
import { useFilters, useOrganizationName } from '../incidents/hooks'
import { Problem } from '../incidents/parts'
import { DeleteRecords } from './DeleteRecords'
import { NoDevices } from './NoDevices'
import { KIND, KINDS } from './text'

function LogStatus({ asset: a }: { asset: InfraAsset }) {
  if (!a.log_source_id) return <span className="text-warn">No log source linked</span>
  const stopped = a.findings.some((f) => f.code === 'logs_stopped')
  return (
    <>
      {!a.last_event_at ? (
        <span className="text-warn">Linked, but no log has arrived</span>
      ) : (
        <>
          {stopped && <div className="font-medium text-warn">Logs stopped</div>}
          <div>Last log {formatDate(a.last_event_at)}</div>
          <div className="text-xs text-muted">{timeAgo(a.last_event_at)}</div>
        </>
      )}
      <div className="text-xs text-muted">{a.log_source_id}</div>
    </>
  )
}

export function Infrastructure() {
  const result = useInfrastructure()
  if (result.isPending) return <Skeleton rows={6} label="Loading devices" />
  if (result.isError) return <Problem error={result.error} onRetry={() => void result.refetch()} />
  const count = result.data.items.length
  return (
    <>
      {count === 0 ? <NoDevices /> : <Devices list={result.data} />}
      <DeleteRecords
        path="/infrastructure"
        queries={['infrastructure', 'exposure-ranking']}
        button="Delete the device list…"
        what="device list"
        offered={count > 0}
        count={count}
        countText={(n) => pluralize(n, 'device')}
        warning="The devices leave this page and the order of what to fix first."
      />
    </>
  )
}

/** The whole list is one answer, so the filter works on it and the counts stay those of all. */
function Devices({ list }: { list: InfraAssetList }) {
  const { items, without_owner, without_logs } = list
  const nameOf = useOrganizationName()
  const { pick, set } = useFilters()
  const kind = pick('kind', KINDS)
  const rows = items.filter((a) => !kind || a.kind === kind)
  return (
    <>
      <form
        role="search"
        aria-label="Filter devices"
        className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4"
        onSubmit={(e) => e.preventDefault()}
      >
        <SelectField label="Kind" value={kind} onChange={(e) => set({ kind: e.target.value })}>
          <option value="">All kinds</option>
          {KINDS.map((k) => (
            <option key={k} value={k}>
              {KIND[k]} ({items.filter((a) => a.kind === k).length})
            </option>
          ))}
        </SelectField>
      </form>
      <ExportButton kind="infrastructure" filters={{ type: kind }} className="mb-4" />
      <p className="mb-3 text-sm">
        {pluralize(items.length, 'device')}: {without_owner.toLocaleString()} without an owner,{' '}
        {without_logs.toLocaleString()} without logs.
      </p>
      {rows.length === 0 ? (
        <EmptyState title="No device of this kind">
          <Button onClick={() => set({ kind: null })}>Show all kinds</Button>
        </EmptyState>
      ) : (
        <Table label="Infrastructure">
          <thead>
            <tr>
              <Th>Device</Th>
              {nameOf && <Th>Organization</Th>}
              <Th>Owner</Th>
              <Th>Logs</Th>
              <Th>Exposure</Th>
              <Th>Findings</Th>
            </tr>
          </thead>
          <tbody>
            {rows.map((a) => {
              const model = [a.vendor, a.product, a.version].filter(Boolean).join(' ')
              return (
                <tr key={a.id}>
                  <Td className="min-w-40 wrap-anywhere">
                    <span className="font-medium">{a.name}</span>
                    <div>{KIND[a.kind] ?? a.kind}</div>
                    <div className="text-xs text-muted">
                      {[model, a.address, a.environment].filter(Boolean).join(' · ')}
                    </div>
                  </Td>
                  {nameOf && <Td className="wrap-anywhere">{nameOf(a.organization_id)}</Td>}
                  <Td className="min-w-32 wrap-anywhere">
                    {a.owner ?? <span className="text-warn">No owner recorded</span>}
                  </Td>
                  <Td className="min-w-36 wrap-anywhere">
                    <LogStatus asset={a} />
                  </Td>
                  <Td className="min-w-44 wrap-anywhere">
                    {a.internet_facing ? (
                      <Badge tone="warn">Reachable from the internet</Badge>
                    ) : (
                      <span className="text-muted">Not reachable from the internet</span>
                    )}
                    {a.known_exploited.length > 0 && (
                      <div className="mt-1">Used in attacks: {a.known_exploited.join(', ')}</div>
                    )}
                    {a.controls.length > 0 && (
                      <div className="mt-1 text-xs text-muted">
                        Limited by {a.controls.map((c) => c.replace(/_/g, ' ')).join(', ')}
                      </div>
                    )}
                  </Td>
                  <Td className="min-w-52">
                    {a.findings.length === 0 ? (
                      <span className="text-muted">None</span>
                    ) : (
                      <ul className="space-y-1">
                        {a.findings.map((f, i) => (
                          <li key={i} className="wrap-anywhere">
                            <SeverityBadge severity={f.severity} /> {f.text}
                          </li>
                        ))}
                      </ul>
                    )}
                  </Td>
                </tr>
              )
            })}
          </tbody>
        </Table>
      )}
    </>
  )
}
