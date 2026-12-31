import { useState } from 'react'
import { useCollectorPacks, useCollectors, useSourceHealth } from '@/api/queries'
import type { Pack } from '@/api/types'
import { useAuth } from '@/auth/AuthProvider'
import { useOrganization } from '@/auth/OrganizationProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { PageHeader } from '@/components/ui/Card'
import { EmptyState, ErrorState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { Tabs } from '@/components/ui/Tabs'
import { timeAgo } from '@/lib/format'
import { CollectorDrawer } from './collectors/CollectorDrawer'
import { ConnectDialog } from './collectors/ConnectDialog'
import { STATUS, TRANSPORT, everyText } from './collectors/text'

const useOrganizationName = () => {
  const { isStaff, selectedId, organizations } = useOrganization()
  // Staff looking at every organization need to see whose each row is.
  return isStaff && !selectedId
    ? (id: string) => organizations.find((o) => o.id === id)?.name ?? ''
    : null
}

function CollectorList({ onOpen, onPacks }: { onOpen: (id: string) => void; onPacks: () => void }) {
  const list = useCollectors()
  const nameOf = useOrganizationName()
  if (list.isPending) return <Skeleton rows={6} label="Loading collectors" />
  if (list.isError) return <ErrorState error={list.error} onRetry={() => void list.refetch()} />
  if (list.data.items.length === 0)
    return (
      <EmptyState title="No collectors yet">
        <p>Pick a pack to start collecting logs.</p>
        <Button className="mt-3" onClick={onPacks}>
          See the packs
        </Button>
      </EmptyState>
    )
  return (
    <Table label="Collectors">
      <thead>
        <tr>
          <Th>Collector</Th>
          {nameOf && <Th>Organization</Th>}
          <Th>Health</Th>
          <Th>Logs arrive as</Th>
          <Th>Newest event</Th>
        </tr>
      </thead>
      <tbody>
        {[...list.data.items]
          .sort((a, b) => Number(b.health.needs_attention) - Number(a.health.needs_attention))
          .map((c) => (
            <tr key={c.id}>
              <Td>
                <button
                  type="button"
                  className="text-left font-medium text-accent underline-offset-2 hover:underline"
                  onClick={() => onOpen(c.id)}
                >
                  {c.name}
                </button>
                <div className="text-xs text-muted">{c.source_id}</div>
              </Td>
              {nameOf && <Td>{nameOf(c.organization_id)}</Td>}
              <Td>
                <Badge tone={STATUS[c.health.status].tone}>{STATUS[c.health.status].label}</Badge>
                <div className="mt-1 max-w-sm text-xs text-muted">{c.health.reason}</div>
              </Td>
              <Td>
                {TRANSPORT[c.transport]}
                <div className="text-xs text-muted">{everyText(c.interval_minutes)}</div>
              </Td>
              <Td>{timeAgo(c.last_event_at)}</Td>
            </tr>
          ))}
      </tbody>
    </Table>
  )
}

function PackGrid({ onConnect }: { onConnect: (pack: Pack) => void }) {
  const packs = useCollectorPacks()
  const { can } = useAuth()
  const { isStaff, selectedId, organizations } = useOrganization()
  const needsOrg = isStaff && !selectedId && organizations.length > 1
  if (packs.isPending) return <Skeleton rows={6} label="Loading packs" />
  if (packs.isError) return <ErrorState error={packs.error} onRetry={() => void packs.refetch()} />
  return (
    <>
      {can('collectors.manage') && needsOrg && (
        <p role="status" className="mb-3 rounded-md bg-info-soft px-3 py-2 text-sm text-info">
          Choose an organization at the top to connect a pack for it.
        </p>
      )}
      <ul className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">
        {packs.data.items.map((pack) => (
          <li
            key={pack.id}
            className="flex flex-col rounded-lg border border-border bg-surface p-4 text-sm"
          >
            <div className="flex items-start justify-between gap-2">
              <h2 className="font-semibold">{pack.name}</h2>
              {pack.collectors > 0 && <Badge tone="ok">{pack.collectors} connected</Badge>}
            </div>
            <p className="mt-1 text-muted">{pack.summary}</p>
            <ul className="mt-2 list-disc pl-5 text-xs">
              {pack.collects.map((what) => (
                <li key={what}>{what}</li>
              ))}
            </ul>
            <div className="mt-auto flex items-center justify-between gap-2 pt-3">
              <span className="text-xs text-muted">
                {pack.api ? 'Files or read-only API' : 'Files'} · v{pack.version}
              </span>
              {can('collectors.manage') && (
                <Button
                  aria-label={`Connect ${pack.name}`}
                  disabled={needsOrg}
                  onClick={() => onConnect(pack)}
                >
                  Connect
                </Button>
              )}
            </div>
          </li>
        ))}
      </ul>
    </>
  )
}

function SourceHealthTab({ onOpen }: { onOpen: (id: string) => void }) {
  const health = useSourceHealth()
  const nameOf = useOrganizationName()
  if (health.isPending) return <Skeleton rows={6} label="Loading source health" />
  if (health.isError)
    return <ErrorState error={health.error} onRetry={() => void health.refetch()} />
  return (
    <>
      <h2 className="mb-2 text-sm font-semibold">Kinds of log, last 30 days</h2>
      <ul className="mb-5 grid gap-2 sm:grid-cols-2 lg:grid-cols-3" aria-label="Coverage">
        {health.data.coverage.map((c) => (
          <li
            key={c.source_type}
            className="flex items-center justify-between gap-2 rounded-md border border-border bg-surface px-3 py-2 text-sm"
          >
            <span>{c.label}</span>
            <Badge tone={c.covered ? 'ok' : 'warn'}>
              {c.covered ? `${c.sources.length} sending` : 'blind spot'}
            </Badge>
          </li>
        ))}
      </ul>
      {health.data.items.length === 0 ? (
        <EmptyState title="No log sources yet" />
      ) : (
        <Table label="Log sources">
          <thead>
            <tr>
              <Th>Source</Th>
              {nameOf && <Th>Organization</Th>}
              <Th>Health</Th>
              <Th>Events</Th>
              <Th>Newest event</Th>
              <Th>Collector</Th>
            </tr>
          </thead>
          <tbody>
            {health.data.items.map((s) => (
              <tr key={`${s.organization_id} ${s.source_id}`}>
                <Td className="font-medium">{s.source_id}</Td>
                {nameOf && <Td>{nameOf(s.organization_id)}</Td>}
                <Td>
                  <Badge tone={STATUS[s.health.status].tone}>{STATUS[s.health.status].label}</Badge>
                  <div className="mt-1 max-w-sm text-xs text-muted">{s.health.reason}</div>
                </Td>
                <Td>{s.events.toLocaleString()}</Td>
                <Td>{timeAgo(s.last_event_at)}</Td>
                <Td>
                  {s.collector_id ? (
                    <button
                      type="button"
                      className="text-left text-accent underline-offset-2 hover:underline"
                      onClick={() => onOpen(s.collector_id!)}
                    >
                      {s.collector_name}
                    </button>
                  ) : (
                    <span className="text-muted">none: sent in directly</span>
                  )}
                </Td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
    </>
  )
}

export function CollectorsPage() {
  const [tab, setTab] = useState('collectors')
  const [open, setOpen] = useState<string | null>(null)
  const [connecting, setConnecting] = useState<Pack | null>(null)
  const collectors = useCollectors()
  const packs = useCollectorPacks()
  const health = useSourceHealth()
  return (
    <>
      <PageHeader
        title="Collectors"
        description="Packs that bring logs in by themselves, on a schedule, and tell you when a source goes quiet."
      />
      <Tabs
        label="Collectors"
        value={tab}
        onValueChange={setTab}
        tabs={[
          {
            value: 'collectors',
            label: 'Connected',
            count: collectors.data?.total,
            content: <CollectorList onOpen={setOpen} onPacks={() => setTab('packs')} />,
          },
          {
            value: 'packs',
            label: 'Packs',
            count: packs.data?.items.length,
            content: <PackGrid onConnect={setConnecting} />,
          },
          {
            value: 'health',
            label: 'Source health',
            count: health.data?.needs_attention,
            content: <SourceHealthTab onOpen={setOpen} />,
          },
        ]}
      />
      {connecting && (
        <ConnectDialog
          pack={connecting}
          outboundCalls={packs.data?.outbound_calls ?? false}
          onClose={() => setConnecting(null)}
          onConnected={(id) => {
            setConnecting(null)
            setTab('collectors')
            setOpen(id)
          }}
        />
      )}
      <CollectorDrawer key={open} id={open} onClose={() => setOpen(null)} />
    </>
  )
}
