import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useRef, useState } from 'react'
import { api, messageOf } from '@/api/client'
import { useCollector } from '@/api/queries'
import type { CollectorDetail, CollectorRun } from '@/api/types'
import { useAuth } from '@/auth/AuthProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { SelectField, TextField } from '@/components/ui/Field'
import { ErrorState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { formatDateTime, pluralize } from '@/lib/format'
import { INTERVALS, RUN, STATUS, TRANSPORT, everyText } from './text'

const resultOf = (run: CollectorRun): string =>
  run.error && run.received === 0
    ? run.error
    : [
        pluralize(run.accepted, 'new event'),
        run.duplicates > 0 && `${run.duplicates} already here`,
        run.quarantined > 0 && `${run.quarantined} refused`,
        run.error,
      ]
        .filter(Boolean)
        .join(', ')

function Controls({ collector, onRemoved }: { collector: CollectorDetail; onRemoved: () => void }) {
  const { can } = useAuth()
  const queryClient = useQueryClient()
  const file = useRef<HTMLInputElement>(null)
  const [removing, setRemoving] = useState(false)
  const [credential, setCredential] = useState('')
  const url = `/collectors/${collector.id}`
  const organization = collector.organization_id
  const refresh = () => {
    for (const key of ['collector', 'collectors', 'collector-packs', 'source-health'])
      void queryClient.invalidateQueries({ queryKey: [key] })
  }
  const run = useMutation({
    mutationFn: (picked: File | null) =>
      picked
        ? api<CollectorRun>(`${url}/files`, {
            method: 'POST',
            query: { filename: picked.name },
            body: picked,
            contentType: 'application/octet-stream',
            organization,
          })
        : api<CollectorRun>(`${url}/run`, { method: 'POST', organization }),
    onSettled: refresh,
  })
  const change = useMutation({
    mutationFn: (json: Record<string, unknown>) =>
      api<CollectorDetail>(url, { method: 'PATCH', json, organization }),
    onSettled: () => {
      setCredential('')
      refresh()
    },
  })
  const remove = useMutation({
    mutationFn: () => api<void>(url, { method: 'DELETE', organization }),
    onSuccess: () => {
      onRemoved()
      refresh()
    },
  })
  const busy = run.isPending || change.isPending || remove.isPending
  const failed = [run, change, remove].find((m) => m.isError)
  const manage = can('collectors.manage')
  if (!can('events.write') && !manage) return null
  return (
    <section aria-label="Actions" className="space-y-3">
      <div className="flex flex-wrap gap-2">
        {can('events.write') && (
          <Button variant="primary" disabled={busy} onClick={() => run.mutate(null)}>
            {run.isPending ? 'Running…' : 'Run now'}
          </Button>
        )}
        {can('events.write') && collector.transport === 'folder' && (
          <>
            <Button disabled={busy} onClick={() => file.current?.click()}>
              Upload a log file
            </Button>
            <input
              ref={file}
              type="file"
              className="hidden"
              aria-label="Log file"
              onChange={(e) => {
                const picked = e.target.files?.[0]
                e.target.value = ''
                if (picked) run.mutate(picked)
              }}
            />
          </>
        )}
        {manage && (
          <>
            <Button disabled={busy} onClick={() => change.mutate({ enabled: !collector.enabled })}>
              {collector.enabled ? 'Pause' : 'Resume'}
            </Button>
            <Button disabled={busy} onClick={() => setRemoving(true)}>
              Remove
            </Button>
          </>
        )}
      </div>
      {run.data && (
        <p role="status" className="rounded-md bg-info-soft px-3 py-2 text-sm text-info">
          {RUN[run.data.status]?.label}: {resultOf(run.data)}
        </p>
      )}
      {failed && (
        <p role="alert" className="rounded-md bg-danger-soft px-3 py-2 text-sm text-danger">
          {messageOf(failed.error)}
        </p>
      )}
      {removing && (
        <div className="rounded-md border border-danger/40 p-3 text-sm">
          <p>
            Its schedule, run history, credential and any files it still holds are deleted. The
            events it collected stay.
          </p>
          <div className="mt-2 flex gap-2">
            <Button variant="danger" disabled={busy} onClick={() => remove.mutate()}>
              Remove this collector
            </Button>
            <Button onClick={() => setRemoving(false)}>Keep it</Button>
          </div>
        </div>
      )}
      {manage && (
        <SelectField
          label="Check for new logs"
          value={collector.interval_minutes}
          disabled={busy}
          onChange={(e) => change.mutate({ interval_minutes: Number(e.target.value) })}
        >
          {[...new Set([...INTERVALS, collector.interval_minutes])]
            .sort((a, b) => a - b)
            .map((minutes) => (
              <option key={minutes} value={minutes}>
                {everyText(minutes)}
              </option>
            ))}
        </SelectField>
      )}
      {manage && collector.transport === 'api' && (
        <form
          className="flex items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault()
            change.mutate({ credential })
          }}
        >
          <TextField
            className="flex-1"
            label="Replace the credential"
            type="password"
            autoComplete="off"
            value={credential}
            onChange={(e) => setCredential(e.target.value)}
          />
          <Button type="submit" disabled={busy || !credential}>
            Replace
          </Button>
        </form>
      )}
    </section>
  )
}

export function CollectorDrawer({ id, onClose }: { id: string | null; onClose: () => void }) {
  const detail = useCollector(id)
  const c = detail.data
  return (
    <Dialog
      side
      open={id !== null}
      onOpenChange={(open) => !open && onClose()}
      title={c?.name ?? 'Collector'}
      description={c ? `${c.pack_name} · ${c.source_id}` : undefined}
    >
      {detail.isPending ? (
        <Skeleton rows={6} label="Loading collector" />
      ) : detail.isError ? (
        <ErrorState error={detail.error} onRetry={() => void detail.refetch()} />
      ) : (
        <div className="space-y-5">
          <div className="space-y-1">
            <Badge tone={STATUS[detail.data.health.status].tone}>
              {STATUS[detail.data.health.status].label}
            </Badge>
            <p className="text-sm">{detail.data.health.reason}</p>
          </div>
          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
            <dt className="text-muted">Logs arrive as</dt>
            <dd>{TRANSPORT[detail.data.transport]}</dd>
            {Object.entries(detail.data.settings).map(([key, value]) => (
              <div key={key} className="contents">
                <dt className="text-muted">{key.replaceAll('_', ' ')}</dt>
                <dd className="break-all">{value}</dd>
              </div>
            ))}
            <dt className="text-muted">Newest event</dt>
            <dd>{formatDateTime(detail.data.last_event_at)}</dd>
            <dt className="text-muted">Last run</dt>
            <dd>{formatDateTime(detail.data.last_run_at)}</dd>
            <dt className="text-muted">Next run</dt>
            <dd>{detail.data.enabled ? formatDateTime(detail.data.next_run_at) : 'Paused'}</dd>
            {detail.data.transport === 'folder' && (
              <>
                <dt className="text-muted">Files waiting</dt>
                <dd>{detail.data.files_waiting}</dd>
                <dt className="text-muted">Files that could not be read</dt>
                <dd>{detail.data.files_failed}</dd>
              </>
            )}
          </dl>
          {detail.data.transport === 'folder' && (
            <p className="text-sm text-muted">
              A log shipper can drop files on the server in{' '}
              <code className="break-all text-xs">collect/{detail.data.id}/inbox</code>, inside the
              data folder.
            </p>
          )}
          <Controls collector={detail.data} onRemoved={onClose} />
          <section aria-label="Run history">
            <h3 className="mb-2 text-sm font-semibold">Latest runs</h3>
            {detail.data.runs.length === 0 ? (
              <p className="text-sm text-muted">It has not run yet.</p>
            ) : (
              <Table compact label="Latest runs">
                <thead>
                  <tr>
                    <Th>Started</Th>
                    <Th>Why</Th>
                    <Th>Result</Th>
                    <Th>Events</Th>
                  </tr>
                </thead>
                <tbody>
                  {detail.data.runs.map((run) => (
                    <tr key={run.id}>
                      <Td>{formatDateTime(run.started_at)}</Td>
                      <Td>{run.trigger}</Td>
                      <Td>
                        <Badge tone={RUN[run.status]?.tone}>{RUN[run.status]?.label}</Badge>
                      </Td>
                      <Td>{resultOf(run)}</Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </section>
        </div>
      )}
    </Dialog>
  )
}
