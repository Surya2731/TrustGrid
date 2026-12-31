import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { api, messageOf } from '@/api/client'
import { useDatasets } from '@/api/queries'
import { useAuth } from '@/auth/AuthProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { PageHeader } from '@/components/ui/Card'
import { Dialog } from '@/components/ui/Dialog'
import { TextField } from '@/components/ui/Field'
import { EmptyState, ErrorState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'

type Kind = 'synthetic' | 'real'

export function DatasetsPage() {
  const { can } = useAuth()
  const queryClient = useQueryClient()
  const list = useDatasets()
  const [target, setTarget] = useState<{ kind: Kind; source: string | null } | null>(null)
  const [typed, setTyped] = useState('')
  const word = target?.source ?? 'synthetic'
  const purge = useMutation({
    mutationFn: (t: { kind: Kind; source: string | null }) =>
      api<unknown>('/datasets', {
        method: 'DELETE',
        query: { kind: t.kind, source: t.source ?? undefined, confirm: t.source ?? 'synthetic' },
      }),
    onSuccess: () => {
      setTarget(null)
      setTyped('')
      void queryClient.invalidateQueries()
    },
  })

  return (
    <>
      <PageHeader
        title="Datasets"
        description="What is stored, by kind. Synthetic data is the demo; real data is what you imported."
      />
      {list.isPending ? (
        <Skeleton rows={3} />
      ) : list.isError ? (
        <ErrorState error={list.error} onRetry={() => void list.refetch()} />
      ) : list.data.items.length === 0 ? (
        <EmptyState title="Nothing is stored">
          Import a file or load the demo to get started.
        </EmptyState>
      ) : (
        <Table label="Datasets">
          <thead>
            <tr>
              <Th>Kind</Th>
              <Th>Source</Th>
              <Th>Identities</Th>
              <Th>Imports</Th>
              <Th>Events</Th>
              <Th>
                <span className="sr-only">Actions</span>
              </Th>
            </tr>
          </thead>
          <tbody>
            {list.data.items.map((d) => (
              <tr key={`${d.kind}|${d.source ?? ''}`}>
                <Td>
                  <Badge tone={d.kind === 'synthetic' ? 'info' : 'accent'}>{d.kind}</Badge>
                </Td>
                <Td>{d.source ?? 'all sources'}</Td>
                <Td>{d.identities.toLocaleString()}</Td>
                <Td>{d.imports.toLocaleString()}</Td>
                <Td>{d.events.toLocaleString()}</Td>
                <Td>
                  {can('datasets.purge') && (
                    <Button
                      variant="danger"
                      onClick={() => setTarget({ kind: d.kind as Kind, source: d.source })}
                    >
                      Delete…
                    </Button>
                  )}
                </Td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}

      <Dialog
        open={target !== null}
        onOpenChange={(open) => {
          if (!open) {
            setTarget(null)
            setTyped('')
            purge.reset()
          }
        }}
        title="Delete this data?"
        description="This cannot be undone. The identities, imports and events of this dataset are removed."
      >
        <p className="mb-3 text-sm">
          Deleting <strong>{target?.kind}</strong> data
          {target?.source ? ` from ${target.source}` : ''}. Type <code>{word}</code> to confirm.
        </p>
        <TextField label="Confirmation" value={typed} onChange={(e) => setTyped(e.target.value)} />
        {purge.isError && (
          <p role="alert" className="mt-2 text-sm text-danger">
            {messageOf(purge.error)}
          </p>
        )}
        <div className="mt-4 flex justify-end gap-2">
          <Button onClick={() => setTarget(null)}>Cancel</Button>
          <Button
            variant="danger"
            disabled={typed !== word || purge.isPending}
            onClick={() => target && purge.mutate(target)}
          >
            Delete
          </Button>
        </div>
      </Dialog>
    </>
  )
}
