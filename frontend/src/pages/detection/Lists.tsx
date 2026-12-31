import { useId, useRef, useState } from 'react'
import { useReferenceLists, useRemoveEntry } from '@/api/detection'
import type { ReferenceEntry, ReferenceList } from '@/api/detection'
import { useAuth } from '@/auth/AuthProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { useOrganizationName } from '../incidents/hooks'
import { Problem, Refused, Time, ZoneNote } from '../incidents/parts'
import { AddEntry } from './AddEntry'
import { useNow, useTarget } from './hooks'
import { Notice, Values } from './parts'
import { ENTRY_STATE, VALUE_LABEL, entryState } from './text'

function Limits({ entry }: { entry: ReferenceEntry }) {
  if (!entry.starts_at && !entry.ends_at) return <span className="text-muted">No time limit</span>
  return (
    <>
      {entry.starts_at && (
        <div>
          From <Time value={entry.starts_at} />
        </div>
      )}
      {entry.ends_at ? (
        <div>
          Until <Time value={entry.ends_at} />
        </div>
      ) : (
        <div className="text-muted">No end</div>
      )}
    </>
  )
}

function RemoveDialog({
  entry,
  list,
  onClose,
  onRemoved,
  returnFocus,
}: {
  entry: ReferenceEntry
  list: ReferenceList
  onClose: () => void
  onRemoved: () => void
  returnFocus: () => HTMLElement | null
}) {
  const remove = useRemoveEntry(entry)
  const [open, setOpen] = useState(true)
  return (
    <Dialog
      open={open}
      onOpenChange={(isOpen) => !isOpen && onClose()}
      title={`Remove ${entry.value}?`}
      // The button that opened this goes away with the row.
      returnFocus={() => (remove.isSuccess ? returnFocus() : null)}
    >
      <div className="space-y-3 text-sm">
        <p className="wrap-anywhere">
          The rules stop using it as part of “{list.label}”. You can add it again later.
        </p>
        {remove.isError && <Refused error={remove.error} />}
        <div className="flex flex-wrap gap-2">
          <Button
            variant="danger"
            disabled={remove.isPending}
            onClick={() =>
              remove.mutate(undefined, {
                onSuccess: () => {
                  setOpen(false)
                  onRemoved()
                },
              })
            }
          >
            {remove.isPending ? 'Removing…' : 'Remove'}
          </Button>
          <Button onClick={onClose}>Cancel</Button>
        </div>
      </div>
    </Dialog>
  )
}

function List({ list, now }: { list: ReferenceList; now: number }) {
  const title = useId()
  const actions = useRef<HTMLDivElement>(null)
  const { can } = useAuth()
  const nameOf = useOrganizationName()
  const { needsOrganization } = useTarget()
  const [adding, setAdding] = useState(false)
  const [removing, setRemoving] = useState<ReferenceEntry | null>(null)
  const [done, setDone] = useState('')
  const manages = can('lists.manage')
  const toAddButton = () => actions.current?.querySelector('button') ?? null
  return (
    <section
      aria-labelledby={title}
      className="space-y-3 rounded-lg border border-border bg-surface p-4 text-sm"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h2 id={title} className="text-base font-semibold">
            {list.label}
          </h2>
          <p className="wrap-anywhere max-w-3xl text-muted">{list.description}</p>
        </div>
        <div ref={actions}>
          {manages && (
            <Button
              aria-label={`Add to ${list.label}`}
              disabled={needsOrganization}
              onClick={() => setAdding(true)}
            >
              Add
            </Button>
          )}
        </div>
      </div>
      <p role="status" className={done ? 'wrap-anywhere text-ok' : 'sr-only'}>
        {done}
      </p>

      <h3 className="font-semibold">Your own</h3>
      {list.entries.length === 0 ? (
        <p className="text-muted">Nothing of your own yet.</p>
      ) : (
        <Table label={`Your own: ${list.label}`}>
          <thead>
            <tr>
              <Th>{VALUE_LABEL[list.name]}</Th>
              {nameOf && <Th>Organization</Th>}
              <Th>State</Th>
              <Th>When</Th>
              <Th>Where</Th>
              <Th>Added</Th>
              {manages && (
                <Th>
                  <span className="sr-only">Remove</span>
                </Th>
              )}
            </tr>
          </thead>
          <tbody>
            {list.entries.map((e) => {
              const state = ENTRY_STATE[entryState(e, now)]
              return (
                <tr key={e.id}>
                  <Td>
                    <div className="wrap-anywhere font-medium">{e.value}</div>
                    {e.note && <div className="wrap-anywhere text-xs text-muted">{e.note}</div>}
                  </Td>
                  {nameOf && <Td>{nameOf(e.organization_id)}</Td>}
                  <Td>
                    <Badge tone={state.tone}>{state.label}</Badge>
                  </Td>
                  <Td>
                    <Limits entry={e} />
                  </Td>
                  <Td className="wrap-anywhere">
                    {e.scope ? (
                      `Only on ${e.scope}`
                    ) : (
                      <span className="text-muted">Everywhere</span>
                    )}
                  </Td>
                  <Td>
                    <Time value={e.created_at} />
                    <div className="wrap-anywhere text-xs text-muted">
                      {e.created_by ? `by ${e.created_by}` : e.synthetic && 'demo data'}
                    </div>
                  </Td>
                  {manages && (
                    <Td>
                      <Button
                        aria-label={`Remove ${e.value}`}
                        disabled={needsOrganization}
                        onClick={() => setRemoving(e)}
                      >
                        Remove
                      </Button>
                    </Td>
                  )}
                </tr>
              )
            })}
          </tbody>
        </Table>
      )}

      {list.built_in.length > 0 && (
        <details open={list.built_in.length <= 12}>
          <summary className="cursor-pointer font-semibold">
            Built in ({list.built_in.length})
          </summary>
          <p className="mb-1 mt-1 text-xs text-muted">
            These come with TRUSTGRID and cannot be removed.
          </p>
          <Values values={list.built_in} label="Built in" />
        </details>
      )}

      {adding && (
        <AddEntry
          list={list}
          onClose={() => setAdding(false)}
          onAdded={(entry) => setDone(`Added ${entry.value}.`)}
          returnFocus={toAddButton}
        />
      )}
      {removing && (
        <RemoveDialog
          key={removing.id}
          entry={removing}
          list={list}
          onClose={() => setRemoving(null)}
          onRemoved={() => setDone(`Removed ${removing.value}.`)}
          returnFocus={toAddButton}
        />
      )}
    </section>
  )
}

export function Lists() {
  const lists = useReferenceLists()
  const now = useNow()
  const { can } = useAuth()
  const { needsOrganization } = useTarget()
  if (lists.isPending) return <Skeleton rows={8} label="Loading lists" />
  if (lists.isError) return <Problem error={lists.error} onRetry={() => void lists.refetch()} />
  if (lists.data.items.length === 0) return <EmptyState title="No lists yet" />
  return (
    <>
      <p className="max-w-3xl text-sm text-muted">
        What the rules compare against: what you have approved, trust, or know to be leaked. An
        entry with a time limit counts only for events in that time.
      </p>
      <ZoneNote className="mb-3 mt-1" />
      {can('lists.manage') && needsOrganization && (
        <Notice>Choose an organization at the top to add to its lists or remove from them.</Notice>
      )}
      <div className="space-y-4">
        {lists.data.items.map((list) => (
          <List key={list.name} list={list} now={now} />
        ))}
      </div>
    </>
  )
}
