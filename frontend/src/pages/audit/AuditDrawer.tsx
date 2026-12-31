import type { ReactNode } from 'react'
import type { AuditEntry } from '@/api/audit'
import { Button } from '@/components/ui/Button'
import { Dialog } from '@/components/ui/Dialog'
import { Table, Td, Th } from '@/components/ui/Table'
import { Time, ZoneNote } from '../incidents/parts'
import { stateRows } from '../response/text'
import { actorText, lineOf, nameText, targetText } from './text'

function Fact({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-xs text-muted">{name}</dt>
      <dd className="wrap-anywhere">{children}</dd>
    </div>
  )
}

/** The values of an entry come from outside too (a name, a file name): text, and nothing else. */
export function AuditDrawer({
  entry,
  organization,
  onFilter,
  onClose,
  returnFocus,
}: {
  entry: AuditEntry
  organization: string
  onFilter: (changes: Record<string, string>) => void
  onClose: () => void
  returnFocus: () => HTMLElement | null
}) {
  const rows = stateRows(entry.before, entry.after)
  const { actor, target_type: type, target_id: id } = entry
  const by = actor.email ?? actor.id
  return (
    <Dialog
      side
      open
      onOpenChange={(open) => !open && onClose()}
      title={lineOf(entry)}
      description={`Entry ${entry.seq} of the audit log`}
      returnFocus={returnFocus}
    >
      <dl className="grid gap-3 text-sm sm:grid-cols-2">
        <Fact name="When">
          <Time value={entry.occurred_at} />
          <div className="text-xs text-muted">
            {new Date(entry.occurred_at).toISOString()} (UTC)
          </div>
        </Fact>
        <Fact name="Who">
          {actorText(actor)}
          {actor.email && <div className="text-xs text-muted">as {actor.role}</div>}
        </Fact>
        <Fact name="Organization">{organization}</Fact>
        <Fact name="Name of the action">
          <code className="text-xs">{entry.action}</code>
        </Fact>
        {type && (
          <Fact name="Done to">
            {targetText(type)}
            {id && <div className="text-xs text-muted">{id}</div>}
          </Fact>
        )}
        {entry.request_id && (
          <Fact name="Request, as in the server’s own log">
            <code className="text-xs">{entry.request_id}</code>
          </Fact>
        )}
      </dl>
      <ZoneNote className="mt-3" />

      <h3 className="mb-2 mt-5 text-sm font-semibold">Before and after</h3>
      {rows.length === 0 ? (
        <p className="text-sm text-muted">No values were written down for this action.</p>
      ) : (
        <Table label="Values before and after">
          <thead>
            <tr>
              <Th>Value</Th>
              <Th>Before</Th>
              <Th>After</Th>
              <Th>
                <span className="sr-only">Changed</span>
              </Th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row) => (
              <tr key={row.name}>
                <Td className="wrap-anywhere">{nameText(row.name)}</Td>
                <Td className="min-w-24 wrap-anywhere">{row.before}</Td>
                <Td className="min-w-24 wrap-anywhere">{row.after}</Td>
                <Td className="text-xs text-muted">
                  {row.changed && row.before !== '—' && row.after !== '—' && 'changed'}
                </Td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}

      {(by || (type && id)) && (
        <div className="mt-5 flex flex-wrap gap-2">
          {type && id && (
            <Button onClick={() => onFilter({ type, target: id })}>
              All entries about this {targetText(type)}
            </Button>
          )}
          {by && (
            <Button className="wrap-anywhere" onClick={() => onFilter({ who: by })}>
              All entries by {actorText(actor)}
            </Button>
          )}
        </div>
      )}
    </Dialog>
  )
}
