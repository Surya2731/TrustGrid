import { useRef, useState } from 'react'
import { useApprovals, useRemoteTools, useUndoApproval } from '@/api/exposure'
import type { ReferenceEntry, RemoteTool } from '@/api/exposure'
import { useAuth } from '@/auth/AuthProvider'
import { useOrganization } from '@/auth/OrganizationProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { SelectField } from '@/components/ui/Field'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { formatDate, pluralize } from '@/lib/format'
import { useFilters, useOrganizationName } from '../incidents/hooks'
import { Problem, Refused } from '../incidents/parts'
import { ApproveDialog } from './ApproveDialog'

const DAYS = ['7', '30', '90'] as const
const STATUSES = ['unapproved', 'approved'] as const
const NO_LOGS =
  'There is no endpoint log from this period, so whether such a tool is in use is not known.'
const TRUNCATED = 'There were too many events: older events were not looked at.'

/** The approvals that cover this row now, and that a person can take back. The list keeps values
 *  in lower case; `*` at the end matches any ending. */
const covering = (entries: ReferenceEntry[], tool: RemoteTool, now = Date.now()) => {
  const key = tool.key.toLowerCase()
  return entries.filter((e) => {
    const value = e.value.toLowerCase()
    return (
      e.organization_id === tool.organization_id &&
      (value.endsWith('*') ? key.startsWith(value.slice(0, -1)) : key === value) &&
      (e.scope === null || e.scope.toLowerCase() === tool.host.toLowerCase()) &&
      !(e.starts_at && Date.parse(e.starts_at) > now) &&
      !(e.ends_at && Date.parse(e.ends_at) <= now)
    )
  })
}

export function RemoteTools() {
  const { can } = useAuth()
  const { isStaff, selectedId, organizations } = useOrganization()
  const nameOf = useOrganizationName()
  const { pick, set } = useFilters()
  const days = pick('days', DAYS) || '30'
  const status = pick('status', STATUSES)
  const tools = useRemoteTools(Number(days))
  const manages = can('lists.manage')
  // A list belongs to one organization, so the server takes no change without one.
  const needsOrganization = manages && isStaff && !selectedId && organizations.length > 1
  const mayApprove = manages && !needsOrganization
  const approvals = useApprovals(mayApprove)
  const undo = useUndoApproval()
  const [approving, setApproving] = useState<RemoteTool | null>(null)
  const [done, setDone] = useState('')
  const box = useRef<HTMLDivElement>(null)
  const approved = useRef(false)
  // The button that was used is gone once its row has changed: focus goes to the list.
  const finish = (message: string) => {
    setDone(message)
    box.current?.focus()
  }

  const all = tools.data?.items ?? []
  const rows = all.filter((t) => !status || t.status === status)
  return (
    <div ref={box} tabIndex={-1} className="focus:outline-none">
      <form
        role="search"
        aria-label="Filter tools"
        className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4"
        onSubmit={(e) => e.preventDefault()}
      >
        <SelectField
          label="Seen in the last"
          value={days}
          onChange={(e) => set({ days: e.target.value === '30' ? null : e.target.value })}
        >
          {DAYS.map((d) => (
            <option key={d} value={d}>
              {d} days
            </option>
          ))}
        </SelectField>
        <SelectField
          label="Status"
          value={status}
          onChange={(e) => set({ status: e.target.value })}
        >
          <option value="">All</option>
          <option value="unapproved">Not approved</option>
          <option value="approved">Approved</option>
        </SelectField>
      </form>
      <p className="mb-4 max-w-prose text-sm text-muted">
        Tools are recognised by the name of the product or its program. A program that was renamed
        is missed, and a name alone is a strong hint, not proof.
      </p>
      {done && (
        <p
          role="status"
          className="mb-4 rounded-md bg-info-soft px-3 py-2 text-sm text-info wrap-anywhere"
        >
          {done}
        </p>
      )}
      {undo.isError && (
        <div className="mb-4">
          <Refused error={undo.error} />
        </div>
      )}
      {tools.isPending ? (
        <Skeleton rows={6} label="Loading tools" />
      ) : tools.isError ? (
        <Problem error={tools.error} onRetry={() => void tools.refetch()} />
      ) : all.length === 0 ? (
        tools.data.hosts_seen === 0 ? (
          <EmptyState title="There was nothing to look at">{NO_LOGS}</EmptyState>
        ) : tools.data.truncated ? (
          <EmptyState title="Nothing found, but not everything was looked at">
            {TRUNCATED}
          </EmptyState>
        ) : (
          <EmptyState title="No remote access tool was seen">
            {pluralize(tools.data.hosts_seen, 'host')} sent logs in the last {days} days. A host
            that sends none is not covered.
          </EmptyState>
        )
      ) : (
        <>
          <p className="mb-3 text-sm">
            <span className="font-medium">
              {tools.data.unapproved.toLocaleString()} not approved
            </span>
            , {tools.data.approved.toLocaleString()} approved.{' '}
            <span className="text-muted">
              {tools.data.hosts_seen === 0
                ? NO_LOGS
                : `${pluralize(tools.data.hosts_seen, 'host')} sent logs; a host that sends none is not covered.`}
            </span>
          </p>
          {tools.data.truncated && (
            <p className="mb-3 rounded-md bg-warn-soft px-3 py-2 text-sm text-warn">{TRUNCATED}</p>
          )}
          {needsOrganization && (
            <p className="mb-3 rounded-md bg-warn-soft px-3 py-2 text-sm text-warn">
              Choose an organization at the top to approve a tool or undo an approval.
            </p>
          )}
          {rows.length === 0 ? (
            <EmptyState title="No tool with this status">
              <Button onClick={() => set({ status: null })}>Show all tools</Button>
            </EmptyState>
          ) : (
            <Table label="Remote access tools">
              <thead>
                <tr>
                  <Th>Tool</Th>
                  <Th>Status</Th>
                  <Th>Host</Th>
                  {nameOf && <Th>Organization</Th>}
                  <Th>Accounts</Th>
                  <Th>Installed and used</Th>
                  {mayApprove && <Th>Decide</Th>}
                </tr>
              </thead>
              <tbody>
                {rows.map((t) => (
                  <tr key={`${t.organization_id} ${t.host} ${t.tool}`}>
                    <Td className="min-w-32 wrap-anywhere">
                      <span className="font-medium">{t.tool}</span>
                      <div className="text-xs text-muted">{t.vendor}</div>
                    </Td>
                    <Td className="min-w-44 wrap-anywhere">
                      <Badge tone={t.status === 'approved' ? 'ok' : 'danger'}>
                        {t.status === 'approved' ? 'Approved' : 'Not approved'}
                      </Badge>
                      <div className="mt-1">{t.reason}</div>
                    </Td>
                    <Td className="min-w-28 wrap-anywhere">{t.host}</Td>
                    {nameOf && <Td className="wrap-anywhere">{nameOf(t.organization_id)}</Td>}
                    <Td className="min-w-40 wrap-anywhere">
                      {t.accounts.length === 0 ? (
                        <span className="text-muted">No account recorded</span>
                      ) : (
                        <ul>
                          {t.accounts.map((account) => (
                            <li key={account}>{account}</li>
                          ))}
                        </ul>
                      )}
                    </Td>
                    <Td className="min-w-40">
                      {t.installed_at ? (
                        <div>Installed {formatDate(t.installed_at)}</div>
                      ) : (
                        <>
                          <div>Install not seen</div>
                          <div>First seen {formatDate(t.first_seen)}</div>
                        </>
                      )}
                      <div className="text-xs text-muted">
                        Last seen {formatDate(t.last_seen)} · {pluralize(t.events, 'event')}
                      </div>
                    </Td>
                    {mayApprove && (
                      <Td className="min-w-32">
                        {t.status === 'approved' ? (
                          <div className="flex flex-col items-start gap-1">
                            {covering(approvals, t).map((e) => {
                              const where = e.scope === null ? 'on every host' : `on ${t.host} only`
                              const wider = e.value.toLowerCase() !== t.key.toLowerCase()
                              return (
                                <Button
                                  key={e.id}
                                  aria-label={`Undo the approval of ${t.tool} ${where}${wider ? ` (approved as ${e.value})` : ''}`}
                                  disabled={undo.isPending}
                                  onClick={() => {
                                    setDone('')
                                    undo.mutate(e, {
                                      onSuccess: () =>
                                        finish(
                                          `The approval of ${wider ? e.value : t.tool} ${where} was taken back.`,
                                        ),
                                    })
                                  }}
                                >
                                  Undo{wider && ` ${e.value}`}
                                  {e.scope === null && ' on every host'}
                                </Button>
                              )
                            })}
                          </div>
                        ) : (
                          <Button
                            aria-label={`Approve ${t.tool} on ${t.host}`}
                            onClick={() => {
                              setDone('')
                              undo.reset()
                              setApproving(t)
                            }}
                          >
                            Approve
                          </Button>
                        )}
                      </Td>
                    )}
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </>
      )}
      {approving && (
        <ApproveDialog
          tool={approving}
          onClose={() => setApproving(null)}
          returnFocus={() => {
            const back = approved.current ? box.current : null
            approved.current = false
            return back
          }}
          onApproved={(message) => {
            approved.current = true
            setApproving(null)
            finish(message)
          }}
        />
      )}
    </div>
  )
}
