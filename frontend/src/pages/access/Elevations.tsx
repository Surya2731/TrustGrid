import { useState } from 'react'
import { useElevations } from '@/api/access'
import type { Elevation, Move } from '@/api/access'
import { useAuth } from '@/auth/AuthProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Table, Td, Th } from '@/components/ui/Table'
import { cn } from '@/lib/cn'
import { formatDateTime } from '@/lib/format'
import { useFilters, useOrganizationName, usePastTheEnd } from '../incidents/hooks'
import { durationText } from '../incidents/text'
import { AskDialog } from './AskDialog'
import { DecideDialog } from './DecideDialog'
import { IN_VIEW, ListFrame, PAGE_SIZE } from './ListFrame'
import { isPast, leftText, useAskUntil, useNeedsOrganization, useNow, useOutcome } from './hooks'
import { ELEVATION, ELEVATION_STATUSES, lookOf, scopeText } from './text'

function Status({
  item: e,
  now,
  mayApprove,
}: {
  item: Elevation
  now: number
  mayApprove: boolean
}) {
  const over = e.status === 'active' && isPast(e.expires_at, now)
  // A request with a reason beside it waited too long: nobody can approve it any more.
  const waits = e.status === 'pending' && !e.decision_reason
  const look = lookOf(ELEVATION, over ? 'expired' : e.status)
  return (
    <>
      <Badge tone={look.tone}>{look.label}</Badge>
      {over && <div className="mt-1 text-warn">The role is being taken away.</div>}
      {e.status === 'active' && !over && e.expires_at && (
        <div className="mt-1">
          <div className="font-medium">{leftText(e.expires_at, now)}</div>
          <div className="text-xs text-muted">Ends {formatDateTime(e.expires_at)}</div>
        </div>
      )}
      {waits && mayApprove && !e.can_decide && (
        <div className="mt-1">
          Someone else must approve this: nobody approves their own request, or access for their own
          account.
        </div>
      )}
      {waits && !mayApprove && (
        <div className="mt-1 text-muted">Waits for someone who may approve.</div>
      )}
      {e.ended_at && (
        <div className="mt-1 text-xs text-muted">Ended {formatDateTime(e.ended_at)}</div>
      )}
      {e.decided_by && (
        <div className="mt-1 text-xs text-muted">
          Decided by {e.decided_by}
          {e.decided_at && ` · ${formatDateTime(e.decided_at)}`}
        </div>
      )}
      {e.decision_reason && <div className="mt-1">{e.decision_reason}</div>}
    </>
  )
}

export function Elevations() {
  const { can } = useAuth()
  const nameOf = useOrganizationName()
  const { pick, page, set } = useFilters()
  const status = pick('status', ELEVATION_STATUSES)
  const list = useElevations({ page, page_size: PAGE_SIZE, status })
  const onPage = (p: number) => set({ page: p === 1 ? null : String(p) })
  const past = usePastTheEnd(
    page,
    PAGE_SIZE,
    list.isPlaceholderData ? undefined : list.data?.total,
    onPage,
  )
  const items = list.data?.items ?? []
  const running = items.filter((e) => e.status === 'active')
  const now = useNow(running.map((e) => e.expires_at))
  // Only the server takes a role away. Once the time is up here, ask until it says so.
  useAskUntil(
    running.some((e) => isPast(e.expires_at, now)),
    () => void list.refetch(),
  )
  const needsOrganization = useNeedsOrganization()
  const mayApprove = can('response.approve')
  const { box, message: said, clear, finish, returnFocus } = useOutcome()
  const [asking, setAsking] = useState(false)
  const [deciding, setDeciding] = useState<{ item: Elevation; move: Move } | null>(null)
  const button = (item: Elevation, move: Move, label: string) => (
    <Button
      aria-label={`${label} ${item.role} for ${item.identity_name}`}
      onClick={() => {
        clear()
        setDeciding({ item, move })
      }}
    >
      {label}
    </Button>
  )

  return (
    <div ref={box} tabIndex={-1} className="focus:outline-none">
      <ListFrame
        query={list}
        past={past}
        page={page}
        onPage={onPage}
        loading="Loading requests"
        about="A privileged role for a limited time, instead of for good. TRUSTGRID keeps track of it and ends it. No real system is changed."
        action={
          can('response.run') && (
            <Button
              variant="primary"
              onClick={() => {
                clear()
                setAsking(true)
              }}
            >
              Ask for access
            </Button>
          )
        }
        needsOrganization={can('response.run') && needsOrganization}
        message={said}
        statuses={ELEVATION_STATUSES.map((s) => ({ value: s, label: ELEVATION[s].label }))}
        status={status}
        onStatus={(s) => set({ status: s })}
        nothing="No requests yet"
        noMatch="No request with this status"
      >
        <Table label="Temporary access">
          <thead>
            <tr>
              <Th>Who and what</Th>
              {nameOf && <Th>Organization</Th>}
              <Th>Why</Th>
              <Th>Status</Th>
              {mayApprove && <Th className={IN_VIEW}>Decide</Th>}
            </tr>
          </thead>
          <tbody>
            {items.map((e) => (
              <tr key={e.id}>
                <Td className="min-w-44 wrap-anywhere">
                  <div className="font-medium">{e.identity_name}</div>
                  {!e.identity_id && (
                    <div className="text-xs text-muted">No longer in the inventory</div>
                  )}
                  <div>
                    {e.role}, {scopeText(e.scope)}
                  </div>
                  <div className="text-xs text-muted">For {durationText(e.duration_minutes)}</div>
                </Td>
                {nameOf && <Td className="wrap-anywhere">{nameOf(e.organization_id)}</Td>}
                <Td className="min-w-48 wrap-anywhere">
                  <div>{e.reason}</div>
                  <div className="text-xs text-muted">
                    {e.requested_by} · {formatDateTime(e.requested_at)}
                  </div>
                </Td>
                <Td className="min-w-48 wrap-anywhere">
                  <Status item={e} now={now} mayApprove={mayApprove} />
                </Td>
                {mayApprove && (
                  <Td className={cn('min-w-28 bg-surface', IN_VIEW)}>
                    <div className="flex flex-col items-start gap-1.5">
                      {e.status === 'pending' && e.can_decide && (
                        <>
                          {button(e, 'approve', 'Approve')}
                          {button(e, 'reject', 'Reject')}
                        </>
                      )}
                      {e.status === 'active' && button(e, 'revoke', 'End')}
                    </div>
                  </Td>
                )}
              </tr>
            ))}
          </tbody>
        </Table>
      </ListFrame>
      {asking && (
        <AskDialog
          onClose={() => setAsking(false)}
          onAsked={(message) => {
            finish(message)
            setAsking(false)
          }}
          returnFocus={returnFocus}
        />
      )}
      {deciding && (
        <DecideDialog
          {...deciding}
          onClose={() => setDeciding(null)}
          onDone={(message) => {
            finish(message)
            setDeciding(null)
          }}
          returnFocus={returnFocus}
        />
      )}
    </div>
  )
}
