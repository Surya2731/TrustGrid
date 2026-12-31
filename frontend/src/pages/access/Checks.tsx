import { useState } from 'react'
import { useVerifications } from '@/api/access'
import type { Verification } from '@/api/access'
import { useAuth } from '@/auth/AuthProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Table, Td, Th } from '@/components/ui/Table'
import { cn } from '@/lib/cn'
import { formatDateTime } from '@/lib/format'
import { useFilters, useOrganizationName, usePastTheEnd } from '../incidents/hooks'
import { PerformDialog, ResultDialog, StartDialog } from './CheckDialogs'
import { IN_VIEW, ListFrame, PAGE_SIZE } from './ListFrame'
import { isPast, leftText, useAskUntil, useNeedsOrganization, useNow, useOutcome } from './hooks'
import { CHANNEL, CHECK, CHECK_STATUSES, REQUEST, lookOf } from './text'

type Open = { kind: 'start' } | { kind: 'result' | 'perform'; item: Verification }

export function Checks() {
  const { can } = useAuth()
  const nameOf = useOrganizationName()
  const { pick, page, set } = useFilters()
  const status = pick('status', CHECK_STATUSES)
  const list = useVerifications({ page, page_size: PAGE_SIZE, status })
  const onPage = (p: number) => set({ page: p === 1 ? null : String(p) })
  const past = usePastTheEnd(
    page,
    PAGE_SIZE,
    list.isPlaceholderData ? undefined : list.data?.total,
    onPage,
  )
  const items = list.data?.items ?? []
  const waiting = items.filter((c) => c.status === 'pending')
  const now = useNow(waiting.map((c) => c.expires_at))
  useAskUntil(
    waiting.some((c) => isPast(c.expires_at, now)),
    () => void list.refetch(),
  )
  const needsOrganization = useNeedsOrganization()
  const mayRun = can('response.run')
  const { box, message: said, clear, finish, returnFocus } = useOutcome()
  const [open, setOpen] = useState<Open | null>(null)
  const show = (next: Open) => {
    clear()
    setOpen(next)
  }
  const dialog = {
    onClose: () => setOpen(null),
    onDone: (message: string) => {
      finish(message)
      setOpen(null)
    },
    returnFocus,
  }

  const next = (c: Verification, state: string) => {
    if (state === 'pending')
      return (
        <>
          <p className="mb-1.5 text-muted">Not verified, so nothing may be done yet.</p>
          {mayRun && (
            <Button
              aria-label={`Record the result for ${c.subject}`}
              onClick={() => show({ kind: 'result', item: c })}
            >
              Record the result
            </Button>
          )}
        </>
      )
    if (state === 'failed') return <p className="text-danger">Do not do what was asked.</p>
    if (state === 'expired')
      return <p className="text-muted">Start a new check if it is still needed.</p>
    if (state === 'used') return <p className="text-muted">Done once: {c.action ?? 'recorded'}</p>
    if (state !== 'verified') return null
    if (!c.action)
      return <p className="text-muted">Only a record: TRUSTGRID does nothing for it.</p>
    return (
      <>
        <p className="mb-1.5">{c.action}</p>
        {mayRun && (
          <Button
            aria-label={`Do it: ${c.action}`}
            onClick={() => show({ kind: 'perform', item: c })}
          >
            Do it
          </Button>
        )}
      </>
    )
  }

  return (
    <div ref={box} tabIndex={-1} className="focus:outline-none">
      <ListFrame
        query={list}
        past={past}
        page={page}
        onPage={onPage}
        loading="Loading checks"
        about="A request to reset a password or change a payment can come from someone else. Reach the person another way before doing it. What is done from here acts on simulated systems only."
        action={
          mayRun && (
            <Button variant="primary" onClick={() => show({ kind: 'start' })}>
              Start a check
            </Button>
          )
        }
        needsOrganization={mayRun && needsOrganization}
        message={said}
        statuses={CHECK_STATUSES.map((s) => ({ value: s, label: CHECK[s].label }))}
        status={status}
        onStatus={(s) => set({ status: s })}
        nothing="No checks yet"
        noMatch="No check with this status"
      >
        <Table label="Second-channel checks">
          <thead>
            <tr>
              <Th>What was asked</Th>
              {nameOf && <Th>Organization</Th>}
              <Th>Status</Th>
              <Th>The check</Th>
              <Th className={IN_VIEW}>What now</Th>
            </tr>
          </thead>
          <tbody>
            {items.map((c) => {
              const over = c.status === 'pending' && isPast(c.expires_at, now)
              const state = over ? 'expired' : c.status
              const look = lookOf(CHECK, state)
              return (
                <tr key={c.id}>
                  <Td className="min-w-44 wrap-anywhere">
                    <div className="font-medium">{REQUEST[c.request_type] ?? c.request_type}</div>
                    <div>{c.subject}</div>
                    <div className="text-xs text-muted">
                      Came by: {CHANNEL[c.requested_via] ?? c.requested_via}
                    </div>
                    {c.note && <div className="mt-1">{c.note}</div>}
                    <div className="text-xs text-muted">
                      {c.created_by} · {formatDateTime(c.created_at)}
                    </div>
                  </Td>
                  {nameOf && <Td className="wrap-anywhere">{nameOf(c.organization_id)}</Td>}
                  <Td className="min-w-36 wrap-anywhere">
                    <Badge tone={look.tone}>{look.label}</Badge>
                    {state === 'pending' && (
                      <div className="mt-1">
                        <div>{leftText(c.expires_at, now)}</div>
                        <div className="text-xs text-muted">
                          Ends {formatDateTime(c.expires_at)}
                        </div>
                      </div>
                    )}
                  </Td>
                  <Td className="min-w-44 wrap-anywhere">
                    {c.channel ? (
                      <>
                        <div>{CHANNEL[c.channel] ?? c.channel}</div>
                        {c.evidence && <div className="mt-1">{c.evidence}</div>}
                        <div className="text-xs text-muted">
                          {c.completed_by} · {formatDateTime(c.completed_at)}
                        </div>
                      </>
                    ) : (
                      <span className="text-muted">Not done</span>
                    )}
                  </Td>
                  <Td className={cn('min-w-36 wrap-anywhere bg-surface sm:min-w-44', IN_VIEW)}>
                    {next(c, state)}
                  </Td>
                </tr>
              )
            })}
          </tbody>
        </Table>
      </ListFrame>
      {open?.kind === 'start' && <StartDialog {...dialog} />}
      {open?.kind === 'result' && <ResultDialog item={open.item} {...dialog} />}
      {open?.kind === 'perform' && <PerformDialog item={open.item} {...dialog} />}
    </div>
  )
}
