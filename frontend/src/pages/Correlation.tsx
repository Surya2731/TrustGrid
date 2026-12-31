import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { api, messageOf } from '@/api/client'
import { useCorrelatedPeople, useCorrelationCandidates, useCorrelationSummary } from '@/api/queries'
import type { CorrelatedPerson } from '@/api/types'
import { useAuth } from '@/auth/AuthProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { PageHeader } from '@/components/ui/Card'
import { TextField } from '@/components/ui/Field'
import { Pagination } from '@/components/ui/Pagination'
import { EmptyState, ErrorState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { Tabs } from '@/components/ui/Tabs'
import { useDebounced } from '@/lib/useDebounced'
import { METHOD_WORDS, percent } from './correlation/text'

const PAGE_SIZE = 25

function Stat({ label, value, note }: { label: string; value: string; note?: string }) {
  return (
    <div className="rounded-lg border border-border bg-surface px-4 py-3">
      <dt className="text-xs font-semibold uppercase tracking-wide text-muted">{label}</dt>
      <dd className="mt-1 text-2xl font-semibold">{value}</dd>
      {note && <dd className="text-xs text-muted">{note}</dd>}
    </div>
  )
}

interface Decision {
  identity_id: string
  others: string[]
  decision: 'linked' | 'unlinked'
}

export function CorrelationPage() {
  const { can } = useAuth()
  const decide = can('imports.write')
  const queryClient = useQueryClient()
  const [params, setParams] = useSearchParams()
  const tab = params.get('tab') ?? 'people'
  const page = Math.max(1, Number(params.get('page') ?? 1) || 1)
  const [typed, setTyped] = useState('')
  const search = useDebounced(typed)

  const change = (changes: Record<string, string | null>) => {
    const next = new URLSearchParams(params)
    for (const [key, value] of Object.entries(changes)) {
      if (value) next.set(key, value)
      else next.delete(key)
    }
    if (!('page' in changes)) next.delete('page')
    setParams(next, { replace: true })
  }

  const summary = useCorrelationSummary()
  const people = useCorrelatedPeople({
    page,
    page_size: PAGE_SIZE,
    search: search.trim() || undefined,
  })
  const candidates = useCorrelationCandidates(
    tab === 'candidates' ? { page, page_size: PAGE_SIZE } : { page_size: 1 },
  )
  const save = useMutation({
    mutationFn: (body: Decision) =>
      api<{ saved: number }>('/identities/correlation-decisions', { method: 'POST', json: body }),
    onSuccess: () => void queryClient.invalidateQueries(),
  })
  const s = summary.data
  const onPage = (p: number) => change({ page: p === 1 ? null : String(p) })

  const splitOff = (person: CorrelatedPerson, identityId: string) =>
    save.mutate({
      identity_id: identityId,
      others: person.accounts.map((a) => a.identity_id).filter((i) => i !== identityId),
      decision: 'unlinked',
    })

  return (
    <>
      <PageHeader
        title="Identity correlation"
        description="The same person across directories. Accounts are linked automatically only by a shared email address; a similar name is only ever a candidate, with its confidence, for you to confirm."
      />
      {s && (
        <dl className="mb-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Stat
            label="People in several directories"
            value={s.people_in_several_directories.toLocaleString()}
            note={`${s.accounts_linked.toLocaleString()} accounts linked`}
          />
          <Stat
            label="Candidates to confirm"
            value={s.candidates.toLocaleString()}
            note={`shown from ${percent(s.candidate_threshold)} confidence`}
          />
          <Stat
            label="Off in one place, on in another"
            value={s.mixed_status.toLocaleString()}
            note="Linked people with mixed status"
          />
          <Stat
            label="Accounts compared"
            value={s.accounts.toLocaleString()}
            note={`${s.sources} source${s.sources === 1 ? '' : 's'}, ${s.people.toLocaleString()} people`}
          />
        </dl>
      )}
      {s && s.sources < 2 && (
        <p role="status" className="mb-4 rounded-md bg-surface-2 p-3 text-sm">
          Only one directory is loaded, so there is nothing to correlate yet.
        </p>
      )}
      {save.isError && (
        <p role="alert" className="mb-4 text-sm text-danger">
          {messageOf(save.error)}
        </p>
      )}
      <Tabs
        label="Correlation"
        value={tab}
        onValueChange={(v) => change({ tab: v, page: null })}
        tabs={[
          {
            value: 'people',
            label: 'People',
            count: people.data?.total ?? null,
            content: (
              <>
                <TextField
                  label="Search"
                  type="search"
                  maxLength={100}
                  placeholder="Name or login"
                  className="mb-4 max-w-sm"
                  value={typed}
                  onChange={(e) => {
                    setTyped(e.target.value)
                    if (page !== 1) change({ page: null })
                  }}
                />
                {people.isPending ? (
                  <Skeleton rows={6} label="Loading people" />
                ) : people.isError ? (
                  <ErrorState error={people.error} onRetry={() => void people.refetch()} />
                ) : people.data.items.length === 0 ? (
                  <EmptyState title="Nobody is in more than one directory">
                    No two accounts in different sources share an email address.
                  </EmptyState>
                ) : (
                  <>
                    <Table label="People in several directories">
                      <thead>
                        <tr>
                          <Th>Person</Th>
                          <Th>Accounts</Th>
                          <Th>Linked by</Th>
                        </tr>
                      </thead>
                      <tbody>
                        {people.data.items.map((p) => (
                          <tr key={p.id}>
                            <Td>
                              <span className="font-medium">{p.name}</span>
                              <div className="text-xs text-muted">{p.sources.join(', ')}</div>
                              {p.mixed_status && (
                                <Badge tone="warn">off in one place, on in another</Badge>
                              )}
                            </Td>
                            <Td>
                              <ul className="space-y-1">
                                {p.accounts.map((a) => (
                                  <li key={a.identity_id} className="text-sm">
                                    <span className="text-muted">{a.source}</span> ·{' '}
                                    <span className="break-all">{a.external_id}</span>
                                    {!a.enabled && <Badge tone="neutral">disabled</Badge>}{' '}
                                    {decide && (
                                      <Button
                                        variant="ghost"
                                        className="min-h-7 px-2 text-xs"
                                        aria-label={`Not the same person: ${a.source} ${a.external_id}`}
                                        disabled={save.isPending}
                                        onClick={() => splitOff(p, a.identity_id)}
                                      >
                                        Not the same person
                                      </Button>
                                    )}
                                  </li>
                                ))}
                              </ul>
                            </Td>
                            <Td className="text-sm text-muted">
                              {[...new Set(p.links.map((l) => METHOD_WORDS[l.method]))].join(', ')}
                            </Td>
                          </tr>
                        ))}
                      </tbody>
                    </Table>
                    <Pagination
                      page={page}
                      pageSize={PAGE_SIZE}
                      total={people.data.total}
                      onPage={onPage}
                    />
                  </>
                )}
              </>
            ),
          },
          {
            value: 'candidates',
            label: 'Candidates',
            count: s?.candidates ?? null,
            content: candidates.isPending ? (
              <Skeleton rows={6} label="Loading candidates" />
            ) : candidates.isError ? (
              <ErrorState error={candidates.error} onRetry={() => void candidates.refetch()} />
            ) : candidates.data.items.length === 0 ? (
              <EmptyState title="No candidates">
                No two accounts have names close enough to propose a link.
              </EmptyState>
            ) : (
              <>
                <Table label="Candidate links">
                  <thead>
                    <tr>
                      <Th>Account</Th>
                      <Th>Account</Th>
                      <Th>Confidence</Th>
                      <Th>
                        <span className="sr-only">Decision</span>
                      </Th>
                    </tr>
                  </thead>
                  <tbody>
                    {candidates.data.items.map((c) => (
                      <tr key={`${c.a.identity_id}|${c.b.identity_id}`}>
                        {[c.a, c.b].map((x) => (
                          <Td key={x.identity_id}>
                            <span className="font-medium">{x.name}</span>
                            <div className="break-all text-xs text-muted">
                              {x.source} · {x.external_id}
                            </div>
                          </Td>
                        ))}
                        <Td>
                          <span className="font-medium">{percent(c.confidence)}</span>
                          <div className="text-xs text-muted">{c.reason}</div>
                        </Td>
                        <Td>
                          {decide ? (
                            <div className="flex flex-wrap gap-2">
                              <Button
                                variant="primary"
                                disabled={save.isPending}
                                aria-label={`Same person: ${c.a.name} and ${c.b.name}`}
                                onClick={() =>
                                  save.mutate({
                                    identity_id: c.a.identity_id,
                                    others: [c.b.identity_id],
                                    decision: 'linked',
                                  })
                                }
                              >
                                Same person
                              </Button>
                              <Button
                                disabled={save.isPending}
                                aria-label={`Different people: ${c.a.name} and ${c.b.name}`}
                                onClick={() =>
                                  save.mutate({
                                    identity_id: c.a.identity_id,
                                    others: [c.b.identity_id],
                                    decision: 'unlinked',
                                  })
                                }
                              >
                                Different people
                              </Button>
                            </div>
                          ) : (
                            <span className="text-sm text-muted">Needs an analyst</span>
                          )}
                        </Td>
                      </tr>
                    ))}
                  </tbody>
                </Table>
                <Pagination
                  page={page}
                  pageSize={PAGE_SIZE}
                  total={candidates.data.total}
                  onPage={onPage}
                />
              </>
            ),
          },
        ]}
      />
    </>
  )
}
