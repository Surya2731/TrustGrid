import { useState } from 'react'
import { Link } from 'react-router-dom'
import { usePeopleRisk } from '@/api/exposure'
import type { PersonRisk } from '@/api/exposure'
import { useAuth } from '@/auth/AuthProvider'
import { Badge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { PageHeader } from '@/components/ui/Card'
import { SelectField } from '@/components/ui/Field'
import { Pagination } from '@/components/ui/Pagination'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { formatDateTime } from '@/lib/format'
import { DeleteRecords } from './exposure/DeleteRecords'
import { useFilters, useOrganizationName, usePastTheEnd } from './incidents/hooks'
import { Problem } from './incidents/parts'
import { ReviewDialog } from './people/ReviewDialog'
import { KIND, LEVEL, LEVELS, decisionText } from './people/text'

const PAGE_SIZE = 25

function WhyListed({ person: p }: { person: PersonRisk }) {
  if (p.signals.length === 0) return <span className="text-muted">Nothing to look at</span>
  const level = LEVEL[p.level]
  return (
    <>
      <Badge tone={level.tone}>{level.label}</Badge>{' '}
      <span className="text-xs text-muted">Signal score {p.score} of 100</span>
      <ul className="mt-1 list-disc space-y-1 pl-5">
        {p.signals.map((s, i) => (
          <li key={i}>
            {s.text}
            {s.shared_with.length > 0 && (
              <div className="text-xs text-muted">Shared with {s.shared_with.join(', ')}</div>
            )}
          </li>
        ))}
      </ul>
    </>
  )
}

/** Everyone, not only those the page is filtered on: so they are counted on their own. */
function DeletePeople({ offered }: { offered: boolean }) {
  const [asked, setAsked] = useState(false)
  const all = usePeopleRisk({ page: 1, page_size: 1 }, asked)
  return (
    <DeleteRecords
      path="/people-risk"
      queries={['people-risk']}
      button="Delete all records…"
      what="records"
      offered={offered}
      count={all.data?.total}
      countText={(n) => (n === 1 ? '1 person' : `${n.toLocaleString()} people`)}
      warning="The people, and what was decided about them, are removed."
      onOpen={() => setAsked(true)}
    />
  )
}

export function PeopleRiskPage() {
  const { can } = useAuth()
  const nameOf = useOrganizationName()
  const { pick, page, set } = useFilters()
  const level = pick('level', LEVELS)
  const people = usePeopleRisk({ page, page_size: PAGE_SIZE, level })
  const onPage = (p: number) => set({ page: p === 1 ? null : String(p) })
  const past = usePastTheEnd(
    page,
    PAGE_SIZE,
    people.isPlaceholderData ? undefined : people.data?.total,
    onPage,
  )
  const [reviewing, setReviewing] = useState<PersonRisk | null>(null)
  const [saved, setSaved] = useState('')
  const mayReview = can('people.review')

  return (
    <>
      <PageHeader
        title="Contractor risk"
        description="Candidates and contractors whose records have something in common, or do not match."
      />
      <div className="mb-5 rounded-lg border border-info/40 bg-info-soft px-4 py-3 text-sm">
        <p className="font-medium">This is a list for a person to look at.</p>
        <p className="mt-1">
          TRUSTGRID rejects nobody and decides nothing. Each signal can have an ordinary
          explanation, such as a shared household, an agency’s laptop or travel. Ask before you act
          on it.
        </p>
      </div>
      <form
        role="search"
        aria-label="Filter people"
        className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4"
        onSubmit={(e) => e.preventDefault()}
      >
        <SelectField label="Show" value={level} onChange={(e) => set({ level: e.target.value })}>
          <option value="">Everyone</option>
          {LEVELS.map((l) => (
            <option key={l} value={l}>
              {LEVEL[l].label}
            </option>
          ))}
        </SelectField>
      </form>
      {saved && (
        <p
          role="status"
          className="mb-4 rounded-md bg-info-soft px-3 py-2 text-sm text-info wrap-anywhere"
        >
          {saved}
        </p>
      )}
      <section aria-label="People" aria-busy={people.isPlaceholderData || undefined}>
        {people.isPending || past ? (
          <Skeleton rows={6} label="Loading people" />
        ) : people.isError ? (
          <Problem error={people.error} onRetry={() => void people.refetch()} />
        ) : people.data.total === 0 ? (
          level ? (
            <EmptyState title="Nobody at this level">
              <Button onClick={() => set({ level: null })}>Show everyone</Button>
            </EmptyState>
          ) : (
            <EmptyState title="No records loaded">
              <p>So nobody was compared.</p>
              {can('imports.write') && (
                <p className="mt-2">
                  <Link to="/import?type=people" className="font-medium text-accent underline">
                    Import candidates and contractors
                  </Link>
                </p>
              )}
            </EmptyState>
          )
        ) : (
          <>
            <Table label="People to look at">
              <thead>
                <tr>
                  <Th>Person</Th>
                  {nameOf && <Th>Organization</Th>}
                  <Th>Why they are listed</Th>
                  <Th>What a person decided</Th>
                  {mayReview && <Th>Review</Th>}
                </tr>
              </thead>
              <tbody>
                {people.data.items.map((p) => (
                  <tr key={p.id}>
                    <Td className="min-w-40 wrap-anywhere">
                      <span className="font-medium">{p.name}</span>
                      <div className="text-xs text-muted">
                        {p.reference} · {KIND[p.kind] ?? p.kind}
                      </div>
                    </Td>
                    {nameOf && <Td className="wrap-anywhere">{nameOf(p.organization_id)}</Td>}
                    <Td className="min-w-60 wrap-anywhere">
                      <WhyListed person={p} />
                    </Td>
                    <Td className="min-w-48 wrap-anywhere">
                      <span className={p.review === 'none' ? 'text-muted' : 'font-medium'}>
                        {decisionText(p.review)}
                      </span>
                      {p.review_note && <div>{p.review_note}</div>}
                      {p.review !== 'none' && (
                        <div className="text-xs text-muted">
                          {p.reviewed_by ?? 'Name not recorded'} · {formatDateTime(p.reviewed_at)}
                        </div>
                      )}
                    </Td>
                    {mayReview && (
                      <Td>
                        <Button
                          aria-label={
                            p.review === 'none'
                              ? `Review ${p.name}`
                              : `Change the review of ${p.name}`
                          }
                          onClick={() => {
                            setSaved('')
                            setReviewing(p)
                          }}
                        >
                          {p.review === 'none' ? 'Review' : 'Change'}
                        </Button>
                      </Td>
                    )}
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
      </section>
      {people.isSuccess && <DeletePeople offered={people.data.total > 0 || level !== ''} />}
      {reviewing && (
        <ReviewDialog
          person={reviewing}
          onClose={() => setReviewing(null)}
          onSaved={() => {
            setSaved(`The review of ${reviewing.name} was saved.`)
            setReviewing(null)
          }}
        />
      )}
    </>
  )
}
