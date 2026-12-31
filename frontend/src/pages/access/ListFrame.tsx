import type { ReactNode } from 'react'
import { Button } from '@/components/ui/Button'
import { SelectField } from '@/components/ui/Field'
import { Pagination } from '@/components/ui/Pagination'
import { EmptyState, Skeleton } from '@/components/ui/States'
import { Problem, ZoneNote } from '../incidents/parts'

export const PAGE_SIZE = 25
/** For the last column, with the buttons: on a phone it stays in view while the rest scrolls. */
export const IN_VIEW =
  'max-sm:sticky max-sm:right-0 max-sm:shadow-[inset_1px_0_0_var(--color-border)]'

interface Query {
  isPending: boolean
  isError: boolean
  isPlaceholderData: boolean
  error: unknown
  data: { total: number } | undefined
  refetch: () => unknown
}

/** What both lists have around their table: what it is, a button, a filter, and every state. */
export function ListFrame({
  query,
  past,
  page,
  onPage,
  loading,
  about,
  action,
  needsOrganization,
  message,
  statuses,
  status,
  onStatus,
  nothing,
  noMatch,
  children,
}: {
  query: Query
  past: boolean
  page: number
  onPage: (page: number) => void
  loading: string
  about: ReactNode
  action: ReactNode
  needsOrganization: boolean
  message: string
  statuses: { value: string; label: string }[]
  status: string
  onStatus: (status: string | null) => void
  nothing: string
  noMatch: string
  children: ReactNode
}) {
  return (
    <>
      <p className="mb-4 max-w-prose text-sm text-muted">{about}</p>
      {needsOrganization && (
        <p className="mb-4 rounded-md bg-warn-soft px-3 py-2 text-sm text-warn">
          Choose an organization at the top to start something new here.
        </p>
      )}
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <SelectField
          label="Status"
          className="w-full sm:w-60"
          value={status}
          onChange={(e) => onStatus(e.target.value)}
        >
          <option value="">All</option>
          {statuses.map((s) => (
            <option key={s.value} value={s.value}>
              {s.label}
            </option>
          ))}
        </SelectField>
        {!needsOrganization && action}
      </div>
      {message && (
        <p
          role="status"
          className="mb-4 rounded-md bg-info-soft px-3 py-2 text-sm text-info wrap-anywhere"
        >
          {message}
        </p>
      )}
      {query.isPending || past ? (
        <Skeleton rows={6} label={loading} />
      ) : query.isError ? (
        <Problem error={query.error} onRetry={() => void query.refetch()} />
      ) : query.data?.total === 0 ? (
        status ? (
          <EmptyState title={noMatch}>
            <Button onClick={() => onStatus(null)}>Show all</Button>
          </EmptyState>
        ) : (
          <EmptyState title={nothing} />
        )
      ) : (
        <div aria-busy={query.isPlaceholderData || undefined}>
          <ZoneNote className="mb-2" />
          {children}
          <Pagination
            page={page}
            pageSize={PAGE_SIZE}
            total={query.data?.total ?? 0}
            onPage={onPage}
          />
        </div>
      )}
    </>
  )
}
