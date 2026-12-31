import { LIST_PERMISSION } from '@/api/files'
import type { ExportFilters } from '@/api/files'
import { useAuth } from '@/auth/AuthProvider'
import { FileButtons } from './FileButtons'

/** The whole list that the page's filters leave, not only the rows in view, as a CSV file. */
export function ExportButton<K extends keyof ExportFilters>({
  kind,
  filters,
  note,
  className,
}: {
  kind: K
  filters: ExportFilters[K]
  /** Say so when the page shows less than the file will hold. */
  note?: string | false
  className?: string
}) {
  const { can } = useAuth()
  if (!can('reports.export') || !can(LIST_PERMISSION[kind])) return null
  return (
    <FileButtons
      className={className}
      note={note}
      files={[
        {
          label: 'Export CSV',
          request: { path: `/exports/${kind}`, query: filters, fallback: `${kind}.csv` },
        },
      ]}
    />
  )
}
