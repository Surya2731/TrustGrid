import type { ManifestProblem, SupplyFinding, SupplyPackage } from '@/api/supply'
import { Badge, SeverityBadge } from '@/components/ui/Badge'
import { Table, Td, Th } from '@/components/ui/Table'
import { certainText, ecosystemText, unreadText, versionText } from './text'

/** Names in here come from files and vendors: always text, and long ones wrap in their own box. */
export function PackageName({ pkg }: { pkg: SupplyPackage }) {
  return (
    <div className="wrap-anywhere">
      <span className="font-medium">{pkg.name}</span>{' '}
      <span className={pkg.version ? undefined : 'text-warn'}>{versionText(pkg)}</span>
      <div className="text-xs text-muted">
        {ecosystemText(pkg.ecosystem)}
        {pkg.dev && ' · used in development only'}
      </div>
    </div>
  )
}

/** From the application down to the package, so it is clear what brings it in. */
export function PackagePath({
  project,
  pkg,
}: {
  project: string
  pkg: Pick<SupplyPackage, 'name' | 'path'>
}) {
  const steps = [project, ...pkg.path]
  return (
    <ol
      aria-label={`Path to ${pkg.name}`}
      className="flex flex-wrap items-baseline gap-x-1 text-sm wrap-anywhere"
    >
      {steps.map((step, i) => (
        <li key={i} className="min-w-0">
          {i > 0 && (
            <span aria-hidden className="mr-1 text-muted">
              →
            </span>
          )}
          <span className={i === steps.length - 1 ? 'font-medium' : 'text-muted'}>{step}</span>
        </li>
      ))}
    </ol>
  )
}

export function Certainty({ certain, pkg }: { certain: boolean; pkg: SupplyPackage }) {
  return (
    <span className={certain ? 'font-medium' : 'text-warn'}>
      {certainText(certain, pkg.pinned)}
    </span>
  )
}

/** Findings can be missing when the advisories themselves were not all read. */
export function UnreadAdvisories({ count }: { count: number }) {
  if (count === 0) return null
  return (
    <p className="mb-4 rounded-md bg-warn-soft px-3 py-2 text-sm text-warn">
      {unreadText(count)}, so a known problem may be missing here.
    </p>
  )
}

/** Lines of a file that were not read as packages. */
export function LinesLeftOut({ problems }: { problems: ManifestProblem[] }) {
  return (
    <Table compact label="Lines left out">
      <thead>
        <tr>
          <Th>Line</Th>
          <Th>Why</Th>
        </tr>
      </thead>
      <tbody>
        {problems.map((p, i) => (
          <tr key={i}>
            <Td>{p.line ?? '—'}</Td>
            <Td className="wrap-anywhere">{p.message}</Td>
          </tr>
        ))}
      </tbody>
    </Table>
  )
}

/** What is wrong: how bad, which kind, and the names it goes by. */
export function Weakness({ finding }: { finding: SupplyFinding }) {
  return (
    <div className="wrap-anywhere">
      <div className="flex flex-wrap items-center gap-1.5">
        <SeverityBadge severity={finding.severity} />
        <Badge tone={finding.kind === 'malicious' ? 'danger' : 'neutral'}>{finding.kind}</Badge>
      </div>
      <p className="mt-1">{finding.title}</p>
      <p className="text-xs text-muted">{[finding.advisory_id, ...finding.aliases].join(' · ')}</p>
    </div>
  )
}
