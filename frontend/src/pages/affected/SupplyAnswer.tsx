import { Link } from 'react-router-dom'
import type { Advisory, AffectedPackage, SupplyAffected } from '@/api/supply'
import { Badge, SeverityBadge } from '@/components/ui/Badge'
import { Table, Td, Th } from '@/components/ui/Table'
import { pluralize } from '@/lib/format'
import { useOrganizationName } from '../incidents/hooks'
import { Certainty, PackageName, PackagePath } from '../supply/parts'
import { ecosystemText, fixText, unreadText } from '../supply/text'
import { Answer } from './Answer'
import type { Shown } from './verdict'

/** Problems of the version in use. Being used is not a problem in itself. */
function KnownProblems({ item }: { item: AffectedPackage }) {
  if (item.advisory_ids.length === 0) return <span className="text-muted">No known problem</span>
  return (
    <>
      <div className="font-medium">{item.advisory_ids.join(', ')}</div>
      <Certainty certain={item.certain} pkg={item.package} />
    </>
  )
}

function Advisories({ items }: { items: Advisory[] }) {
  return (
    <section aria-label="Advisories">
      <h2 className="mb-2 text-sm font-semibold">What is known about it</h2>
      <ul className="space-y-2">
        {items.map((a) => (
          <li
            key={`${a.id} ${a.ecosystem} ${a.package}`}
            className="rounded-lg border border-border bg-surface p-3 text-sm wrap-anywhere"
          >
            <div className="flex flex-wrap items-center gap-1.5">
              <SeverityBadge severity={a.severity} />
              <Badge tone={a.kind === 'malicious' ? 'danger' : 'neutral'}>{a.kind}</Badge>
              <span className="font-medium">{a.title}</span>
            </div>
            <p className="mt-1">
              {a.package} ({ecosystemText(a.ecosystem)}), versions: {a.affected}. {fixText(a)}.
            </p>
            <p className="text-xs text-muted">{[a.id, ...a.aliases].join(' · ')}</p>
          </li>
        ))}
      </ul>
    </section>
  )
}

export function SupplyAnswer({
  answer: a,
  shown,
  reading,
}: {
  answer: SupplyAffected
  shown: Shown
  reading: string | null
}) {
  const several = useOrganizationName() !== null
  const gaps = [
    a.projects_incomplete > 0 &&
      `${a.projects_incomplete.toLocaleString()} of ${pluralize(a.projects_checked, 'application')} ${a.projects_incomplete === 1 ? 'has' : 'have'} an incomplete list, so more may be in use than is found here.`,
    a.advisory_problems > 0 &&
      `${unreadText(a.advisory_problems)}, so a known problem may be missing.`,
  ].filter((gap) => gap !== false)
  return (
    <div className="space-y-5">
      <Answer shown={shown} message={a.message} reading={reading}>
        {a.projects_checked === 0 ? (
          <p>Nothing could be checked. That is not the same as not affected.</p>
        ) : (
          a.items.length === 0 && <p>{pluralize(a.projects_checked, 'application')} checked.</p>
        )}
        {gaps.length > 0 && (
          <div>
            <p className="font-medium">What was not checked</p>
            <ul className="list-disc pl-5">
              {gaps.map((gap) => (
                <li key={gap}>{gap}</li>
              ))}
            </ul>
          </div>
        )}
        {(shown === 'unknown' || gaps.length > 0) && (
          <p>
            <Link to="/supply-chain" className="font-medium text-accent underline">
              See which applications are loaded
            </Link>
          </p>
        )}
      </Answer>
      {a.items.length > 0 && (
        <section aria-label="Where it is used">
          <h2 className="mb-2 text-sm font-semibold">Where it is used</h2>
          <Table label="Exposed applications">
            <thead>
              <tr>
                <Th>Application</Th>
                {several && <Th>Organization</Th>}
                <Th>Owner</Th>
                <Th>Package</Th>
                <Th>Known problems</Th>
                <Th>Path</Th>
              </tr>
            </thead>
            <tbody>
              {a.items.map((i, n) => (
                <tr key={n}>
                  <Td className="min-w-36 wrap-anywhere">
                    <Link
                      to={`/supply-chain?project=${encodeURIComponent(i.project_id)}`}
                      className="font-medium text-accent hover:underline"
                    >
                      {i.project}
                    </Link>
                  </Td>
                  {several && <Td className="wrap-anywhere">{i.organization}</Td>}
                  <Td className="min-w-40 wrap-anywhere">
                    {i.owner ?? <span className="text-muted">No owner recorded</span>}
                  </Td>
                  <Td className="min-w-36">
                    <PackageName pkg={i.package} />
                  </Td>
                  <Td className="min-w-40 wrap-anywhere">
                    <KnownProblems item={i} />
                  </Td>
                  <Td className="min-w-40">
                    <PackagePath project={i.project} pkg={i.package} />
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        </section>
      )}
      {a.advisories.length > 0 && <Advisories items={a.advisories} />}
    </div>
  )
}
