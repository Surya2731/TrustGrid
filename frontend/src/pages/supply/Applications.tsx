import { Link } from 'react-router-dom'
import type { SupplyProject } from '@/api/supply'
import { Badge, SeverityBadge } from '@/components/ui/Badge'
import { Table, Td, Th } from '@/components/ui/Table'
import { pluralize, timeAgo } from '@/lib/format'
import { useFilters, useOrganizationName } from '../incidents/hooks'
import { KIND_LABEL } from './text'

export function Applications({ items }: { items: SupplyProject[] }) {
  const nameOf = useOrganizationName()
  const { href } = useFilters()
  return (
    <Table label="Applications">
      <thead>
        <tr>
          <Th>Application</Th>
          {nameOf && <Th>Organization</Th>}
          <Th>Owner</Th>
          <Th>Packages</Th>
          <Th>Not pinned</Th>
          <Th>Findings</Th>
          <Th>List sent in</Th>
        </tr>
      </thead>
      <tbody>
        {items.map((p) => (
          <tr key={p.id} className="hover:bg-surface-2">
            <Td className="min-w-44 wrap-anywhere">
              <Link
                id={`application-${p.id}`}
                to={href('project', p.id)}
                className="font-medium text-accent hover:underline"
              >
                {p.name}
              </Link>
              <div className="text-xs text-muted">
                {p.manifest} · {KIND_LABEL[p.kind] ?? p.kind}
              </div>
              {!p.complete && (
                <div className="mt-1 text-xs">
                  <Badge tone="warn">incomplete list</Badge>
                  {p.incomplete_reason && <p className="mt-0.5 text-warn">{p.incomplete_reason}</p>}
                </div>
              )}
            </Td>
            {nameOf && <Td className="wrap-anywhere">{nameOf(p.organization_id)}</Td>}
            <Td className="min-w-40 wrap-anywhere">
              {p.owner ?? <span className="text-muted">No owner recorded</span>}
            </Td>
            <Td>
              {p.packages.toLocaleString()}
              <div className="text-xs text-muted">{p.direct.toLocaleString()} direct</div>
            </Td>
            <Td>{p.unpinned.toLocaleString()}</Td>
            <Td>
              {p.findings === 0 ? (
                p.complete ? (
                  <span className="text-muted">None known</span>
                ) : (
                  <span className="text-warn">None found, but the list is incomplete</span>
                )
              ) : (
                <>
                  <SeverityBadge severity={p.worst_severity} />
                  <div className="text-xs text-muted">{pluralize(p.findings, 'finding')}</div>
                </>
              )}
            </Td>
            <Td>{timeAgo(p.updated_at)}</Td>
          </tr>
        ))}
      </tbody>
    </Table>
  )
}
