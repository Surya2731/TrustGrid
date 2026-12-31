import type { BlastOrganization } from '@/api/types'
import { Badge, SeverityBadge } from '@/components/ui/Badge'
import { Card } from '@/components/ui/Card'
import { Table, Td, Th } from '@/components/ui/Table'
import { dataText } from '../integrations/text'

export function Radius({ org, several }: { org: BlastOrganization; several: boolean }) {
  return (
    <Card title={several ? org.organization : 'What it could reach'}>
      <dl className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4 text-sm">
        <div>
          <dt className="text-muted">Integrations reached</dt>
          <dd className="text-xl font-semibold">{org.integrations.length}</dd>
        </div>
        <div>
          <dt className="text-muted">People who authorised them</dt>
          <dd className="text-xl font-semibold">{org.users.length}</dd>
        </div>
        <div>
          <dt className="text-muted">Systems</dt>
          <dd className="text-xl font-semibold">{org.systems.length}</dd>
          <dd className="text-xs text-muted">{org.systems.join(', ')}</dd>
        </div>
        <div>
          <dt className="text-muted">Worst scope risk</dt>
          <dd>
            <SeverityBadge severity={org.risk} />
          </dd>
        </div>
      </dl>
      {org.organization_wide && (
        <p role="status" className="mb-4 rounded-md bg-surface-2 p-3 text-sm">
          Reaches everyone, not only the people who approved it:{' '}
          {org.organization_wide_scopes.join(', ')}. That is up to{' '}
          {org.identities_in_organization.toLocaleString()} people in this organization.
        </p>
      )}
      {org.unrecognised_scopes > 0 && (
        <p role="status" className="mb-4 rounded-md bg-surface-2 p-3 text-sm">
          {org.unrecognised_scopes} scope{org.unrecognised_scopes === 1 ? '' : 's'} not recognised:
          what {org.unrecognised_scopes === 1 ? 'it' : 'they'} reach is unknown and is not counted
          here, so the real reach may be larger.
        </p>
      )}
      <h3 className="mb-2 text-sm font-semibold">Data it could reach</h3>
      {org.data.length === 0 ? (
        <p className="mb-4 text-sm text-muted">No data is known to be reachable.</p>
      ) : (
        <ul aria-label="Data it could reach" className="mb-4 flex flex-wrap gap-2">
          {org.data.map((d) => (
            <li key={d.category}>
              <Badge tone={d.access === 'read' ? 'neutral' : 'warn'}>
                {dataText(d.category, d.access)}
              </Badge>
            </li>
          ))}
        </ul>
      )}
      <Table label="Integrations reached">
        <thead>
          <tr>
            <Th>Integration</Th>
            <Th>Source</Th>
            <Th>Reached</Th>
          </tr>
        </thead>
        <tbody>
          {org.integrations.map((i) => (
            <tr key={i.id}>
              <Td>
                <span className="font-medium">{i.name}</span>
                <div className="text-xs text-muted">{i.vendor}</div>
              </Td>
              <Td>{i.source}</Td>
              <Td>{i.via ? `Created by ${i.via}` : 'Starting point'}</Td>
            </tr>
          ))}
        </tbody>
      </Table>
    </Card>
  )
}
