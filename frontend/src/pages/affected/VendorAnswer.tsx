import { Link } from 'react-router-dom'
import type { VendorAffected } from '@/api/supply'
import { useAuth } from '@/auth/AuthProvider'
import { Badge, SeverityBadge } from '@/components/ui/Badge'
import { Button } from '@/components/ui/Button'
import { Table, Td, Th } from '@/components/ui/Table'
import { formatDate, pluralize, timeAgo } from '@/lib/format'
import { useOrganizationName } from '../incidents/hooks'
import { Answer } from './Answer'
import { Plan } from './Plan'
import { ownerStateText } from './text'
import type { Shown } from './verdict'

export function VendorAnswer({
  asked: vendor,
  answer: a,
  shown,
  reading,
  onVendor,
}: {
  asked: string
  answer: VendorAffected
  shown: Shown
  reading: string | null
  onVendor: (vendor: string) => void
}) {
  const { can } = useAuth()
  const several = useOrganizationName() !== null
  const live = a.items.filter((i) => i.enabled).length
  const nothingLoaded = a.integrations_checked === 0
  return (
    <div className="space-y-5">
      <Answer shown={shown} message={a.message} reading={reading}>
        {a.suggestions.length > 0 && (
          <div>
            <p>A similar name is on record. Did you mean:</p>
            <ul aria-label="Similar vendors" className="mt-1 flex flex-wrap gap-2">
              {a.suggestions.map((name) => (
                <li key={name} className="min-w-0">
                  <Button className="py-1 text-left wrap-anywhere" onClick={() => onVendor(name)}>
                    {name}
                  </Button>
                </li>
              ))}
            </ul>
          </div>
        )}
        {shown === 'unknown' && nothingLoaded && (
          <>
            <p>
              No integrations are loaded, so nothing was checked. That is not the same as not using
              this vendor.
            </p>
            {can('imports.write') && (
              <p>
                <Link to="/import" className="font-medium text-accent underline">
                  Import integrations
                </Link>
              </p>
            )}
          </>
        )}
        {shown === 'off' && (
          <p>
            {a.items.length === 1 ? 'The integration is' : `All ${a.items.length} integrations are`}{' '}
            switched off, so this is not live access. Check that their keys no longer work.
          </p>
        )}
        {shown === 'affected' && live < a.items.length && (
          <p>
            {live} of {pluralize(a.items.length, 'integration')} {live === 1 ? 'is' : 'are'}{' '}
            switched on; the rest are off.
          </p>
        )}
        {a.items.length === 0 && !nothingLoaded && (
          <p>{pluralize(a.integrations_checked, 'integration')} checked.</p>
        )}
      </Answer>
      {a.items.length > 0 && (
        <>
          <section aria-label="Where this vendor has access">
            <h2 className="mb-2 text-sm font-semibold">Where this vendor has access</h2>
            <Table label="Exposed integrations">
              <thead>
                <tr>
                  <Th>Integration</Th>
                  {several && <Th>Organization</Th>}
                  <Th>Owner</Th>
                  <Th>What it may do</Th>
                  <Th>Risk</Th>
                  <Th>Last used</Th>
                </tr>
              </thead>
              <tbody>
                {a.items.map((i) => {
                  const state = ownerStateText(i.owner_state)
                  return (
                    <tr key={i.id}>
                      <Td className="min-w-40 wrap-anywhere">
                        <span className="font-medium">{i.name}</span>{' '}
                        {!i.enabled && <Badge>switched off</Badge>}
                        <div className="text-xs text-muted">
                          {i.vendor} · {i.source}
                        </div>
                      </Td>
                      {several && <Td className="wrap-anywhere">{i.organization}</Td>}
                      <Td className="min-w-40 wrap-anywhere">
                        {i.owner ?? 'No owner recorded'}
                        {state && <div className="text-xs text-warn">{state}</div>}
                      </Td>
                      <Td className="min-w-44">
                        {i.scopes.length === 0 ? (
                          <span className="text-muted">No scopes listed: unknown</span>
                        ) : (
                          <ul className="font-mono text-xs wrap-anywhere">
                            {i.scopes.map((scope) => (
                              <li key={scope}>{scope}</li>
                            ))}
                          </ul>
                        )}
                      </Td>
                      <Td>
                        <SeverityBadge severity={i.risk} />
                      </Td>
                      <Td className="whitespace-nowrap">
                        {i.last_used ? (
                          <>
                            {formatDate(i.last_used)}
                            <div className="text-xs text-muted">{timeAgo(i.last_used)}</div>
                          </>
                        ) : (
                          <span className="text-muted">No use recorded</span>
                        )}
                      </Td>
                    </tr>
                  )
                })}
              </tbody>
            </Table>
            <p className="mt-2 text-sm">
              <Link
                to={`/blast-radius?vendor=${encodeURIComponent(vendor)}`}
                className="font-medium text-accent underline"
              >
                See what it could reach
              </Link>
            </p>
          </section>
          <Plan key={vendor} vendor={vendor} />
        </>
      )}
    </div>
  )
}
