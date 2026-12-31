import { Link } from 'react-router-dom'
import { useIntegration } from '@/api/queries'
import { Badge, SeverityBadge } from '@/components/ui/Badge'
import { Dialog } from '@/components/ui/Dialog'
import { ErrorState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { formatDateTime, timeAgo } from '@/lib/format'
import { RULE_TITLES, lastUsedText } from './text'

export function IntegrationDrawer({ id, onClose }: { id: string | null; onClose: () => void }) {
  const detail = useIntegration(id)
  return (
    <Dialog
      side
      open={id !== null}
      onOpenChange={(open) => !open && onClose()}
      title={detail.data?.name ?? 'Integration'}
      description={
        detail.data ? `${detail.data.vendor} · ${detail.data.kind.replace('_', ' ')}` : undefined
      }
    >
      <div className="space-y-5 p-5">
        {detail.isPending ? (
          <Skeleton rows={5} label="Loading integration" />
        ) : detail.isError ? (
          <ErrorState error={detail.error} onRetry={() => void detail.refetch()} />
        ) : (
          <>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-sm">
              <dt className="text-muted">Overall risk</dt>
              <dd>
                <SeverityBadge severity={detail.data.risk} />
              </dd>
              <dt className="text-muted">Owner</dt>
              <dd>{detail.data.owner ?? <span className="text-muted">No owner recorded</span>}</dd>
              <dt className="text-muted">Granted by</dt>
              <dd>
                {detail.data.granted_by ?? <span className="text-muted">Not recorded</span>}
                {detail.data.granted_at && (
                  <span className="text-muted"> · {formatDateTime(detail.data.granted_at)}</span>
                )}
              </dd>
              <dt className="text-muted">Last used</dt>
              <dd>
                {lastUsedText(detail.data)}
                {detail.data.last_used && (
                  <span className="text-muted"> · {timeAgo(detail.data.last_used)}</span>
                )}
              </dd>
              <dt className="text-muted">Status</dt>
              <dd>{detail.data.enabled ? 'Enabled' : <Badge>disabled</Badge>}</dd>
              <dt className="text-muted">Source</dt>
              <dd>
                {detail.data.source} · {detail.data.external_id}
              </dd>
            </dl>
            <section aria-label="Findings">
              <h3 className="mb-2 text-sm font-semibold">Findings</h3>
              {detail.data.findings.length === 0 ? (
                <p className="text-sm text-muted">
                  {detail.data.enabled
                    ? 'Nothing found. Things that cannot be checked (an owner no roster names, use the source does not report) are not counted as problems.'
                    : 'Switched off, so it is not judged.'}
                </p>
              ) : (
                <ul className="space-y-2">
                  {detail.data.findings.map((f) => (
                    <li key={f.rule} className="rounded-md border border-border p-3 text-sm">
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={f.severity} />
                        <span className="font-medium">{RULE_TITLES[f.rule] ?? f.rule}</span>
                      </div>
                      <p className="mt-1">{f.reason}</p>
                      <p className="mt-1 text-muted">{f.recommendation}</p>
                    </li>
                  ))}
                </ul>
              )}
              <p className="mt-2 text-sm">
                <Link
                  to={`/blast-radius?integration=${detail.data.id}`}
                  className="font-medium text-accent underline"
                >
                  See what it could reach
                </Link>
              </p>
            </section>
            {detail.data.unrecognised_scopes > 0 && (
              <p role="status" className="rounded-md bg-surface-2 p-3 text-sm">
                {detail.data.unrecognised_scopes} scope
                {detail.data.unrecognised_scopes === 1 ? ' is' : 's are'} not recognised, so{' '}
                {detail.data.unrecognised_scopes === 1 ? 'its' : 'their'} risk is unknown. Unknown
                is not the same as low: check what{' '}
                {detail.data.unrecognised_scopes === 1 ? 'it allows' : 'they allow'} with the
                vendor.
              </p>
            )}
            {detail.data.scopes.length === 0 ? (
              <p className="text-sm text-muted">
                No scopes are listed for this integration, so what it can do is unknown.
              </p>
            ) : (
              <Table label="Scopes">
                <thead>
                  <tr>
                    <Th>Scope</Th>
                    <Th>What it allows</Th>
                    <Th>Risk</Th>
                  </tr>
                </thead>
                <tbody>
                  {detail.data.scopes.map((scope) => (
                    <tr key={scope.raw}>
                      <Td className="break-all font-mono text-xs">{scope.raw}</Td>
                      <Td>{scope.summary}</Td>
                      <Td>
                        <SeverityBadge severity={scope.risk} />
                      </Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
            <section aria-label="Observed use">
              <h3 className="mb-1 text-sm font-semibold">Scopes seen in use</h3>
              <p className="text-sm">
                {detail.data.observed_scopes === null
                  ? 'The source does not report which scopes were used, so nothing is judged over-scoped.'
                  : detail.data.observed_scopes.length === 0
                    ? 'None: no use was seen.'
                    : detail.data.observed_scopes.map((o) => o.raw).join(', ')}
              </p>
              <p className="mt-2 text-sm text-muted">
                Authorised by {detail.data.users.length} account
                {detail.data.users.length === 1 ? '' : 's'}
                {detail.data.can_create.length > 0 &&
                  `; can create ${detail.data.can_create.length} other integration${detail.data.can_create.length === 1 ? '' : 's'}`}
                .
              </p>
            </section>
          </>
        )}
      </div>
    </Dialog>
  )
}
