import { useState } from 'react'
import {
  useIdentity,
  useIdentityCredentials,
  useIdentityMfa,
  useIdentityPermissions,
  useIdentityRisk,
  useIdentityRoles,
  useIdentityOrphan,
  useIdentityShared,
} from '@/api/queries'
import type { IdentityItem } from '@/api/types'
import { FindingList, Unknown } from '@/components/Findings'
import { Badge, RiskBadge, SeverityBadge } from '@/components/ui/Badge'
import { Dialog } from '@/components/ui/Dialog'
import { ErrorState, Skeleton } from '@/components/ui/States'
import { Tabs } from '@/components/ui/Tabs'
import { formatDate, formatDateTime, timeAgo } from '@/lib/format'

type Report = { isPending: boolean; isError: boolean; error: unknown; refetch: () => unknown }
function Loading({ q, children }: { q: Report; children: React.ReactNode }) {
  if (q.isPending) return <Skeleton rows={3} />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  return <>{children}</>
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-muted">{label}</dt>
      <dd>{children}</dd>
    </>
  )
}

function Summary({ id }: { id: string }) {
  const q = useIdentity(id)
  return (
    <Loading q={q}>
      {q.data && (
        <div className="space-y-4">
          <section>
            <h3 className="mb-2 text-sm font-semibold">Why this account is in this state</h3>
            <div className="flex items-start gap-2">
              {q.data.hygiene.flagged ? (
                <SeverityBadge severity={q.data.hygiene.severity} />
              ) : (
                <Badge tone="ok">ok</Badge>
              )}
              <p className="text-sm">{q.data.hygiene.reason}</p>
            </div>
            {q.data.hygiene.privileged_basis && (
              <p className="mt-1 text-sm text-muted">
                Treated as privileged: {q.data.hygiene.privileged_basis}.
              </p>
            )}
          </section>
          <section>
            <h3 className="mb-2 text-sm font-semibold">Account</h3>
            <dl className="grid grid-cols-[9rem_1fr] gap-y-1.5 text-sm">
              <Row label="Login">{q.data.external_id}</Row>
              <Row label="Source">{q.data.source}</Row>
              <Row label="Enabled">{q.data.enabled ? 'Yes' : 'No'}</Row>
              <Row label="Owner">
                {q.data.owner ?? <span className="text-muted">none recorded</span>}
              </Row>
              <Row label="Last sign-in">
                {q.data.last_login
                  ? `${formatDateTime(q.data.last_login)} (${timeAgo(q.data.last_login)})`
                  : 'Not reported'}
              </Row>
              <Row label="Created">{formatDate(q.data.account_created)}</Row>
              <Row label="Class">
                {q.data.identity_class ?? 'unclassified'}
                {q.data.class_reason && (
                  <span className="text-muted"> — {q.data.class_reason}</span>
                )}
              </Row>
              {q.data.synthetic && <Row label="Data">Synthetic demo data</Row>}
            </dl>
          </section>
        </div>
      )}
    </Loading>
  )
}

const CATEGORY_LABEL: Record<string, string> = {
  stale: 'Stale account',
  permissions: 'Excess permissions',
  roles: 'Admin roles',
  credentials: 'Credentials',
  mfa: 'MFA',
  shared: 'Shared account',
  orphaned: 'Orphaned account',
}

function RiskTab({ id }: { id: string }) {
  const q = useIdentityRisk(id)
  return (
    <Loading q={q}>
      {q.data && (
        <div className="space-y-4">
          <div className="flex items-center gap-3">
            <span
              className="text-4xl font-semibold"
              aria-label={`Risk score ${q.data.score} of 100`}
            >
              {q.data.score}
            </span>
            <span className="text-sm text-muted">of 100</span>
            <RiskBadge score={q.data.score} level={q.data.level} />
          </div>
          {q.data.contributions.length === 0 ? (
            <p className="text-sm">No check found anything wrong with this identity.</p>
          ) : (
            <ul className="space-y-3" aria-label="What makes up the score">
              {q.data.contributions.map((c) => (
                <li key={c.category} className="rounded-md border border-border p-3 text-sm">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-medium">{CATEGORY_LABEL[c.category] ?? c.category}</span>
                    <span className="flex items-center gap-2 text-muted">
                      <SeverityBadge severity={c.severity} />
                      {c.points} of {q.data.score} points
                    </span>
                  </div>
                  <p className="mt-1">{c.reason}</p>
                  <div
                    className="mt-2 h-1.5 rounded-full bg-surface-2"
                    role="presentation"
                    aria-hidden
                  >
                    <div
                      className="h-full rounded-full bg-danger"
                      style={{ width: `${q.data.score ? (100 * c.points) / q.data.score : 0}%` }}
                    />
                  </div>
                  <p className="mt-1 text-xs text-muted">
                    This check can add up to {c.weight}% of the risk
                    {c.findings > 1 && `; ${c.findings} findings here, the worst is counted`}.
                  </p>
                </li>
              ))}
            </ul>
          )}
          {q.data.no_data.length > 0 && (
            <Unknown>
              No data for: {q.data.no_data.map((c) => CATEGORY_LABEL[c] ?? c).join(', ')}. Missing
              data adds nothing to the score; it is not a clean bill.
            </Unknown>
          )}
        </div>
      )}
    </Loading>
  )
}

function MfaTab({ id }: { id: string }) {
  const q = useIdentityMfa(id)
  return (
    <Loading q={q}>
      {q.data &&
        (!q.data.applicable ? (
          <p className="text-sm text-muted">
            Machines and AI agents cannot use MFA, so it is not judged.
          </p>
        ) : q.data.state === 'unknown' ? (
          <Unknown>The source reports no MFA data for this identity. That is not a gap.</Unknown>
        ) : (
          <div className="space-y-4">
            <p className="text-sm">
              Strongest method: <strong>{q.data.best_method ?? 'none'}</strong> (
              {q.data.state.replace('_', ' ')})
              {q.data.privileged && <> — privileged: {q.data.privileged_basis}</>}
            </p>
            <FindingList
              findings={q.data.findings}
              none="No MFA finding: the enrolled methods are strong enough."
            />
            {q.data.methods.length > 0 && (
              <ul className="flex flex-wrap gap-2">
                {q.data.methods.map((m) => (
                  <li key={m.method}>
                    <Badge tone={m.strength === 'weak' ? 'warn' : 'neutral'}>
                      {m.method}
                      {!m.active && ' (off)'}
                    </Badge>
                  </li>
                ))}
              </ul>
            )}
          </div>
        ))}
    </Loading>
  )
}

function PermissionsTab({ id }: { id: string }) {
  const q = useIdentityPermissions(id)
  return (
    <Loading q={q}>
      {q.data &&
        (q.data.granted === 0 ? (
          <p className="text-sm text-muted">No permissions are recorded for this identity.</p>
        ) : (
          <div className="space-y-4">
            <p className="text-sm">
              {q.data.granted} granted, {q.data.used} used, {q.data.unused} unused for{' '}
              {q.data.window_days}+ days
              {q.data.unknown > 0 && `, ${q.data.unknown} with usage not reported`}.
            </p>
            {!q.data.usage_reported && (
              <Unknown>
                The source does not report permission use, so unused permissions cannot be judged.
              </Unknown>
            )}
            <FindingList findings={q.data.findings} none="No excess-permission finding." />
          </div>
        ))}
    </Loading>
  )
}

function RolesTab({ id }: { id: string }) {
  const q = useIdentityRoles(id)
  return (
    <Loading q={q}>
      {q.data &&
        (q.data.roles_total === 0 ? (
          <p className="text-sm text-muted">No roles are recorded for this identity.</p>
        ) : (
          <div className="space-y-4">
            <p className="text-sm">
              {q.data.admin_roles} administrator role{q.data.admin_roles === 1 ? '' : 's'}:{' '}
              {q.data.standing} standing, {q.data.time_bound} time-bound
              {q.data.break_glass && ' (break-glass account)'}.
            </p>
            <FindingList findings={q.data.findings} none="No administrator-role finding." />
            <ul className="divide-y divide-border rounded-md border border-border text-sm">
              {q.data.roles.map((r) => (
                <li key={`${r.role}|${r.scope}`} className="flex justify-between gap-3 px-3 py-2">
                  <span>
                    {r.role}
                    {r.scope && <span className="text-muted"> · {r.scope}</span>}
                  </span>
                  <span className="text-muted">
                    {r.expires_at ? `ends ${formatDate(r.expires_at)}` : 'no end date'} · {r.state}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        ))}
    </Loading>
  )
}

function CredentialsTab({ id }: { id: string }) {
  const q = useIdentityCredentials(id)
  return (
    <Loading q={q}>
      {q.data &&
        (q.data.credentials_total === 0 ? (
          <p className="text-sm text-muted">No keys, tokens or certificates are recorded.</p>
        ) : (
          <div className="space-y-4">
            <p className="text-sm">
              {q.data.overdue} overdue (limit {q.data.limit_days} days
              {q.data.privileged ? ', privileged' : ''}).
            </p>
            <FindingList
              findings={q.data.findings}
              none="No credential is past its rotation limit."
            />
            <ul className="divide-y divide-border rounded-md border border-border text-sm">
              {q.data.credentials.map((c) => (
                <li key={c.credential_id} className="flex justify-between gap-3 px-3 py-2">
                  <span>
                    {c.type} <span className="text-muted">{c.credential_id}</span>
                  </span>
                  <span className="text-muted">
                    {c.age_days === null ? 'age unknown' : `${c.age_days} days old`} · {c.state}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        ))}
    </Loading>
  )
}

function OrphanTab({ id }: { id: string }) {
  const q = useIdentityOrphan(id)
  return (
    <Loading q={q}>
      {q.data &&
        (!q.data.applicable ? (
          <p className="text-sm text-muted">
            Machines and AI agents are not people, so they are never matched to the HR roster.
          </p>
        ) : (
          <div className="space-y-4">
            {!q.data.roster_loaded ? (
              <Unknown>
                No HR roster has been imported, so this could not be judged. That is not a clear
                result.
              </Unknown>
            ) : q.data.ambiguous ? (
              <Unknown>
                Two roster records name this account and disagree about whether the person left, so
                it was not judged.
              </Unknown>
            ) : (
              <FindingList
                findings={q.data.findings}
                none={
                  q.data.matched
                    ? 'The account belongs to an employee, and the roster and the account agree.'
                    : 'No finding.'
                }
              />
            )}
            {q.data.person && (
              <p className="text-sm text-muted">
                Matched to roster record {q.data.person.employee_id}
                {q.data.person.department ? `, ${q.data.person.department}` : ''}:{' '}
                {q.data.person.status.replace('_', ' ')}
                {q.data.person.end_date ? ` since ${formatDate(q.data.person.end_date)}` : ''}.
              </p>
            )}
          </div>
        ))}
    </Loading>
  )
}

function SharedTab({ id }: { id: string }) {
  const q = useIdentityShared(id)
  return (
    <Loading q={q}>
      {q.data &&
        (!q.data.applicable ? (
          <p className="text-sm text-muted">
            Machines and AI agents are expected to run from many hosts, so they are never judged as
            shared.
          </p>
        ) : (
          <div className="space-y-4">
            <FindingList
              findings={q.data.findings}
              none="No sign of sharing: the name is not generic and devices are normal."
            />
            {q.data.host_data_ambiguous ? (
              <Unknown>
                The same login exists in more than one source, so its sign-ins were not matched to
                this account.
              </Unknown>
            ) : !q.data.host_data ? (
              <Unknown>
                There are no sign-in events with a device, so use from many hosts could not be
                checked.
              </Unknown>
            ) : (
              <p className="text-sm text-muted">
                Most devices seen in one day: {q.data.peak_hosts}.
              </p>
            )}
          </div>
        ))}
    </Loading>
  )
}

export function IdentityDrawer({
  identity,
  onClose,
}: {
  identity: IdentityItem | null
  onClose: () => void
}) {
  const [tab, setTab] = useState('summary')
  const id = identity?.id ?? null
  return (
    <Dialog
      side
      open={identity !== null}
      onOpenChange={(open) => {
        if (!open) {
          setTab('summary')
          onClose()
        }
      }}
      title={identity?.name ?? 'Identity'}
      description={identity ? `${identity.source} · ${identity.external_id}` : undefined}
    >
      {id && (
        <Tabs
          label="Identity details"
          value={tab}
          onValueChange={setTab}
          tabs={[
            { value: 'summary', label: 'Summary', content: <Summary id={id} /> },
            { value: 'risk', label: 'Risk score', content: <RiskTab id={id} /> },
            { value: 'mfa', label: 'MFA', content: <MfaTab id={id} /> },
            { value: 'permissions', label: 'Permissions', content: <PermissionsTab id={id} /> },
            { value: 'roles', label: 'Admin roles', content: <RolesTab id={id} /> },
            { value: 'credentials', label: 'Credentials', content: <CredentialsTab id={id} /> },
            { value: 'shared', label: 'Sharing', content: <SharedTab id={id} /> },
            { value: 'orphan', label: 'HR match', content: <OrphanTab id={id} /> },
          ]}
        />
      )}
    </Dialog>
  )
}
