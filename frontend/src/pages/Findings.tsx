import { Link, useSearchParams } from 'react-router-dom'
import {
  useMfaGaps,
  useOrphanedAccounts,
  useOrphanSummary,
  useOverdueCredentials,
  useReusedCredentials,
  useReuseSummary,
  useRiskRanking,
  useSharedAccounts,
  useStandingAdmins,
} from '@/api/queries'
import type { Query } from '@/api/client'
import { ExportButton } from '@/components/ExportButton'
import { SeverityBadge, Badge } from '@/components/ui/Badge'
import { PageHeader } from '@/components/ui/Card'
import { SelectField } from '@/components/ui/Field'
import { Pagination } from '@/components/ui/Pagination'
import { EmptyState, ErrorState, Skeleton } from '@/components/ui/States'
import { Table, Td, Th } from '@/components/ui/Table'
import { Tabs } from '@/components/ui/Tabs'

const PAGE_SIZE = 25

interface Row {
  key: string
  name: string
  external_id: string
  source: string
  severity: string
  what: string
  detail: string
  privileged?: boolean
}

interface Hook {
  isPending: boolean
  isError: boolean
  error: unknown
  refetch: () => unknown
  data?: { total: number }
}

function Section({
  hook,
  rows,
  page,
  onPage,
  empty,
  label,
}: {
  hook: Hook
  rows: Row[]
  page: number
  onPage: (p: number) => void
  empty: React.ReactNode
  label: string
}) {
  if (hook.isPending) return <Skeleton rows={6} label={`Loading ${label}`} />
  if (hook.isError) return <ErrorState error={hook.error} onRetry={() => void hook.refetch()} />
  if (rows.length === 0) return <EmptyState title="Nothing to show">{empty}</EmptyState>
  return (
    <>
      <Table label={label}>
        <thead>
          <tr>
            <Th>Identity</Th>
            <Th>Severity</Th>
            <Th>Finding</Th>
            <Th>What to do</Th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.key} className="hover:bg-surface-2">
              <Td>
                <Link
                  to={`/identities?search=${encodeURIComponent(r.external_id)}`}
                  className="font-medium text-accent hover:underline"
                >
                  {r.name}
                </Link>
                <div className="text-xs text-muted">
                  {r.source} · {r.external_id}{' '}
                  {r.privileged && <Badge tone="danger">privileged</Badge>}
                </div>
              </Td>
              <Td>
                <SeverityBadge severity={r.severity} />
              </Td>
              <Td>{r.what}</Td>
              <Td className="text-muted">{r.detail}</Td>
            </tr>
          ))}
        </tbody>
      </Table>
      <Pagination page={page} pageSize={PAGE_SIZE} total={hook.data?.total ?? 0} onPage={onPage} />
    </>
  )
}

export function FindingsPage() {
  const [params, setParams] = useSearchParams()
  const tab = params.get('tab') ?? 'risk'
  const page = Math.max(1, Number(params.get('page') ?? 1) || 1)
  const severity = params.get('severity') ?? ''
  const change = (changes: Record<string, string | null>) => {
    const next = new URLSearchParams(params)
    for (const [k, v] of Object.entries(changes)) {
      if (v) next.set(k, v)
      else next.delete(k)
    }
    if (!('page' in changes)) next.delete('page')
    setParams(next, { replace: true })
  }
  const q: Query = { page, page_size: PAGE_SIZE, severity: severity || undefined }

  const risk = useRiskRanking(
    tab === 'risk'
      ? { page, page_size: PAGE_SIZE, level: severity || undefined }
      : { page_size: 1 },
  )
  const mfa = useMfaGaps(tab === 'mfa' ? q : { page_size: 1 })
  const admins = useStandingAdmins(tab === 'admins' ? q : { page_size: 1 })
  const credentials = useOverdueCredentials(tab === 'credentials' ? q : { page_size: 1 })
  const shared = useSharedAccounts(tab === 'shared' ? q : { page_size: 1 })
  const orphaned = useOrphanedAccounts(tab === 'orphaned' ? q : { page_size: 1 })
  const roster = useOrphanSummary()
  const reused = useReusedCredentials(tab === 'reused' ? q : { page_size: 1 })
  const reuse = useReuseSummary()

  const onPage = (p: number) => change({ page: p === 1 ? null : String(p) })
  const common = { page, onPage }

  return (
    <>
      <PageHeader
        title="Risk findings"
        description="What to fix first, worst first. Identities with no data for a check are not listed: no data is not a gap."
      />
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <SelectField
          label={tab === 'risk' ? 'Level' : 'Severity'}
          className="w-48"
          value={severity}
          onChange={(e) => change({ severity: e.target.value })}
        >
          <option value="">{tab === 'risk' ? 'All levels' : 'All severities'}</option>
          {(tab === 'risk' || tab === 'orphaned') && <option value="critical">Critical</option>}
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </SelectField>
        {/* The server has a file for this list only, not for the other tabs. */}
        {tab === 'risk' && <ExportButton kind="findings" filters={{ severity }} />}
      </div>
      <Tabs
        label="Finding types"
        value={tab}
        onValueChange={(v) => change({ tab: v, page: null })}
        tabs={[
          {
            value: 'risk',
            label: 'Highest risk',
            count: risk.data?.total ?? null,
            content: (
              <Section
                {...common}
                hook={risk}
                label="Highest risk identities"
                empty="No identity has a risk score above zero."
                rows={(risk.data?.items ?? []).map((i) => ({
                  key: i.identity_id,
                  name: i.name,
                  external_id: i.external_id,
                  source: i.source,
                  severity: i.level,
                  what: `Score ${i.score}: ${i.top_reason ?? 'see the identity'}`,
                  detail: 'Open the identity and read its Risk score tab',
                }))}
              />
            ),
          },
          {
            value: 'mfa',
            label: 'MFA gaps',
            count: mfa.data?.total ?? null,
            content: (
              <Section
                {...common}
                hook={mfa}
                label="MFA gaps"
                empty="No identity has missing or weak MFA."
                rows={(mfa.data?.items ?? []).map((i) => ({
                  key: `${i.identity_id}|${i.rule}`,
                  name: i.name,
                  external_id: i.external_id,
                  source: i.source,
                  severity: i.severity,
                  what: i.reason,
                  detail: i.recommendation,
                  privileged: i.privileged,
                }))}
              />
            ),
          },
          {
            value: 'admins',
            label: 'Admin roles',
            count: admins.data?.total ?? null,
            content: (
              <Section
                {...common}
                hook={admins}
                label="Standing administrator roles"
                empty="No administrator role is standing, unused or too long-lived."
                rows={(admins.data?.items ?? []).flatMap((i) =>
                  i.findings.map((f, n) => ({
                    key: `${i.identity_id}|${f.role}|${f.scope}|${n}`,
                    name: i.name,
                    external_id: i.external_id,
                    source: i.source,
                    severity: f.severity,
                    what: f.reason,
                    detail: f.recommendation,
                  })),
                )}
              />
            ),
          },
          {
            value: 'credentials',
            label: 'Credentials',
            count: credentials.data?.total ?? null,
            content: (
              <Section
                {...common}
                hook={credentials}
                label="Overdue credentials"
                empty="No key, token or certificate is past its rotation limit."
                rows={(credentials.data?.items ?? []).map((i) => ({
                  key: `${i.identity_id}|${i.credential_id}`,
                  name: i.name,
                  external_id: i.external_id,
                  source: i.source,
                  severity: i.severity,
                  what: i.reason,
                  detail: i.recommendation,
                  privileged: i.privileged,
                }))}
              />
            ),
          },
          {
            value: 'reused',
            label: 'Reused credentials',
            count: reuse.data?.fingerprints_loaded === false ? null : (reused.data?.total ?? null),
            content: (
              <Section
                {...common}
                hook={reused}
                label="Reused credentials"
                empty={
                  reuse.data?.fingerprints_loaded === false ? (
                    <>
                      No credential has a fingerprint, so none were compared: that is unknown, not
                      clean. Add a <code>fingerprint</code> column (a hash of the secret, never the
                      secret) to the keys, tokens and certificates import.{' '}
                      <Link to="/import" className="text-accent hover:underline">
                        Import credentials
                      </Link>
                    </>
                  ) : (
                    'No secret is held more than once.'
                  )
                }
                rows={(reused.data?.items ?? []).map((i) => ({
                  key: `${i.identity_id}|${i.credential_id}`,
                  name: i.name,
                  external_id: i.external_id,
                  source: i.source,
                  severity: i.severity,
                  what: `${i.reason} (${i.credential_id}${i.environment ? `, ${i.environment}` : ''}; hash ${i.fingerprint}…). Also held by ${i.shared_with.map((o) => `${o.name}${o.environment ? ` (${o.environment})` : ''}`).join(', ')}`,
                  detail: i.recommendation,
                  privileged: i.privileged,
                }))}
              />
            ),
          },
          {
            value: 'orphaned',
            label: 'Orphaned accounts',
            count: roster.data?.roster_loaded === false ? null : (orphaned.data?.total ?? null),
            content: (
              <Section
                {...common}
                hook={orphaned}
                label="Orphaned accounts"
                empty={
                  roster.data?.roster_loaded === false ? (
                    <>
                      No HR roster has been imported, so no account was judged: that is unknown, not
                      clean.{' '}
                      <Link to="/import" className="text-accent hover:underline">
                        Import an HR roster
                      </Link>
                    </>
                  ) : (
                    'Every account matches an employee who is still here.'
                  )
                }
                rows={(orphaned.data?.items ?? []).map((i) => ({
                  key: `${i.identity_id}|${i.rule}`,
                  name: i.name,
                  external_id: i.external_id,
                  source: i.source,
                  severity: i.severity,
                  what: i.reason,
                  detail: i.recommendation,
                  privileged: i.privileged,
                }))}
              />
            ),
          },
          {
            value: 'shared',
            label: 'Shared accounts',
            count: shared.data?.total ?? null,
            content: (
              <Section
                {...common}
                hook={shared}
                label="Shared accounts"
                empty="No account looks shared."
                rows={(shared.data?.items ?? []).map((i) => ({
                  key: `${i.identity_id}|${i.rule}`,
                  name: i.name,
                  external_id: i.external_id,
                  source: i.source,
                  severity: i.severity,
                  what: i.reason,
                  detail: i.recommendation,
                  privileged: i.privileged,
                }))}
              />
            ),
          },
        ]}
      />
    </>
  )
}
