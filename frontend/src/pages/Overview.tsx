import type { ReactNode } from 'react'
import { Link } from 'react-router-dom'
import {
  useEscalationSummary,
  useIdentities,
  useIntegrationSummary,
  useMfaGaps,
  useMfaSummary,
  useOrphanSummary,
  useOverdueCredentials,
  usePermissionSummary,
  useRiskSummary,
  useSharedSummary,
  useStandingAdmins,
} from '@/api/queries'
import { useSupplyProjects } from '@/api/supply'
import { useAuth } from '@/auth/AuthProvider'
import { Card, PageHeader } from '@/components/ui/Card'
import { Skeleton } from '@/components/ui/States'
import { percent, pluralize } from '@/lib/format'
import { durationText } from './incidents/text'
import { Charts } from './overview/Charts'
import { Tile } from './overview/Tile'
import { Trend } from './overview/Trend'
import { noIncidents, useIncidentMetrics } from './overview/metrics'
import { unreadText } from './supply/text'

function Group({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section aria-label={title} className="mb-6">
      <h2 className="mb-2 text-sm font-semibold">{title}</h2>
      {children}
    </section>
  )
}

export function OverviewPage() {
  const { can } = useAuth()
  const incidents = can('incidents.read')
  const supply = can('supply.read')

  const all = useIdentities({ page_size: 1 })
  const stale = useIdentities({ page_size: 1, stale: true })
  const mfa = useMfaSummary()
  const permissions = usePermissionSummary()
  const shared = useSharedSummary()
  const orphans = useOrphanSummary()
  const paths = useEscalationSummary()
  const apps = useIntegrationSummary()
  const overdue = useOverdueCredentials({ page_size: 1 })
  const standing = useStandingAdmins({ page_size: 1 })
  const gaps = useMfaGaps({ page_size: 1, severity: 'high' })
  const risk = useRiskSummary()
  // Not asked for at all without the permission: the server would refuse, and log the refusal.
  const metrics = useIncidentMetrics(incidents)
  const projects = useSupplyProjects(supply)

  const empty = all.isSuccess && all.data.total === 0
  const m = metrics.data
  const quiet = m !== undefined && noIncidents(m)
  const followed = paths.data && (paths.data.links_loaded || paths.data.with_path > 0)

  return (
    <>
      <PageHeader
        title="Overview"
        description="Where identity trust is weakest right now. Every figure is judged against today."
      />
      {empty && (
        <Card className="mb-6">
          <p className="text-sm">
            There is no data yet.{' '}
            {can('imports.write') ? (
              <>
                <Link className="text-accent underline" to="/import">
                  Import identities
                </Link>{' '}
                or load the demo with <code>make demo</code>.
              </>
            ) : (
              'Your administrator has to import identities first.'
            )}
          </p>
        </Card>
      )}
      <Group title="Key figures">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          <Tile
            label="Organization risk score"
            meaning="Identity risk from 0 (nothing found) to 100, over every check."
            loads={[risk]}
            figure={
              risk.data
                ? {
                    value: risk.data.score === null ? null : String(risk.data.score),
                    note:
                      risk.data.at_risk_percent === null
                        ? 'No identities to score'
                        : `${percent(risk.data.at_risk_percent)} of identities at medium risk or worse`,
                    to: '/findings?tab=risk',
                    tone: (risk.data.score ?? 0) >= 25 ? 'danger' : undefined,
                  }
                : null
            }
          />
          <Tile
            label="Stale accounts"
            meaning="Doors left open: still enabled, but nobody uses them."
            loads={[all, stale]}
            figure={
              all.data && stale.data
                ? {
                    value: all.data.total === 0 ? null : stale.data.total.toLocaleString(),
                    note: 'Enabled, unused for 60+ days',
                    to: '/identities?stale=true',
                    tone: 'warn',
                  }
                : null
            }
          />
          <Tile
            label="Risky integrations"
            meaning="Connected apps and keys with something wrong: no owner, unused, or too much access."
            loads={[apps]}
            figure={
              apps.data
                ? {
                    value: apps.data.total === 0 ? null : apps.data.flagged.toLocaleString(),
                    note:
                      apps.data.total === 0
                        ? 'No integrations imported'
                        : `Of ${apps.data.total.toLocaleString()} integrations`,
                    to: '/integrations?flagged=true',
                    tone: apps.data.flagged > 0 ? 'warn' : undefined,
                  }
                : null
            }
          />
          {incidents && (
            <>
              <Tile
                label="Open incidents"
                meaning="Attacks or misuse being worked on: not closed yet, contained ones too."
                loads={[metrics]}
                figure={
                  m
                    ? {
                        value: quiet ? null : m.open_incidents.toLocaleString(),
                        note: quiet
                          ? `No incident recorded in the last ${pluralize(m.weeks.length, 'week')}, and no alert open now`
                          : `${m.open_critical.toLocaleString()} critical, ${m.unassigned.toLocaleString()} with nobody assigned`,
                        to: '/incidents',
                        tone: m.open_critical > 0 ? 'danger' : undefined,
                      }
                    : null
                }
              />
              <Tile
                label="Time to detect"
                meaning="From the start of an attack to the first alert. Lower is better."
                loads={[metrics]}
                figure={
                  m
                    ? {
                        value: m.mttd_minutes === null ? null : durationText(m.mttd_minutes),
                        note:
                          m.mttd_minutes === null
                            ? 'No detected incident to average'
                            : `Average of ${pluralize(m.detected, 'incident')}`,
                        to: '/incidents',
                      }
                    : null
                }
              />
              <Tile
                label="Time to contain"
                meaning="From the first alert until the attack was stopped. Lower is better."
                loads={[metrics]}
                figure={
                  m
                    ? {
                        value: m.mttr_minutes === null ? null : durationText(m.mttr_minutes),
                        note:
                          m.mttr_minutes === null
                            ? 'No contained incident to average'
                            : `Average of ${pluralize(m.contained, 'incident')}`,
                        to: '/incidents',
                      }
                    : null
                }
              />
            </>
          )}
        </div>
      </Group>

      {incidents && (
        <Card
          title={
            m
              ? `Detection and response, last ${pluralize(m.weeks.length, 'week')}`
              : 'Detection and response'
          }
          className="mb-6"
        >
          {m && !metrics.isError ? (
            <Trend weeks={m.weeks} />
          ) : metrics.isError ? (
            <p className="text-sm text-muted">
              Not shown, because its figures did not load. Load them again on “Time to detect”.
            </p>
          ) : (
            <Skeleton rows={4} label="Loading the weekly trend" />
          )}
        </Card>
      )}

      {supply && empty && (
        <Group title="Behind the figures">
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            <SupplyTile projects={projects} />
          </div>
        </Group>
      )}
      {!empty && (
        <>
          <Group title="Behind the figures">
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
              <Tile
                label="Identities"
                loads={[all]}
                figure={
                  all.data ? { value: all.data.total.toLocaleString(), to: '/identities' } : null
                }
              />
              <Tile
                label="MFA coverage"
                loads={[mfa]}
                figure={
                  mfa.data
                    ? {
                        value:
                          mfa.data.coverage_percent === null
                            ? null
                            : percent(mfa.data.coverage_percent),
                        note: `${percent(mfa.data.reported_percent)} of identities report MFA data`,
                        to: '/findings?tab=mfa',
                      }
                    : null
                }
              />
              <Tile
                label="Excess permissions"
                loads={[permissions]}
                figure={
                  permissions.data
                    ? {
                        value:
                          permissions.data.percent_excessive === null
                            ? null
                            : percent(permissions.data.percent_excessive),
                        note: 'Of identities with permissions',
                        to: '/identities',
                        tone: 'danger',
                      }
                    : null
                }
              />
              <Tile
                label="Standing admin roles"
                loads={[standing]}
                figure={
                  standing.data
                    ? {
                        value: standing.data.total.toLocaleString(),
                        note: 'Administrator roles with no expiry',
                        to: '/findings?tab=admins',
                        tone: 'danger',
                      }
                    : null
                }
              />
              <Tile
                label="Overdue credentials"
                loads={[overdue]}
                figure={
                  overdue.data
                    ? {
                        value: overdue.data.total.toLocaleString(),
                        note: 'Keys and tokens past their rotation limit',
                        to: '/findings?tab=credentials',
                        tone: 'warn',
                      }
                    : null
                }
              />
              <Tile
                label="Shared accounts"
                loads={[shared]}
                figure={
                  shared.data
                    ? {
                        value: shared.data.flagged.toLocaleString(),
                        note: `${percent(shared.data.host_data_percent)} have sign-in data to judge`,
                        to: '/findings?tab=shared',
                        tone: 'warn',
                      }
                    : null
                }
              />
              <Tile
                label="Orphaned accounts"
                loads={[orphans]}
                figure={
                  orphans.data
                    ? {
                        value: orphans.data.roster_loaded
                          ? orphans.data.flagged.toLocaleString()
                          : '—',
                        note: orphans.data.roster_loaded
                          ? `${orphans.data.departed_enabled.toLocaleString()} belong to people who left and are still enabled`
                          : 'No HR roster imported: unknown, not clean. Import one.',
                        to: orphans.data.roster_loaded ? '/findings?tab=orphaned' : '/import',
                        tone: 'danger',
                      }
                    : null
                }
              />
              <Tile
                label="Paths to admin"
                loads={[paths]}
                figure={
                  paths.data
                    ? {
                        value: followed ? paths.data.with_path.toLocaleString() : '—',
                        note: followed
                          ? `${paths.data.already_admin.toLocaleString()} already hold administrator access`
                          : 'No group data imported: only direct roles and permissions were followed',
                        to: '/paths',
                        tone: 'danger',
                      }
                    : null
                }
              />
              <Tile
                label="Integrations"
                loads={[apps]}
                figure={
                  apps.data
                    ? {
                        value: apps.data.total === 0 ? null : apps.data.total.toLocaleString(),
                        note: `${apps.data.flagged} have findings; ${(apps.data.by_risk.critical ?? 0) + (apps.data.by_risk.high ?? 0)} hold high-risk scopes`,
                        to: '/integrations',
                        tone: 'warn',
                      }
                    : null
                }
              />
              <Tile
                label="High MFA gaps"
                loads={[gaps]}
                figure={
                  gaps.data
                    ? {
                        value: gaps.data.total.toLocaleString(),
                        note: 'Privileged identities without strong MFA',
                        to: '/findings?tab=mfa',
                        tone: 'danger',
                      }
                    : null
                }
              />
              {supply && <SupplyTile projects={projects} />}
            </div>
          </Group>
          <Charts mfa={mfa} risk={risk} permissions={permissions} />
        </>
      )}
    </>
  )
}

function SupplyTile({ projects }: { projects: ReturnType<typeof useSupplyProjects> }) {
  const data = projects.data
  const incomplete = data?.items.filter((p) => !p.complete).length ?? 0
  const unread = data?.advisory_problems ?? 0
  const gaps = [
    incomplete > 0 &&
      `${pluralize(incomplete, 'list')} ${incomplete === 1 ? 'is' : 'are'} incomplete`,
    unread > 0 && unreadText(unread),
  ].filter(Boolean)
  return (
    <Tile
      label="Applications with bad packages"
      loads={[projects]}
      figure={
        data
          ? {
              value: data.items.length === 0 ? null : data.affected_projects.toLocaleString(),
              note:
                data.items.length === 0
                  ? 'No dependency list loaded: unknown, not clean'
                  : gaps.length > 0
                    ? `Of ${data.items.length.toLocaleString()} looked at. Not everything could be checked: ${gaps.join(', ')}`
                    : `Of ${data.items.length.toLocaleString()} checked for vulnerable and malicious packages`,
              to: '/supply-chain',
              tone: data.affected_projects > 0 ? 'danger' : undefined,
            }
          : null
      }
    />
  )
}
