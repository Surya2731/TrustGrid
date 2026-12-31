import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { MemoryRouter } from 'react-router-dom'
import type { CurrentUser } from '@/api/types'
import { session } from '@/api/client'
import type { components } from '@/api/schema'
import { App } from '@/App'
import { AuthProvider } from '@/auth/AuthProvider'
import { API, server } from './server'

/** Make the server treat the browser as signed in (a refresh cookie works) as this user. */
export const signedInAs = (user: CurrentUser, token = 'access-token-1') => {
  server.use(
    http.post(`${API}/auth/refresh`, () =>
      HttpResponse.json({
        access_token: token,
        refresh_token: 'never-used',
        token_type: 'bearer',
        expires_in: 900,
      }),
    ),
    http.get(`${API}/users/me`, () => HttpResponse.json(user)),
  )
}

export function renderApp(route = '/') {
  session.setToken(null)
  session.setOrganization(null)
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } })
  return {
    queryClient,
    ...render(
      <QueryClientProvider client={queryClient}>
        <MemoryRouter initialEntries={[route]}>
          <AuthProvider>
            <App />
          </AuthProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    ),
  }
}

/** Handlers for the summaries the overview reads, with small believable numbers. */
export const overviewHandlers = () => [
  http.get(`${API}/identities`, ({ request }) => {
    const stale = new URL(request.url).searchParams.get('stale')
    return HttpResponse.json({ items: [], total: stale ? 7 : 120, page: 1, page_size: 1 })
  }),
  http.get(`${API}/identities/mfa-summary`, () =>
    HttpResponse.json({
      applicable: 100,
      known: 90,
      unknown: 10,
      with_mfa: 70,
      without_mfa: 20,
      coverage_percent: 77.8,
      reported_percent: 90,
      by_method: { totp: 50 },
      by_strength: { phishing_resistant: 20, standard: 50, weak: 20, none: 10 },
    }),
  ),
  http.get(`${API}/identities/permission-summary`, () =>
    HttpResponse.json({
      window_days: 90,
      identities: 120,
      with_grants: 100,
      usage_reported: 90,
      excessive: 40,
      percent_excessive: 40,
      by_severity: { critical: 2, high: 5, medium: 20, low: 13 },
      by_class: {},
      grants: {},
    }),
  ),
  http.get(`${API}/identities/shared-summary`, () =>
    HttpResponse.json({
      applicable: 100,
      flagged: 6,
      by_rule: {},
      by_severity: { high: 1, medium: 4, low: 1 },
      with_host_data: 60,
      host_data_percent: 60,
      hosts_threshold: 5,
      window_hours: 24,
      lookback_days: 30,
    }),
  ),
  http.get(`${API}/identities/escalation-summary`, () =>
    HttpResponse.json({
      identities: 100,
      with_path: 6,
      already_admin: 4,
      no_path: 80,
      too_long: 0,
      unknown: 10,
      shortest: 2,
      longest: 5,
      links_loaded: true,
      max_depth: 12,
      graph_nodes: 30,
      graph_edges: 40,
    }),
  ),
  http.get(`${API}/integrations/summary`, () =>
    HttpResponse.json({
      total: 40,
      enabled: 38,
      vendors: 30,
      by_risk: { unknown: 4, low: 12, medium: 10, high: 8, critical: 6 },
      by_kind: {
        oauth_app: 30,
        api_key: 6,
        service_principal: 2,
        connector: 1,
        webhook: 1,
        other: 0,
      },
      scopes_total: 90,
      scopes_unrecognised: 5,
      owner_recorded: 33,
      usage_reported: 39,
      flagged: 17,
      findings_by_rule: {
        'integration.no_owner': 7,
        'integration.owner_departed': 2,
        'integration.dormant': 6,
        'integration.high_risk_scope': 14,
        'integration.over_scoped': 3,
      },
      roster_loaded: true,
    }),
  ),
  http.get(`${API}/identities/orphan-summary`, () =>
    HttpResponse.json({
      applicable: 100,
      roster_loaded: true,
      roster_records: 90,
      matched: 88,
      ambiguous: 0,
      flagged: 14,
      departed_enabled: 3,
      by_rule: { 'orphan.departed_active': 3, 'orphan.no_hr_match': 11 },
      by_severity: { critical: 3, high: 1, medium: 10 },
    }),
  ),
  http.get(`${API}/identities/risk-summary`, () =>
    HttpResponse.json({
      identities: 120,
      score: 23,
      by_level: { none: 70, low: 20, medium: 18, high: 8, critical: 4 },
      at_risk: 30,
      at_risk_percent: 25,
      by_category: { mfa: 20, roles: 4 },
      weights: {
        mfa: 30,
        roles: 30,
        credentials: 20,
        permissions: 20,
        stale: 15,
        shared: 15,
        orphaned: 40,
      },
    }),
  ),
  http.get(`${API}/identities/overdue-credentials`, () =>
    HttpResponse.json({ items: [], total: 9, page: 1, page_size: 1 }),
  ),
  http.get(`${API}/identities/standing-admins`, () =>
    HttpResponse.json({ items: [], total: 4, page: 1, page_size: 1 }),
  ),
  http.get(`${API}/identities/mfa-gaps`, () =>
    HttpResponse.json({ items: [], total: 3, page: 1, page_size: 1 }),
  ),
  http.get(`${API}/incidents/metrics`, () =>
    HttpResponse.json({
      open_incidents: 3,
      open_critical: 1,
      unassigned: 2,
      open_alerts: 11,
      mttd_minutes: 42,
      mttr_minutes: 200,
      detected: 5,
      contained: 4,
      weeks: [
        {
          week_start: '2026-11-30T00:00:00Z',
          incidents: 3,
          mttd_minutes: 60,
          mttr_minutes: 260,
        },
        {
          week_start: '2026-12-07T00:00:00Z',
          incidents: 0,
          mttd_minutes: null,
          mttr_minutes: null,
        },
        {
          week_start: '2026-12-14T00:00:00Z',
          incidents: 2,
          mttd_minutes: 15,
          mttr_minutes: 20,
        },
      ],
    } satisfies components['schemas']['IncidentMetrics']),
  ),
  http.get(`${API}/supply/projects`, () =>
    HttpResponse.json({
      items: [
        {
          id: 'app-1',
          organization_id: 'org-a',
          name: 'web-shop',
          manifest: 'package-lock.json',
          kind: 'package_lock',
          ecosystem: 'npm',
          owner: 'ana@example.test',
          packages: 40,
          direct: 8,
          unpinned: 1,
          findings: 2,
          worst_severity: 'high',
          complete: true,
          incomplete_reason: null,
          problem_count: 0,
          updated_at: '2026-12-01T10:00:00Z',
          synthetic: true,
        },
      ],
      packages: 40,
      affected_projects: 1,
      advisory_problems: 0,
    } satisfies components['schemas']['SupplyProjectList']),
  ),
  http.get(`${API}/organizations`, () =>
    HttpResponse.json({
      items: [
        { id: 'org-a', name: 'Northwind Traders', active: true, identities: 10, created_at: null },
        { id: 'org-b', name: 'Contoso Health', active: true, identities: 20, created_at: null },
      ],
      total: 2,
    }),
  ),
]
