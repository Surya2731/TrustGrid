import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import { makeUser } from '@/test/fixtures'
import { renderApp, signedInAs } from '@/test/render'
import { API, server } from '@/test/server'

const page = (items: unknown[], total = items.length) =>
  HttpResponse.json({ items, total, page: 1, page_size: 25 })
const who = {
  identity_id: 'i1',
  name: 'Nick Admin',
  external_id: 'nick@x.test',
  source: 'idp',
  enabled: true,
}

describe('risk findings', () => {
  beforeEach(() => {
    signedInAs(makeUser('analyst'))
    server.use(
      http.get(`${API}/organizations`, () => HttpResponse.json({ items: [], total: 0 })),
      http.get(`${API}/identities/reuse-summary`, () =>
        HttpResponse.json({
          fingerprints_loaded: true,
          fingerprinted: 10,
          groups: 1,
          identities_affected: 2,
          by_rule: {},
          by_severity: {},
        }),
      ),
      http.get(`${API}/identities/reused-credentials`, () =>
        page([
          {
            ...who,
            privileged: false,
            credential_id: 'key-9',
            type: 'access_key',
            environment: 'production',
            rule: 'credential.reused_across_environments',
            severity: 'high',
            fingerprint: 'ab12cd34ef56',
            reason: 'The same secret is held in production and staging',
            recommendation: 'Issue a separate credential for each environment',
            shared_with: [
              {
                identity_id: 'i2',
                name: 'CI Staging',
                external_id: 'ci-s',
                source: 'aws',
                environment: 'staging',
              },
            ],
          },
        ]),
      ),
      http.get(`${API}/identities/standing-admins`, () =>
        page([
          {
            ...who,
            identity_class: 'human',
            break_glass: false,
            severity: 'high',
            findings: [
              {
                role: 'Global Administrator',
                scope: '',
                severity: 'high',
                reason: 'Standing administrator role, never used',
                recommendation: 'Remove it or make it time-bound',
              },
            ],
          },
        ]),
      ),
      http.get(`${API}/identities/overdue-credentials`, () =>
        page([
          {
            ...who,
            privileged: true,
            credential_id: 'key-1',
            type: 'access_key',
            severity: 'high',
            age_days: 120,
            limit_days: 90,
            reason: 'Access key is 120 days old',
            recommendation: 'Rotate it',
          },
        ]),
      ),
      http.get(`${API}/identities/shared-accounts`, () =>
        page([
          {
            ...who,
            name: 'admin',
            external_id: 'admin',
            privileged: false,
            rule: 'shared.generic_name',
            severity: 'medium',
            reason: 'Generic name',
            recommendation: 'Use named accounts',
            evidence: {},
          },
        ]),
      ),
    )
  })

  it('opens on the highest-risk identities, with the score and the biggest reason', async () => {
    const seen: URLSearchParams[] = []
    server.use(
      http.get(`${API}/identities/risk`, ({ request }) => {
        seen.push(new URL(request.url).searchParams)
        return page([
          {
            ...who,
            identity_class: 'human',
            score: 78,
            level: 'critical',
            top_category: 'mfa',
            top_reason: 'No MFA for a privileged identity',
          },
        ])
      }),
    )
    renderApp('/findings')
    const table = await screen.findByRole('table', { name: 'Highest risk identities' })
    expect(
      within(table).getByText('Score 78: No MFA for a privileged identity'),
    ).toBeInTheDocument()
    expect(within(table).getByText('critical')).toBeInTheDocument()
    await userEvent.setup().selectOptions(screen.getByLabelText('Level'), 'critical')
    await vi.waitFor(() => expect(seen.at(-1)?.get('level')).toBe('critical'))
  })

  it('lists MFA gaps worst first with the reason and what to do', async () => {
    server.use(
      http.get(`${API}/identities/mfa-gaps`, () =>
        page([
          {
            ...who,
            privileged: true,
            rule: 'mfa.none',
            severity: 'high',
            best_method: null,
            reason: 'No MFA for a privileged identity',
            recommendation: 'Enrol a security key',
          },
        ]),
      ),
    )
    renderApp('/findings?tab=mfa')
    const table = await screen.findByRole('table', { name: 'MFA gaps' })
    expect(within(table).getByText('No MFA for a privileged identity')).toBeInTheDocument()
    expect(within(table).getByText('Enrol a security key')).toBeInTheDocument()
    expect(within(table).getByText('privileged')).toBeInTheDocument()
    expect(within(table).getByRole('link', { name: 'Nick Admin' })).toHaveAttribute(
      'href',
      '/identities?search=nick%40x.test',
    )
  })

  it('switches between finding types and passes the severity filter on', async () => {
    const seen: URLSearchParams[] = []
    server.use(
      http.get(`${API}/identities/mfa-gaps`, ({ request }) => {
        seen.push(new URL(request.url).searchParams)
        return page([])
      }),
    )
    renderApp('/findings?tab=mfa')
    const user = userEvent.setup()
    expect(await screen.findByText('No identity has missing or weak MFA.')).toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Severity'), 'high')
    await vi.waitFor(() => expect(seen.at(-1)?.get('severity')).toBe('high'))
    await user.click(screen.getByRole('tab', { name: /Credentials/ }))
    expect(await screen.findByText('Access key is 120 days old')).toBeInTheDocument()
    await user.click(screen.getByRole('tab', { name: /Admin roles/ }))
    expect(await screen.findByText('Standing administrator role, never used')).toBeInTheDocument()
    await user.click(screen.getByRole('tab', { name: /Shared accounts/ }))
    expect(await screen.findByText('Generic name')).toBeInTheDocument()
  })

  it('IDN-12 lists orphaned accounts, worst first, and offers the critical filter', async () => {
    const seen: URLSearchParams[] = []
    server.use(
      http.get(`${API}/identities/orphaned-accounts`, ({ request }) => {
        seen.push(new URL(request.url).searchParams)
        return page([
          {
            ...who,
            name: 'Dana Whitfield',
            external_id: 'dana@x.test',
            privileged: true,
            department: 'Finance',
            rule: 'orphan.departed_active',
            severity: 'critical',
            reason: 'The HR roster says the person left 21 days ago, but the account is enabled',
            recommendation: 'Disable the account now',
            evidence: {},
          },
        ])
      }),
    )
    renderApp('/findings?tab=orphaned')
    const table = await screen.findByRole('table', { name: 'Orphaned accounts' })
    expect(within(table).getByText(/left 21 days ago/)).toBeInTheDocument()
    expect(within(table).getByText('critical')).toBeInTheDocument()
    expect(within(table).getByText('privileged')).toBeInTheDocument()
    expect(within(table).getByText('Disable the account now')).toBeInTheDocument()
    await userEvent.setup().selectOptions(screen.getByLabelText('Severity'), 'critical')
    await vi.waitFor(() => expect(seen.at(-1)?.get('severity')).toBe('critical'))
  })

  it('IDN-12 says to import a roster, not that all is well, when there is none', async () => {
    server.use(
      http.get(`${API}/identities/orphaned-accounts`, () => page([])),
      http.get(`${API}/identities/orphan-summary`, () =>
        HttpResponse.json({
          applicable: 100,
          roster_loaded: false,
          roster_records: 0,
          matched: 0,
          ambiguous: 0,
          flagged: 0,
          departed_enabled: 0,
          by_rule: {},
          by_severity: { critical: 0, high: 0, medium: 0 },
        }),
      ),
    )
    renderApp('/findings?tab=orphaned')
    expect(await screen.findByText(/No HR roster has been imported/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Import an HR roster' })).toHaveAttribute(
      'href',
      '/import',
    )
  })

  it('has no accessibility violations a script can find', async () => {
    server.use(
      http.get(`${API}/identities/mfa-gaps`, () =>
        page([
          {
            ...who,
            privileged: false,
            rule: 'mfa.weak',
            severity: 'low',
            best_method: 'sms',
            reason: 'SMS only',
            recommendation: 'Use an app',
          },
        ]),
      ),
    )
    const { container } = renderApp('/findings?tab=mfa')
    await screen.findByText('SMS only')
    expect(await axe(container)).toHaveNoViolations()
  })

  it('shows a reused credential with where else it is held, never more than the start of the hash', async () => {
    renderApp('/findings?tab=reused')
    const table = await screen.findByRole('table', { name: 'Reused credentials' })
    expect(within(table).getByText(/held in production and staging/)).toBeInTheDocument()
    expect(within(table).getByText(/hash ab12cd34ef56…/)).toBeInTheDocument()
    expect(within(table).getByText(/Also held by CI Staging \(staging\)/)).toBeInTheDocument()
    expect(
      within(table).getByText('Issue a separate credential for each environment'),
    ).toBeInTheDocument()
  })

  it('says no credential has a fingerprint instead of claiming nothing is reused', async () => {
    server.use(
      http.get(`${API}/identities/reuse-summary`, () =>
        HttpResponse.json({
          fingerprints_loaded: false,
          fingerprinted: 0,
          groups: 0,
          identities_affected: 0,
          by_rule: {},
          by_severity: {},
        }),
      ),
      http.get(`${API}/identities/reused-credentials`, () => page([])),
    )
    renderApp('/findings?tab=reused')
    expect(await screen.findByText(/none were compared: that is unknown, not clean/)).toBeVisible()
    expect(screen.getByRole('link', { name: 'Import credentials' })).toHaveAttribute(
      'href',
      '/import',
    )
  })
})
