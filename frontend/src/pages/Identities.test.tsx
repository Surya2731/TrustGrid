import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { makeIdentity, makeUser } from '@/test/fixtures'
import { renderApp, signedInAs } from '@/test/render'
import { API, server } from '@/test/server'

const flagged = {
  status: 'stale' as const,
  flagged: true,
  severity: 'high' as const,
  days_inactive: 200,
  privileged_basis: 'login contains admin',
  reason: 'Enabled, but unused for 200 days',
}
const all = Array.from({ length: 1000 }, (_, i) =>
  makeIdentity(i, i % 100 === 0 ? { name: `svc-account-${i}`, identity_class: 'machine' } : {}),
)

const serve = (seen: URLSearchParams[] = []) =>
  server.use(
    http.get(`${API}/identities`, ({ request }) => {
      const params = new URL(request.url).searchParams
      seen.push(params)
      const search = params.get('search')?.toLowerCase()
      const size = Number(params.get('page_size') ?? 25)
      const page = Number(params.get('page') ?? 1)
      const matches = all.filter((i) => !search || i.name.toLowerCase().includes(search))
      return HttpResponse.json({
        items: matches.slice((page - 1) * size, page * size),
        total: matches.length,
        page,
        page_size: size,
      })
    }),
  )

describe('UI-03 identity explorer', () => {
  beforeEach(() => signedInAs(makeUser('analyst')))

  it('UI-03-T01 searching for svc shows only the matching rows', async () => {
    const seen: URLSearchParams[] = []
    serve(seen)
    renderApp('/identities')
    await screen.findByText('Person 1')
    await userEvent.setup().type(screen.getByLabelText('Search'), 'svc')
    await vi.waitFor(() => expect(screen.queryByText('Person 1')).not.toBeInTheDocument())
    expect(screen.getAllByRole('row')).toHaveLength(11) // 10 service accounts and the header
    expect(seen.at(-1)?.get('search')).toBe('svc')
  })

  it('UI-03-T02 selecting a row opens a drawer that says why the account is flagged', async () => {
    server.use(
      http.get(`${API}/identities`, () =>
        HttpResponse.json({
          items: [makeIdentity(1, { name: 'Old Admin', hygiene: flagged })],
          total: 1,
          page: 1,
          page_size: 25,
        }),
      ),
      http.get(`${API}/identities/id-1`, () =>
        HttpResponse.json({
          ...makeIdentity(1, { name: 'Old Admin', hygiene: flagged }),
          raw_attributes: {},
        }),
      ),
    )
    renderApp('/identities')
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Open Old Admin' }))
    const drawer = await screen.findByRole('dialog')
    expect(await within(drawer).findByText('Enabled, but unused for 200 days')).toBeInTheDocument()
    expect(
      within(drawer).getByText(/Treated as privileged: login contains admin/),
    ).toBeInTheDocument()
  })

  it('the drawer says unknown, not clear, when there is no MFA data', async () => {
    server.use(
      http.get(`${API}/identities`, () =>
        HttpResponse.json({ items: [makeIdentity(1)], total: 1, page: 1, page_size: 25 }),
      ),
      http.get(`${API}/identities/id-1`, () =>
        HttpResponse.json({ ...makeIdentity(1), raw_attributes: {} }),
      ),
      http.get(`${API}/identities/id-1/mfa`, () =>
        HttpResponse.json({
          identity_id: 'id-1',
          applicable: true,
          state: 'unknown',
          best_method: null,
          privileged: false,
          privileged_basis: null,
          findings: [],
          methods: [],
        }),
      ),
    )
    renderApp('/identities')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Open Person 1' }))
    await user.click(await screen.findByRole('tab', { name: 'MFA' }))
    expect(await screen.findByText(/That is not a gap/)).toBeInTheDocument()
  })

  it('IDN-12 the HR match tab says a leaver still has an account, and what to do', async () => {
    server.use(
      http.get(`${API}/identities`, () =>
        HttpResponse.json({ items: [makeIdentity(1)], total: 1, page: 1, page_size: 25 }),
      ),
      http.get(`${API}/identities/id-1`, () =>
        HttpResponse.json({ ...makeIdentity(1), raw_attributes: {} }),
      ),
      http.get(`${API}/identities/id-1/orphan`, () =>
        HttpResponse.json({
          identity_id: 'id-1',
          applicable: true,
          roster_loaded: true,
          matched: true,
          ambiguous: false,
          flagged: true,
          privileged: true,
          privileged_basis: 'holds an administrator role',
          person: {
            employee_id: 'E-1007',
            status: 'terminated',
            end_date: '2026-11-02T23:59:59Z',
            department: 'Finance',
          },
          findings: [
            {
              rule: 'orphan.departed_active',
              severity: 'critical',
              reason: 'The HR roster says the person left 21 days ago, but the account is enabled',
              recommendation: 'Disable the account now',
              evidence: {},
            },
          ],
        }),
      ),
    )
    renderApp('/identities')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Open Person 1' }))
    await user.click(await screen.findByRole('tab', { name: 'HR match' }))
    expect(await screen.findByText(/left 21 days ago/)).toBeInTheDocument()
    expect(screen.getByText('Disable the account now')).toBeInTheDocument()
    expect(screen.getByText(/E-1007/)).toBeInTheDocument()
    expect(screen.getByText(/Finance/)).toBeInTheDocument()
  })

  it('IDN-12 the HR match tab says unknown, not clear, when there is no roster', async () => {
    server.use(
      http.get(`${API}/identities`, () =>
        HttpResponse.json({ items: [makeIdentity(1)], total: 1, page: 1, page_size: 25 }),
      ),
      http.get(`${API}/identities/id-1`, () =>
        HttpResponse.json({ ...makeIdentity(1), raw_attributes: {} }),
      ),
      http.get(`${API}/identities/id-1/orphan`, () =>
        HttpResponse.json({
          identity_id: 'id-1',
          applicable: true,
          roster_loaded: false,
          matched: false,
          ambiguous: false,
          flagged: false,
          privileged: false,
          privileged_basis: null,
          person: null,
          findings: [],
        }),
      ),
    )
    renderApp('/identities')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Open Person 1' }))
    await user.click(await screen.findByRole('tab', { name: 'HR match' }))
    expect(await screen.findByText(/No HR roster has been imported/)).toBeInTheDocument()
    expect(screen.getByText(/not a clear result/)).toBeInTheDocument()
  })

  it('UI-03-T03 the list opens worst first, in the server order, and can be sorted by name', async () => {
    const seen: URLSearchParams[] = []
    server.use(
      http.get(`${API}/identities`, ({ request }) => {
        const params = new URL(request.url).searchParams
        seen.push(params)
        const byRisk = [
          makeIdentity(3, { name: 'Worst', risk_score: 81, risk_level: 'critical' }),
          makeIdentity(2, { name: 'Medium', risk_score: 30, risk_level: 'medium' }),
          makeIdentity(1, { name: 'Calm' }),
        ]
        const items = params.get('sort') === 'name' ? [...byRisk].reverse() : byRisk
        return HttpResponse.json({ items, total: 3, page: 1, page_size: 25 })
      }),
    )
    renderApp('/identities')
    await screen.findByText('Worst')
    const names = () =>
      screen.getAllByRole('button', { name: /^Open (?!menu)/ }).map((b) => b.textContent)
    expect(seen[0]?.get('sort')).toBe('risk')
    expect(names()).toEqual(['Worst', 'Medium', 'Calm'])
    expect(screen.getByText('81 · critical')).toBeInTheDocument()
    expect(screen.getByText('0 · none')).toBeInTheDocument()
    await userEvent.setup().selectOptions(screen.getByLabelText('Sort by'), 'name')
    await vi.waitFor(() => expect(seen.at(-1)?.get('sort')).toBe('name'))
    expect(await screen.findByRole('button', { name: 'Open Calm' })).toBeInTheDocument()
    expect(names()).toEqual(['Calm', 'Medium', 'Worst'])
  })

  it('the Risk score tab explains the score, each part, and what had no data', async () => {
    server.use(
      http.get(`${API}/identities`, () =>
        HttpResponse.json({
          items: [makeIdentity(1, { name: 'Old Admin', risk_score: 61, risk_level: 'high' })],
          total: 1,
          page: 1,
          page_size: 25,
        }),
      ),
      http.get(`${API}/identities/id-1/risk`, () =>
        HttpResponse.json({
          identity_id: 'id-1',
          score: 61,
          level: 'high',
          contributions: [
            {
              category: 'mfa',
              rule: 'mfa.none',
              severity: 'high',
              reason: 'No multi-factor authentication is enrolled for a privileged identity',
              weight: 30,
              points: 26.1,
              findings: 1,
            },
            {
              category: 'credentials',
              rule: 'credentials.overdue',
              severity: 'high',
              reason: 'Access key is 400 days old',
              weight: 20,
              points: 17.4,
              findings: 3,
            },
          ],
          no_data: ['permissions'],
          weights: { mfa: 30 },
        }),
      ),
    )
    renderApp('/identities')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Open Old Admin' }))
    await user.click(await screen.findByRole('tab', { name: 'Risk score' }))
    const list = await screen.findByRole('list', { name: 'What makes up the score' })
    expect(within(list).getByText(/No multi-factor authentication is enrolled/)).toBeInTheDocument()
    expect(within(list).getByText('26.1 of 61 points')).toBeInTheDocument()
    expect(within(list).getByText(/3 findings here, the worst is counted/)).toBeInTheDocument()
    expect(screen.getByText(/No data for: Excess permissions/)).toBeInTheDocument()
  })

  it('UI-03-T04 the next button loads the next page', async () => {
    const seen: URLSearchParams[] = []
    serve(seen)
    renderApp('/identities')
    await screen.findByText('Person 1')
    expect(screen.getByText('1–25 of 1,000')).toBeInTheDocument()
    await userEvent.setup().click(screen.getByRole('button', { name: 'Next page' }))
    await screen.findByText('Person 25')
    expect(seen.at(-1)?.get('page')).toBe('2')
    expect(screen.getByText('26–50 of 1,000')).toBeInTheDocument()
  })

  it('shows a skeleton, an empty message and an error with a retry', async () => {
    let fail = true
    server.use(
      http.get(`${API}/identities`, () =>
        fail
          ? HttpResponse.json(
              {
                code: 'internal_error',
                message: 'Something broke',
                details: null,
                request_id: 'r',
              },
              { status: 500 },
            )
          : HttpResponse.json({ items: [], total: 0, page: 1, page_size: 25 }),
      ),
    )
    renderApp('/identities')
    expect(await screen.findByRole('alert')).toHaveTextContent('Something broke')
    fail = false
    await userEvent.setup().click(screen.getByRole('button', { name: /Try again/ }))
    expect(await screen.findByText('No identities match')).toBeInTheDocument()
  })
})
