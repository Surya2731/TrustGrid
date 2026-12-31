import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { delay, http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import { makeUser } from '@/test/fixtures'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'
import type { IncidentMetrics } from './overview/metrics'
import { noIncidents, ticksFor, unitFor, weekText } from './overview/metrics'

describe('overview', () => {
  beforeEach(() => signedInAs(makeUser('analyst')))

  it('shows each figure with what it means and links to where to act on it', async () => {
    server.use(...overviewHandlers())
    renderApp('/')
    expect(await screen.findByRole('link', { name: 'Identities 120' })).toHaveAttribute(
      'href',
      '/identities',
    )
    expect(screen.getByRole('link', { name: 'Stale accounts 7' })).toHaveAttribute(
      'href',
      '/identities?stale=true',
    )
    expect(screen.getByRole('link', { name: 'MFA coverage 77.8%' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Standing admin roles 4' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Overdue credentials 9' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Shared accounts 6' })).toBeInTheDocument()
    expect(screen.getByText('60% have sign-in data to judge')).toBeInTheDocument() // how much it rests on
  })

  it('IDN-12 shows orphaned accounts, and how many belong to people who left', async () => {
    server.use(...overviewHandlers())
    renderApp('/')
    const tile = await screen.findByRole('link', { name: 'Orphaned accounts 14' })
    expect(tile).toHaveAttribute('href', '/findings?tab=orphaned')
    expect(tile).toHaveAccessibleDescription(/3 belong to people who left and are still enabled/)
  })

  it('IDN-12 says there is no roster rather than showing a clean zero', async () => {
    server.use(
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
      ...overviewHandlers(),
    )
    renderApp('/')
    const tile = await screen.findByRole('link', { name: 'Orphaned accounts —' })
    expect(tile).toHaveAttribute('href', '/import')
    expect(tile).toHaveAccessibleDescription(/No HR roster imported: unknown, not clean/)
  })

  it('TRM-01 shows how many integrations hold high-risk scopes and how many have findings', async () => {
    server.use(...overviewHandlers())
    renderApp('/')
    const tile = await screen.findByRole('link', { name: 'Integrations 40' })
    expect(tile).toHaveAttribute('href', '/integrations')
    expect(tile).toHaveAccessibleDescription(/17 have findings; 14 hold high-risk scopes/)
  })

  it('shows the organization risk score and how many identities are at risk', async () => {
    server.use(...overviewHandlers())
    renderApp('/')
    const tile = await screen.findByRole('link', { name: 'Organization risk score 23' })
    expect(tile).toHaveAttribute('href', '/findings?tab=risk')
    expect(tile).toHaveAccessibleDescription(/25% of identities at medium risk or worse/)
    expect(screen.getByRole('img', { name: 'Identities by risk level' })).toBeInTheDocument()
  })

  it('says what to do when there is no data', async () => {
    server.use(
      http.get(`${API}/identities`, () =>
        HttpResponse.json({ items: [], total: 0, page: 1, page_size: 1 }),
      ),
      ...overviewHandlers(),
    )
    renderApp('/')
    expect(await screen.findByText(/There is no data yet/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Import identities' })).toHaveAttribute(
      'href',
      '/import',
    )
  })

  it('shows an error with a retry instead of blank tiles', async () => {
    let fail = true
    server.use(
      http.get(`${API}/identities/mfa-summary`, () =>
        fail
          ? HttpResponse.json(
              {
                code: 'internal_error',
                message: 'Backend is down',
                details: null,
                request_id: 'r',
              },
              { status: 500 },
            )
          : HttpResponse.json({
              applicable: 1,
              known: 1,
              unknown: 0,
              with_mfa: 1,
              without_mfa: 0,
              coverage_percent: 100,
              reported_percent: 100,
              by_method: {},
              by_strength: {},
            }),
      ),
      ...overviewHandlers(),
    )
    renderApp('/')
    expect(await screen.findByRole('alert')).toHaveTextContent('Backend is down')
    fail = false
    await userEvent.setup().click(screen.getByRole('button', { name: /Try again/ }))
    expect(await screen.findByRole('link', { name: /MFA coverage 100%/ })).toBeInTheDocument()
  })

  it('UI-13-T01 has no accessibility violations a script can find', async () => {
    server.use(...overviewHandlers())
    const { container } = renderApp('/')
    await screen.findByRole('link', { name: 'Identities 120' })
    expect(await axe(container)).toHaveNoViolations()
  })
})

const METRICS: IncidentMetrics = {
  open_incidents: 3,
  open_critical: 1,
  unassigned: 2,
  open_alerts: 11,
  mttd_minutes: 42,
  mttr_minutes: 200,
  detected: 5,
  contained: 4,
  weeks: [
    { week_start: '2026-11-30T00:00:00Z', incidents: 3, mttd_minutes: 60, mttr_minutes: 260 },
    { week_start: '2026-12-07T00:00:00Z', incidents: 1, mttd_minutes: 30, mttr_minutes: null },
    { week_start: '2026-12-14T00:00:00Z', incidents: 0, mttd_minutes: null, mttr_minutes: null },
    { week_start: '2026-12-21T00:00:00Z', incidents: 2, mttd_minutes: 15, mttr_minutes: 20 },
  ],
}
const QUIET: IncidentMetrics = {
  open_incidents: 0,
  open_critical: 0,
  unassigned: 0,
  open_alerts: 0,
  mttd_minutes: null,
  mttr_minutes: null,
  detected: 0,
  contained: 0,
  weeks: [
    { week_start: '2026-12-21T00:00:00Z', incidents: 0, mttd_minutes: null, mttr_minutes: null },
  ],
}
const metrics = (body: IncidentMetrics) =>
  http.get(`${API}/incidents/metrics`, () => HttpResponse.json(body))
const list = (total: number) => () => HttpResponse.json({ items: [], total, page: 1, page_size: 1 })

describe('UI-02 executive dashboard', () => {
  beforeEach(() => signedInAs(makeUser('analyst')))

  it('UI-02-T01 the key figures show the values the server gives, what they mean and where they lead', async () => {
    server.use(...overviewHandlers())
    renderApp('/')
    const key = await screen.findByRole('region', { name: 'Key figures' })
    const expected = [
      ['Organization risk score 23', '/findings?tab=risk', /Identity risk from 0/],
      ['Stale accounts 7', '/identities?stale=true', /nobody uses them/],
      ['Risky integrations 17', '/integrations?flagged=true', /Of 40 integrations/],
      ['Open incidents 3', '/incidents', /contained ones too.*1 critical, 2 with nobody assigned/],
      ['Time to detect 42 min', '/incidents', /Average of 5 incidents/],
      ['Time to contain 3 h 20 min', '/incidents', /Average of 4 incidents/],
    ] as const
    for (const [name, href, meaning] of expected) {
      const tile = await within(key).findByRole('link', { name })
      expect(tile).toHaveAttribute('href', href)
      expect(tile).toHaveAccessibleDescription(meaning)
    }
    expect(within(key).getAllByRole('link')).toHaveLength(6)
    const supply = await screen.findByRole('link', { name: 'Applications with bad packages 1' })
    expect(supply).toHaveAttribute('href', '/supply-chain')
  })

  it('UI-02-T02 a figure still loading is a skeleton while the others are already shown', async () => {
    server.use(
      http.get(`${API}/incidents/metrics`, async () => {
        await delay('infinite')
        return HttpResponse.json(METRICS)
      }),
      ...overviewHandlers(),
    )
    renderApp('/')
    expect(await screen.findByRole('link', { name: 'Stale accounts 7' })).toBeInTheDocument()
    for (const name of ['Open incidents', 'Time to detect', 'Time to contain'])
      expect(screen.getByRole('status', { name: `Loading ${name}` })).toHaveAttribute(
        'aria-busy',
        'true',
      )
    expect(screen.getByRole('status', { name: 'Loading the weekly trend' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /^Open incidents/ })).not.toBeInTheDocument()
  })

  it('UI-02-T02 with nothing recorded every key figure says "No data yet", never 0', async () => {
    server.use(
      http.get(`${API}/identities`, list(0)),
      http.get(`${API}/identities/risk-summary`, () =>
        HttpResponse.json({
          identities: 0,
          score: null,
          by_level: {},
          at_risk: 0,
          at_risk_percent: null,
          by_category: {},
          weights: {},
        }),
      ),
      http.get(`${API}/integrations/summary`, () =>
        HttpResponse.json({
          total: 0,
          enabled: 0,
          vendors: 0,
          by_risk: {},
          by_kind: {},
          scopes_total: 0,
          scopes_unrecognised: 0,
          owner_recorded: 0,
          usage_reported: 0,
          flagged: 0,
          findings_by_rule: {},
          roster_loaded: false,
        }),
      ),
      metrics(QUIET),
      http.get(`${API}/supply/projects`, () =>
        HttpResponse.json({ items: [], packages: 0, affected_projects: 0, advisory_problems: 0 }),
      ),
      ...overviewHandlers(),
    )
    renderApp('/')
    for (const name of [
      'Organization risk score',
      'Stale accounts',
      'Risky integrations',
      'Open incidents',
      'Time to detect',
      'Time to contain',
      'Applications with bad packages',
    ])
      expect(await screen.findByRole('link', { name: `${name} No data yet` })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: /: 0/ })).not.toBeInTheDocument()
    const trend = screen.getByRole('heading', { name: /Detection and response/ }).closest('section')
    expect(within(trend!).getAllByText('No data yet')).toHaveLength(2)
  })

  it('claims only what is known when nothing is open: a dismissed alert was still an alert', async () => {
    server.use(metrics(QUIET), ...overviewHandlers())
    renderApp('/')
    const tile = await screen.findByRole('link', { name: 'Open incidents No data yet' })
    expect(tile).toHaveAccessibleDescription(
      /No incident recorded in the last .*, and no alert open now/,
    )
    expect(tile).not.toHaveAccessibleDescription(/No incident or alert/)
  })

  it('zero applications with bad packages says when not everything could be checked', async () => {
    server.use(
      http.get(`${API}/supply/projects`, () =>
        HttpResponse.json({
          items: [
            { id: 'a', complete: false },
            { id: 'b', complete: true },
          ],
          packages: 3,
          affected_projects: 0,
          advisory_problems: 2,
        }),
      ),
      ...overviewHandlers(),
    )
    renderApp('/')
    const tile = await screen.findByRole('link', { name: 'Applications with bad packages 0' })
    expect(tile).toHaveAccessibleDescription(
      /Of 2 looked at\. Not everything could be checked: 1 list is incomplete, 2 advisory records could not be read/,
    )
  })

  it('shows a real zero when incidents were recorded and none is open', async () => {
    server.use(metrics({ ...METRICS, open_incidents: 0, open_critical: 0 }), ...overviewHandlers())
    renderApp('/')
    expect(await screen.findByRole('link', { name: 'Open incidents 0' })).toBeInTheDocument()
  })

  it('UI-02-T03 a figure whose request fails shows the error and a retry, and the others stay', async () => {
    let fail = true
    server.use(
      http.get(`${API}/integrations/summary`, () =>
        fail ? error(500, 'internal_error', 'Backend is down') : undefined,
      ),
      ...overviewHandlers(),
    )
    renderApp('/')
    const tile = await screen.findByRole('group', { name: 'Risky integrations' })
    expect(within(tile).getByRole('alert')).toHaveTextContent('Backend is down')
    expect(await screen.findByRole('link', { name: 'Stale accounts 7' })).toBeInTheDocument()
    expect(await screen.findByRole('link', { name: 'Open incidents 3' })).toBeInTheDocument()
    fail = false
    await userEvent.setup().click(within(tile).getByRole('button', { name: 'Try again' }))
    expect(await screen.findByRole('link', { name: 'Risky integrations 17' })).toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
  })

  it('UI-02-T03 the trend says why it is missing when its figures failed', async () => {
    server.use(
      http.get(`${API}/incidents/metrics`, () => error(500, 'internal_error', 'Backend is down')),
      ...overviewHandlers(),
    )
    renderApp('/')
    expect(await screen.findByRole('group', { name: 'Time to detect' })).toHaveTextContent(
      'Backend is down',
    )
    expect(screen.getByText(/Not shown, because its figures did not load/)).toBeInTheDocument()
  })

  it('a refused figure says so and offers no retry that cannot help', async () => {
    server.use(
      http.get(`${API}/supply/projects`, () => error(403, 'forbidden', 'Not allowed')),
      ...overviewHandlers(),
    )
    renderApp('/')
    const tile = await screen.findByRole('group', { name: 'Applications with bad packages' })
    expect(tile).toHaveTextContent('You do not have access to this')
    expect(within(tile).queryByRole('button')).not.toBeInTheDocument()
  })

  it('a customer sees no incident or supply chain figure and no refused request is made', async () => {
    signedInAs(makeUser('customer'))
    const asked: string[] = []
    const refuse = ({ request }: { request: Request }) => {
      asked.push(new URL(request.url).pathname)
      return error(403, 'forbidden', 'Not allowed')
    }
    server.use(
      http.get(`${API}/incidents/*`, refuse),
      http.get(`${API}/supply/*`, refuse),
      ...overviewHandlers(),
    )
    renderApp('/')
    expect(await screen.findByRole('link', { name: 'Risky integrations 17' })).toBeInTheDocument()
    expect(await screen.findByRole('link', { name: 'Identities 120' })).toBeInTheDocument()
    for (const name of [/Open incidents/, /Time to/, /bad packages/, /Detection and response/])
      expect(screen.queryByText(name)).not.toBeInTheDocument()
    expect(asked).toEqual([])
  })

  it('a customer with no data is not sent to a page they cannot open', async () => {
    signedInAs(makeUser('customer'))
    server.use(http.get(`${API}/identities`, list(0)), ...overviewHandlers())
    renderApp('/')
    expect(await screen.findByText(/There is no data yet/)).toHaveTextContent(/administrator/)
    expect(screen.queryByRole('link', { name: 'Import identities' })).not.toBeInTheDocument()
  })

  it('the weekly trend has a table with the same figures, where a gap is "No data" and not zero', async () => {
    server.use(metrics(METRICS), ...overviewHandlers())
    renderApp('/')
    const user = userEvent.setup()
    await user.click(await screen.findByText('Show as a table'))
    const table = screen.getByRole('table', { name: 'Time to detect and contain by week' })
    const rows = within(table).getAllByRole('row').slice(1)
    expect(rows).toHaveLength(4)
    expect(rows[0]).toHaveTextContent('30 Nov31 h4 h 20 min')
    expect(rows[1]).toHaveTextContent('7 Dec130 minNo data')
    expect(rows[2]).toHaveTextContent('14 Dec0No dataNo data')
    const chart = screen.getByRole('img', { name: /^Time to detect by week, in minutes/ })
    expect(chart).toHaveAccessibleName(/Latest: 15 min in the week of 21 Dec\. 1 week of 4 without/)
    expect(screen.getByRole('img', { name: /^Time to contain by week, in hours/ })).toBeVisible()
  })

  it('the line in the chart is broken where a week has no data', async () => {
    const size = { width: 400, height: 200, top: 0, left: 0, right: 400, bottom: 200, x: 0, y: 0 }
    const measured = vi
      .spyOn(HTMLElement.prototype, 'getBoundingClientRect')
      .mockReturnValue({ ...size, toJSON: () => size })
    try {
      server.use(metrics(METRICS), ...overviewHandlers())
      renderApp('/')
      const chart = await screen.findByRole('img', { name: /^Time to detect by week/ })
      await vi.waitFor(() =>
        expect(chart.querySelector('.recharts-line-curve')?.getAttribute('d')).toBeTruthy(),
      )
      const line = chart.querySelector('.recharts-line-curve')!.getAttribute('d')!
      expect(line.match(/M/g)).toHaveLength(2) // two pieces: the gap is not joined up
      expect(chart.querySelectorAll('.recharts-line-dots circle')).toHaveLength(3)
    } finally {
      measured.mockRestore()
    }
  })

  it('works out the unit, the week and the difference between quiet and all clear', () => {
    expect(unitFor([null, 30, 90]).name).toBe('minutes')
    expect(unitFor([130]).name).toBe('hours')
    expect(unitFor([5000, null]).name).toBe('days')
    expect(unitFor([]).name).toBe('minutes')
    expect(weekText('2026-12-14T00:00:00Z')).toBe('14 Dec')
    expect(ticksFor([2.15, null])).toEqual([0, 0.5, 1, 1.5, 2, 2.5])
    expect(ticksFor([70, 18])).toEqual([0, 20, 40, 60, 80])
    expect(ticksFor([null])).toEqual([0, 1])
    expect(ticksFor([0.3]).at(-1)).toBe(0.3)
    expect(noIncidents(QUIET)).toBe(true)
    expect(noIncidents({ ...QUIET, contained: 1 })).toBe(false)
    expect(noIncidents({ ...QUIET, open_alerts: 1 })).toBe(false)
  })

  it('has no accessibility violations a script can find when a figure has failed', async () => {
    server.use(
      http.get(`${API}/incidents/metrics`, () => error(500, 'internal_error', 'Down')),
      ...overviewHandlers(),
    )
    const { container } = renderApp('/')
    await screen.findByRole('group', { name: 'Time to detect' })
    await screen.findByRole('link', { name: 'Identities 120' })
    expect(await axe(container)).toHaveNoViolations()
  })
})
