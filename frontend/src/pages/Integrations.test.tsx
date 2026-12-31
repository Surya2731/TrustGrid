import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import { makeUser } from '@/test/fixtures'
import { renderApp, signedInAs } from '@/test/render'
import { API, server } from '@/test/server'

const item = (over: Record<string, unknown>) => ({
  id: 'a',
  source: 'google_workspace',
  external_id: 'x-001',
  vendor: 'Zoom',
  name: 'Zoom Calendar Sync',
  kind: 'oauth_app',
  owner: 'ana@example.test',
  granted_by: 'admin',
  granted_at: '2025-01-01T10:00:00Z',
  last_used: new Date(Date.now() - 2 * 86400_000).toISOString(),
  usage_known: true,
  enabled: true,
  scope_count: 2,
  risk: 'low',
  unrecognised_scopes: 0,
  finding_count: 0,
  worst_severity: null,
  ...over,
})
const ITEMS = [
  item({
    id: 'm',
    name: 'SendBridge Mailer',
    vendor: 'SendBridge',
    owner: null,
    last_used: new Date(Date.now() - 200 * 86400_000).toISOString(),
    risk: 'critical',
    finding_count: 3,
    worst_severity: 'critical',
  }),
  item({ id: 'l', name: 'Loom Recorder', vendor: 'Loom', last_used: null, risk: 'low' }),
  item({
    id: 'g',
    name: 'Mailgun Webhook',
    vendor: 'Mailgun',
    kind: 'webhook',
    last_used: null,
    usage_known: false,
    scope_count: 0,
    risk: 'unknown',
    enabled: false,
  }),
  item({ id: 'w', name: 'Weird Tool', risk: 'unknown', scope_count: 1, unrecognised_scopes: 1 }),
]
const SUMMARY = {
  total: 4,
  enabled: 3,
  vendors: 4,
  by_risk: { unknown: 2, low: 1, medium: 0, high: 0, critical: 1 },
  by_kind: { oauth_app: 3, webhook: 1 },
  scopes_total: 5,
  scopes_unrecognised: 1,
  owner_recorded: 3,
  usage_reported: 3,
  flagged: 1,
  findings_by_rule: {
    'integration.no_owner': 1,
    'integration.owner_departed': 1,
    'integration.dormant': 1,
    'integration.high_risk_scope': 1,
    'integration.over_scoped': 0,
  },
  roster_loaded: true,
}

function handlers(items = ITEMS, summary = SUMMARY) {
  const seen: string[] = []
  server.use(
    http.get(`${API}/organizations`, () => HttpResponse.json({ items: [], total: 0 })),
    http.get(`${API}/integrations/summary`, () => HttpResponse.json(summary)),
    http.get(`${API}/integrations/:id`, ({ params }) =>
      HttpResponse.json({
        ...(items.find((i) => i.id === params.id) ?? items[0]),
        scopes: [
          {
            raw: 'https://mail.google.com/',
            category: 'mail',
            access: 'admin',
            risk: 'critical',
            summary: 'Full control of mail',
          },
          {
            raw: 'banana',
            category: 'other',
            access: null,
            risk: 'unknown',
            summary: 'This scope is not recognised, so its risk is unknown (not low)',
          },
        ],
        unrecognised_scopes: 1,
        observed_scopes: params.id === 'm' ? [] : null,
        users: ['ana@example.test', 'bo@example.test'],
        can_create: ['entra:b'],
        findings:
          params.id === 'm'
            ? [
                {
                  rule: 'integration.no_owner',
                  severity: 'high',
                  reason: 'No owner is recorded, so nobody is known to answer for this integration',
                  recommendation: 'Find who set it up.',
                  evidence: {},
                },
                {
                  rule: 'integration.over_scoped',
                  severity: 'medium',
                  reason: 'More access than it was seen using',
                  recommendation: 'Ask for a narrower scope',
                  evidence: {},
                },
              ]
            : [],
      }),
    ),
    http.get(`${API}/integrations`, ({ request }) => {
      seen.push(new URL(request.url).search)
      return HttpResponse.json({ items, total: items.length, page: 1, page_size: 25 })
    }),
  )
  return seen
}

describe('TRM-01 integrations page', () => {
  beforeEach(() => signedInAs(makeUser('analyst')))

  it('lists every integration with its owner, last use and scope risk in words', async () => {
    handlers()
    renderApp('/integrations')
    const table = await screen.findByRole('table', { name: 'Integrations' })
    const rows = within(table).getAllByRole('row').slice(1)
    expect(rows).toHaveLength(4)
    expect(rows[0]).toHaveTextContent('SendBridge Mailer')
    expect(rows[0]).toHaveTextContent('No owner recorded')
    expect(rows[0]).toHaveTextContent('critical')
    expect(rows[0]).toHaveTextContent('6 months ago')
    expect(rows[3]).toHaveTextContent('1 not recognised')
  })

  it('never shows "never used" and "not reported" as the same thing', async () => {
    handlers()
    renderApp('/integrations')
    const table = await screen.findByRole('table', { name: 'Integrations' })
    expect(within(table).getByText('Never used')).toBeInTheDocument() // reported, and never used
    expect(within(table).getByText('Not reported')).toBeInTheDocument() // the source does not say
  })

  it('shows unknown as unknown, and a switched-off integration as disabled', async () => {
    handlers()
    renderApp('/integrations')
    const row = (await screen.findByText('Mailgun Webhook')).closest('tr')!
    expect(within(row).getByText('unknown')).toBeInTheDocument()
    expect(within(row).getByText('disabled')).toBeInTheDocument()
    expect(within(row).getByText('0 scopes')).toBeInTheDocument()
  })

  it('summarises how many are high risk, have no owner or have scopes nobody recognises', async () => {
    handlers()
    renderApp('/integrations')
    const stats = await screen.findByText('High-risk scopes')
    expect(stats.closest('div')).toHaveTextContent('1')
    expect(
      screen.getByText('No owner recorded', { selector: 'dt' }).closest('div'),
    ).toHaveTextContent('1')
    expect(screen.getByText('Scopes not recognised').closest('div')).toHaveTextContent(
      'of 5 scopes: risk unknown',
    )
  })

  it('sends the chosen filters to the server', async () => {
    const seen = handlers()
    renderApp('/integrations')
    await screen.findByRole('table', { name: 'Integrations' })
    const user = userEvent.setup()
    await user.selectOptions(screen.getByLabelText('Risk'), 'critical')
    await user.selectOptions(screen.getByLabelText('Kind'), 'webhook')
    await vi.waitFor(() => {
      const last = new URLSearchParams(seen[seen.length - 1])
      expect(last.get('risk')).toBe('critical')
      expect(last.get('kind')).toBe('webhook')
    })
  })

  it('opens the detail with each scope explained in words and the unknown one called out', async () => {
    handlers()
    renderApp('/integrations')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Open SendBridge Mailer' }))
    const dialog = await screen.findByRole('dialog')
    const scopes = await within(dialog).findByRole('table', { name: 'Scopes' })
    expect(within(scopes).getByText('Full control of mail')).toBeInTheDocument()
    expect(within(scopes).getByText('https://mail.google.com/')).toBeInTheDocument()
    expect(within(dialog).getByRole('status')).toHaveTextContent(
      /1 scope is not recognised.*Unknown is not the same as low/,
    )
  })

  it('shows a name with markup as text', async () => {
    handlers([item({ id: 'x', name: '<img src=x onerror=alert(1)>' })], SUMMARY)
    const { container } = renderApp('/integrations')
    expect(await screen.findByText('<img src=x onerror=alert(1)>')).toBeInTheDocument()
    expect(container.querySelector('img[src="x"]')).toBeNull()
  })

  it('sends someone with nothing imported to the import page', async () => {
    handlers([], { ...SUMMARY, total: 0, owner_recorded: 0, by_risk: { ...SUMMARY.by_risk } })
    renderApp('/integrations')
    expect(await screen.findByText(/No integrations have been imported/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Import integrations' })).toHaveAttribute(
      'href',
      '/import',
    )
  })

  it('shows the worst finding on each row, and nothing for an integration with none', async () => {
    handlers()
    renderApp('/integrations')
    const table = await screen.findByRole('table', { name: 'Integrations' })
    const rows = within(table).getAllByRole('row').slice(1)
    expect(rows[0]).toHaveTextContent('3 findings')
    expect(rows[1]).toHaveTextContent('None')
  })

  it('counts what was found, by kind', async () => {
    handlers()
    renderApp('/integrations')
    const tile = (await screen.findByText('With findings', { selector: 'dt' })).closest('div')!
    expect(tile).toHaveTextContent('1')
    expect(tile).toHaveTextContent('1 owners have left')
    expect(screen.getByText('Dormant').closest('div')).toHaveTextContent('1')
  })

  it('sends the findings filter to the server', async () => {
    const seen = handlers()
    renderApp('/integrations')
    await screen.findByRole('table', { name: 'Integrations' })
    await userEvent.setup().selectOptions(screen.getByLabelText('Findings'), 'true')
    await vi.waitFor(() =>
      expect(new URLSearchParams(seen[seen.length - 1]).get('flagged')).toBe('true'),
    )
  })

  it('says when there is no roster, so owners who left are not mistaken for none having left', async () => {
    handlers(ITEMS, { ...SUMMARY, roster_loaded: false })
    renderApp('/integrations')
    expect(await screen.findByText(/No HR roster is loaded/)).toHaveTextContent(
      /not the same as none having left/,
    )
    expect(screen.getByRole('link', { name: 'Import the roster' })).toHaveAttribute(
      'href',
      '/import',
    )
  })

  it('explains each finding in the detail, with what to do and a link to its blast radius', async () => {
    handlers()
    renderApp('/integrations')
    await userEvent
      .setup()
      .click(await screen.findByRole('button', { name: 'Open SendBridge Mailer' }))
    const dialog = await screen.findByRole('dialog')
    const findings = await within(dialog).findByRole('region', { name: 'Findings' })
    expect(findings).toHaveTextContent('No owner')
    expect(findings).toHaveTextContent('Find who set it up.')
    expect(findings).toHaveTextContent('More access than used')
    expect(within(findings).getByRole('link', { name: 'See what it could reach' })).toHaveAttribute(
      'href',
      '/blast-radius?integration=m',
    )
    const use = within(dialog).getByRole('region', { name: 'Observed use' })
    expect(use).toHaveTextContent('None: no use was seen.')
    expect(use).toHaveTextContent('Authorised by 2 accounts; can create 1 other integration.')
  })

  it('says use is not reported rather than calling it fine, and an empty list of findings is not a clean bill', async () => {
    handlers()
    renderApp('/integrations')
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Open Loom Recorder' }))
    const dialog = await screen.findByRole('dialog')
    expect(
      await within(dialog).findByText(/Nothing found\. Things that cannot be checked/),
    ).toBeVisible()
    expect(within(dialog).getByText(/does not report which scopes were used/)).toBeVisible()
  })

  it('has no accessibility violations a script can find', async () => {
    handlers()
    const { container } = renderApp('/integrations')
    await screen.findByRole('table', { name: 'Integrations' })
    expect(await axe(container)).toHaveNoViolations()
  })
})
