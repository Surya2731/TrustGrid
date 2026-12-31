import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { delay, http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type {
  AffectedIntegration,
  RevocationPlan,
  RevocationStep,
  SupplyAffected,
  VendorAffected,
} from '@/api/supply'
import { prefs } from '@/lib/prefs'
import { makeUser } from '@/test/fixtures'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'
import {
  guessKinds,
  problemWith,
  readAdvisory,
  readPackage,
  supplyQuery,
} from './affected/question'
import { ownerStateText, planFileName, planText } from './affected/text'

const integration = (extra: Partial<AffectedIntegration> = {}): AffectedIntegration => ({
  id: 'i1',
  organization_id: 'org-a',
  organization: 'Northwind Traders',
  name: 'Zapier Automations',
  vendor: 'Zapier',
  source: 'google_workspace',
  enabled: true,
  owner: 'ana@example.test',
  owner_state: 'ok',
  scopes: ['https://mail.example.test/'],
  risk: 'critical',
  last_used: '2026-12-20T10:00:00Z',
  ...extra,
})
const vendorAnswer = (extra: Partial<VendorAffected> = {}): VendorAffected => ({
  vendor: 'Zapier',
  verdict: 'affected',
  suggestions: [],
  affected: true,
  message: 'Yes: 2 integrations of Zapier have access.',
  items: [
    integration(),
    integration({
      id: 'i2',
      name: 'Zapier Sync',
      owner: null,
      owner_state: 'none',
      enabled: false,
    }),
  ],
  integrations_checked: 40,
  ...extra,
})
const step = (extra: Partial<RevocationStep>): RevocationStep => ({
  order: 1,
  phase: 'suspend',
  action: 'Suspend the tokens of Zapier Automations',
  target: 'google_workspace x-001',
  integration_id: 'i1',
  organization_id: 'org-a',
  owner: 'ana@example.test',
  owner_note: null,
  impact: 'Automations stop',
  ...extra,
})
const PLAN: RevocationPlan = {
  vendor: 'Zapier',
  generated_at: '2026-12-25T10:00:00Z',
  integrations: 2,
  // Out of order on purpose: the page must follow `order`.
  steps: [
    step({ order: 4, phase: 'verify', action: 'Check that nothing signs in' }),
    step({ order: 1 }),
    step({
      order: 3,
      phase: 'rotate',
      action: 'Rotate the secrets',
      owner: 'security team',
      owner_note: 'The owner has left',
    }),
    step({ order: 2, phase: 'disable', action: 'Disable the connector' }),
  ],
  note: 'This is a plan: TRUSTGRID changes nothing.',
}
const supplyAnswer = (extra: Partial<SupplyAffected> = {}): SupplyAffected => ({
  verdict: 'affected',
  projects_incomplete: 0,
  advisory_problems: 0,
  affected: true,
  message: 'Yes: 1 application uses lodash 4.17.20.',
  advisories: [
    {
      id: 'GHSA-aaaa-bbbb-cccc',
      aliases: ['CVE-2021-0001'],
      ecosystem: 'npm',
      package: 'lodash',
      kind: 'vulnerable',
      severity: 'high',
      title: 'Command injection',
      affected: 'below 4.17.21',
      fixed_in: '4.17.21',
    },
  ],
  items: [
    {
      project_id: 'app-1',
      project: 'web-shop',
      organization_id: 'org-a',
      organization: 'Northwind Traders',
      owner: 'ana@example.test',
      certain: true,
      advisory_ids: ['GHSA-aaaa-bbbb-cccc'],
      package: {
        ecosystem: 'npm',
        name: 'lodash',
        version: '4.17.20',
        requirement: '4.17.20',
        pinned: true,
        direct: false,
        dev: false,
        depth: 2,
        path: ['grid-lib', 'lodash'],
      },
    },
  ],
  projects_checked: 6,
  ...extra,
})

function handlers({
  vendor = vendorAnswer(),
  supply = supplyAnswer(),
}: { vendor?: VendorAffected; supply?: SupplyAffected } = {}) {
  const seen: string[] = []
  const note = (request: Request) => {
    const url = new URL(request.url)
    seen.push(`${url.pathname.replace(API, '')}?${url.searchParams}`)
  }
  server.use(
    http.get(`${API}/trust/affected`, ({ request }) => (note(request), HttpResponse.json(vendor))),
    http.get(`${API}/supply/affected`, ({ request }) => (note(request), HttpResponse.json(supply))),
    http.get(`${API}/trust/revocation-plan`, () => HttpResponse.json(PLAN)),
    ...overviewHandlers(),
  )
  return seen
}
const box = () => screen.findByLabelText('Vendor, package, CVE or advisory id')
const answer = () => screen.findByRole('region', { name: 'Answer' })
const NO_VENDOR = vendorAnswer({
  verdict: 'clear',
  affected: false,
  items: [],
  message: 'No integration of this vendor.',
})
const NO_PACKAGE = supplyAnswer({
  verdict: 'clear',
  affected: false,
  items: [],
  advisories: [],
  message: 'No application uses it.',
})
/** What each answer on the page says, top to bottom. */
const verdicts = () =>
  screen.getAllByRole('region', { name: /^Answer/ }).map((a) => a.getAttribute('data-verdict'))

describe('TRM-06 are we affected?', () => {
  beforeEach(() => signedInAs(makeUser('analyst')))

  it('TRM-06-T03 a vendor typed into the box is answered in under 3 seconds, with owners', async () => {
    const seen = handlers({ supply: NO_PACKAGE })
    renderApp('/affected')
    const user = userEvent.setup()
    await user.type(await box(), 'Zapier')
    const started = performance.now()
    await user.keyboard('{Enter}')
    const found = await screen.findByRole('region', { name: 'Answer as a vendor' })
    expect(found).toHaveTextContent('Yes: 2 integrations of Zapier have access.')
    const table = screen.getByRole('table', { name: 'Exposed integrations' })
    expect(performance.now() - started).toBeLessThan(3000)
    expect(seen).toContain('/trust/affected?vendor=Zapier')
    const rows = within(table).getAllByRole('row').slice(1)
    expect(rows[0]).toHaveTextContent('ana@example.test')
    expect(rows[0]).toHaveTextContent('https://mail.example.test/')
    expect(rows[0]).toHaveTextContent('Northwind Traders') // staff looking at all organizations
    expect(rows[1]).toHaveTextContent('No owner recorded')
    expect(rows[1]).toHaveTextContent('switched off')
    expect(found).toHaveTextContent('1 of 2 integrations is switched on')
    await waitFor(() =>
      expect(screen.getAllByRole('status')[0]).toHaveTextContent(/^As a vendor: Affected\. Yes: 2/),
    )
  })

  it('TRM-06-T02 a package with a version is looked up in the applications, with its path', async () => {
    const seen = handlers()
    renderApp('/affected')
    const user = userEvent.setup()
    await user.type(await box(), 'lodash@4.17.20')
    expect(screen.getByRole('radio', { name: 'Work it out from the text' })).toBeChecked()
    expect(screen.getByText('Looked up as the package lodash, version 4.17.20')).toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Packages from'), 'npm')
    await user.click(screen.getByRole('button', { name: 'Check' }))
    expect(await answer()).toHaveTextContent('Affected')
    expect(seen[0]).toBe('/supply/affected?package=lodash&version=4.17.20&ecosystem=npm')
    const table = screen.getByRole('table', { name: 'Exposed applications' })
    expect(table).toHaveTextContent('Certain')
    expect(within(table).getByRole('list', { name: 'Path to lodash' })).toHaveTextContent(
      'web-shop→grid-lib→lodash',
    )
    expect(within(table).getByRole('link', { name: 'web-shop' })).toHaveAttribute(
      'href',
      '/supply-chain?project=app-1',
    )
    expect(screen.getByRole('region', { name: 'Advisories' })).toHaveTextContent('below 4.17.21')
  })

  it('opens an answer from its address, and the kind chosen there wins over the guess', async () => {
    const seen = handlers()
    renderApp('/affected?type=package&q=requests')
    expect(await answer()).toBeInTheDocument()
    expect(await box()).toHaveValue('requests')
    expect(screen.getByRole('radio', { name: 'Package' })).toBeChecked()
    expect(seen).toEqual(['/supply/affected?package=requests'])
  })

  it.each(['lodash', 'chalk', 'axios', 'JSONStream', 'zope.interface'])(
    '%s is asked as a vendor and as a package, and the bad answer comes first',
    async (text) => {
      const seen = handlers({ vendor: NO_VENDOR })
      renderApp('/affected')
      const user = userEvent.setup()
      await user.type(await box(), text)
      expect(screen.getByText(/Looked up as a vendor and as the package/)).toBeInTheDocument()
      await user.keyboard('{Enter}')
      expect(await screen.findByRole('region', { name: 'Answer as a package' })).toHaveTextContent(
        'Affected',
      )
      await waitFor(() => expect(verdicts()).toEqual(['affected', 'nothing']))
      expect(seen).toContain(`/trust/affected?vendor=${text}`)
      expect(seen).toContain(`/supply/affected?package=${text}`)
      expect(document.querySelector('main')).not.toHaveTextContent('Not affected')
    },
  )

  it('says "Not affected" for a guessed kind only when both answers are clear', async () => {
    handlers({ vendor: NO_VENDOR, supply: NO_PACKAGE })
    const { unmount } = renderApp('/affected?q=lodash')
    await waitFor(() => expect(verdicts()).toEqual(['clear', 'clear']))
    expect(screen.getAllByText('Not affected')).toHaveLength(2)
    unmount()
    for (const supply of [
      supplyAnswer({ ...NO_PACKAGE, verdict: 'unknown', projects_incomplete: 1 }),
      supplyAnswer({ ...NO_PACKAGE, verdict: 'in_use' }),
    ]) {
      handlers({ vendor: NO_VENDOR, supply })
      const view = renderApp('/affected?q=lodash')
      await waitFor(() => expect(verdicts()).toEqual([supply.verdict, 'nothing']))
      expect(screen.queryByText('Not affected')).not.toBeInTheDocument()
      view.unmount()
    }
  })

  it('does not say "Not affected" while the other answer is missing or has failed', async () => {
    handlers({ vendor: NO_VENDOR })
    server.use(
      http.get(`${API}/supply/affected`, async () => {
        await delay(150)
        return error(500, 'internal_error', 'Backend is down')
      }),
    )
    renderApp('/affected?q=lodash')
    await screen.findByRole('region', { name: 'Answer as a vendor' })
    expect(verdicts()).toEqual(['nothing'])
    expect(await screen.findByRole('alert')).toHaveTextContent('Backend is down')
    expect(verdicts()).toEqual(['nothing'])
    expect(screen.queryByText('Not affected')).not.toBeInTheDocument()
  })

  it('asks only the kind a person chose', async () => {
    const seen = handlers()
    renderApp('/affected')
    const user = userEvent.setup()
    await user.type(await box(), 'lodash')
    await user.click(screen.getByRole('radio', { name: 'Package' }))
    await user.click(screen.getByRole('button', { name: 'Check' }))
    expect(await answer()).toBeInTheDocument()
    expect(seen).toEqual(['/supply/affected?package=lodash'])
    await user.click(screen.getByRole('button', { name: 'Ask as a vendor' }))
    await screen.findByRole('table', { name: 'Exposed integrations' })
    expect(seen.at(-1)).toBe('/trust/affected?vendor=lodash')
    expect(screen.getByRole('radio', { name: 'Vendor' })).toBeChecked()
  })

  it('two answers on one page have no accessibility violations a script can find', async () => {
    handlers()
    const { container } = renderApp('/affected?q=lodash')
    await screen.findByRole('list', { name: 'Steps, in order' })
    await screen.findByRole('table', { name: 'Exposed applications' })
    expect(await axe(container)).toHaveNoViolations()
  })

  it('takes an id with a space in it as an id', async () => {
    const seen = handlers()
    renderApp('/affected')
    const user = userEvent.setup()
    await user.type(await box(), 'CVE 2024-34069{Enter}')
    expect(await answer()).toBeInTheDocument()
    expect(seen).toEqual(['/supply/affected?advisory=CVE-2024-34069'])
  })

  it('"in use, no known problem" is neither affected nor clear', async () => {
    const one = supplyAnswer().items[0]!
    handlers({
      supply: supplyAnswer({
        verdict: 'in_use',
        advisories: [],
        message: '2 applications use chalk 5.3.0. No problem with it is known.',
        items: [
          { ...one, advisory_ids: [] },
          { ...one, project: 'api', advisory_ids: ['MAL-2026-1', 'CVE-2026-2'] },
        ],
      }),
    })
    renderApp('/affected?type=package&q=chalk@5.3.0')
    const used = await answer()
    expect(used).toHaveAttribute('data-verdict', 'in_use')
    expect(used).toHaveTextContent('In use, no known problem')
    expect(used).not.toHaveTextContent(/affected/i)
    const table = screen.getByRole('table', { name: 'Exposed applications' })
    const [fine, bad] = within(table).getAllByRole('row').slice(1)
    expect(within(table).getByRole('columnheader', { name: 'Known problems' })).toBeInTheDocument()
    expect(fine).toHaveTextContent('No known problem')
    expect(fine).not.toHaveTextContent('Certain')
    expect(bad).toHaveTextContent('MAL-2026-1, CVE-2026-2')
  })

  it.each(['brand_new', '', 'constructor'])(
    'a verdict this page does not know (%j) is "we cannot say"',
    async (verdict) => {
      const odd = { verdict } as unknown as Pick<SupplyAffected, 'verdict'>
      handlers({ supply: supplyAnswer({ ...NO_PACKAGE, ...odd }) })
      renderApp('/affected?type=package&q=lodash')
      expect(await answer()).toHaveTextContent('We cannot say')
    },
  )

  it('takes the verdict from the server, not from the rows', async () => {
    // Rows without a certain one, and a server that still says affected.
    const one = supplyAnswer().items[0]!
    handlers({ supply: supplyAnswer({ items: [{ ...one, certain: false }] }) })
    const { unmount } = renderApp('/affected?type=package&q=lodash')
    expect(await answer()).toHaveAttribute('data-verdict', 'affected')
    unmount()
    // Forty integrations checked, none found, and a server that cannot say.
    handlers({ vendor: vendorAnswer({ ...NO_VENDOR, verdict: 'unknown' }) })
    renderApp('/affected?type=vendor&q=Zapier')
    expect(await answer()).toHaveAttribute('data-verdict', 'unknown')
  })

  it('says what was not checked: incomplete lists and unreadable advisories', async () => {
    handlers({
      supply: supplyAnswer({
        ...NO_PACKAGE,
        verdict: 'unknown',
        projects_incomplete: 2,
        advisory_problems: 1,
      }),
    })
    renderApp('/affected?type=package&q=lodash')
    const unknown = await answer()
    expect(unknown).toHaveTextContent('We cannot say')
    expect(unknown).toHaveTextContent('2 of 6 applications have an incomplete list')
    expect(unknown).toHaveTextContent('1 advisory record could not be read')
    expect(unknown).not.toHaveTextContent('Nothing could be checked')
  })

  it('offers the similar vendor names on record, and asks about the one chosen', async () => {
    const seen = handlers({
      vendor: vendorAnswer({
        ...NO_VENDOR,
        verdict: 'unknown',
        suggestions: ['Zapier Inc', '<b>Zapier</b>'],
      }),
    })
    renderApp('/affected?type=vendor&q=Zapier')
    const unknown = await answer()
    expect(unknown).toHaveTextContent('A similar name is on record')
    expect(unknown).not.toHaveTextContent('No integrations are loaded')
    expect(within(unknown).getByRole('button', { name: '<b>Zapier</b>' })).toBeInTheDocument()
    await userEvent.setup().click(within(unknown).getByRole('button', { name: 'Zapier Inc' }))
    await waitFor(() => expect(seen).toContain('/trust/affected?vendor=Zapier+Inc'))
    expect(seen.filter((url) => url.startsWith('/supply/'))).toEqual([]) // a vendor was chosen
    expect(await box()).toHaveValue('Zapier Inc')
  })

  it('leaves the reason to the server when a pinned version cannot be compared', async () => {
    const one = supplyAnswer().items[0]!
    handlers({
      supply: supplyAnswer({
        verdict: 'maybe',
        message: 'Maybe: its version cannot be compared.',
        items: [{ ...one, certain: false }],
      }),
    })
    renderApp('/affected?type=package&q=lodash')
    expect(await answer()).toHaveTextContent('Maybe: its version cannot be compared.')
    const main = document.querySelector('main')
    expect(main).not.toHaveTextContent(/not? (version is )?pinned/i)
    expect(main).toHaveTextContent('May be affected: the version cannot be compared')
  })

  it('shows what the server says about a version it refuses', async () => {
    handlers()
    server.use(
      http.get(`${API}/supply/affected`, () => error(422, 'validation_error', 'Give one version')),
    )
    renderApp('/affected?type=package&q=lodash@4')
    expect(await screen.findByRole('alert')).toHaveTextContent('Give one version')
    expect(screen.queryByRole('region', { name: /^Answer/ })).not.toBeInTheDocument()
  })

  it('"not affected" and "cannot say" are told apart by word, sentence and shape', async () => {
    handlers({
      vendor: vendorAnswer({
        verdict: 'clear',
        affected: false,
        items: [],
        message: 'No integration of Acme.',
      }),
    })
    const { unmount } = renderApp('/affected?type=vendor&q=Acme')
    const no = await answer()
    expect(no).toHaveTextContent('Not affected')
    expect(no).toHaveTextContent('40 integrations checked.')
    expect(no).toHaveAttribute('data-verdict', 'clear')
    expect(screen.queryByText('Revocation plan')).not.toBeInTheDocument()
    unmount()

    handlers({
      vendor: vendorAnswer({
        verdict: 'unknown',
        affected: false,
        items: [],
        integrations_checked: 0,
        message: 'No integrations are known.',
      }),
    })
    renderApp('/affected?type=vendor&q=Acme')
    const unknown = await answer()
    expect(unknown).toHaveTextContent('We cannot say')
    expect(unknown).toHaveTextContent('That is not the same as not using this vendor')
    expect(unknown).not.toHaveTextContent('Not affected')
    expect(unknown).toHaveAttribute('data-verdict', 'unknown')
    expect(within(unknown).getByRole('link', { name: 'Import integrations' })).toBeInTheDocument()
  })

  it('an advisory nobody loaded is "cannot say", with the reason from the server', async () => {
    handlers({
      supply: supplyAnswer({
        verdict: 'unknown',
        affected: false,
        items: [],
        advisories: [],
        projects_checked: 0,
        message: 'CVE-1999-0001 is not among the advisories held here.',
      }),
    })
    renderApp('/affected?q=CVE-1999-0001')
    const unknown = await answer()
    expect(screen.getByText('Looked up as a CVE or advisory id')).toBeInTheDocument()
    expect(unknown).toHaveTextContent('We cannot say')
    expect(unknown).toHaveTextContent('is not among the advisories held here')
  })

  it('a version that is not pinned is "may be affected"', async () => {
    const one = supplyAnswer()
    handlers({
      supply: {
        ...one,
        verdict: 'maybe',
        items: one.items.map((i) => ({
          ...i,
          certain: false,
          package: { ...i.package, version: null, pinned: false },
        })),
      },
    })
    renderApp('/affected?type=package&q=lodash')
    expect(await answer()).toHaveTextContent('May be affected')
    expect(screen.getByRole('table', { name: 'Exposed applications' })).toHaveTextContent(
      'May be affected: the version is not pinned',
    )
  })

  it('integrations that are all switched off do not read as live access', async () => {
    handlers({ vendor: vendorAnswer({ verdict: 'off', items: [integration({ enabled: false })] }) })
    renderApp('/affected?type=vendor&q=Zapier')
    const off = await answer()
    expect(off).toHaveTextContent('In use, but switched off')
    expect(off).toHaveTextContent('The integration is switched off, so this is not live access')
  })

  it('an owner nobody checked is not shown as fine', async () => {
    handlers({
      vendor: vendorAnswer({
        items: [
          integration({ owner_state: 'unverified' }),
          integration({ id: 'i3', owner_state: 'departed' }),
          integration({ id: 'i4', owner_state: 'on_the_moon' }),
        ],
      }),
    })
    renderApp('/affected?type=vendor&q=Zapier')
    const table = await screen.findByRole('table', { name: 'Exposed integrations' })
    expect(within(table).getByText('Not checked against HR')).toBeInTheDocument()
    expect(within(table).getByText('Has left the organization')).toBeInTheDocument()
    expect(within(table).getByText('State not recognised: on_the_moon')).toBeInTheDocument()
    expect(ownerStateText('ok')).toBeNull()
  })

  it('asks for something to look up, and never looks a range up as if it were a name', async () => {
    const seen = handlers()
    renderApp('/affected')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Check' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Type a vendor')
    for (const text of ['requests>=2', 'lodash@4.17.x', 'lodash 4.17.x']) {
      await user.clear(await box())
      await user.type(await box(), text)
      await user.click(screen.getByRole('button', { name: 'Check' }))
      expect(await screen.findByRole('alert')).toHaveTextContent('cannot be looked up')
    }
    expect(seen).toEqual([])
  })

  it('shows an error with a retry, and a refusal without one', async () => {
    handlers()
    let status = 500
    server.use(
      http.get(`${API}/trust/affected`, () =>
        status === 200
          ? HttpResponse.json(vendorAnswer())
          : error(status, 'x', status === 500 ? 'Backend is down' : 'Not allowed for your role'),
      ),
    )
    const { unmount } = renderApp('/affected?type=vendor&q=Zapier')
    expect(await screen.findByRole('alert')).toHaveTextContent('Backend is down')
    status = 200
    await userEvent.setup().click(screen.getByRole('button', { name: 'Try again' }))
    expect(await answer()).toBeInTheDocument()
    unmount()
    status = 403
    renderApp('/affected?type=vendor&q=Zapier')
    expect(await screen.findByRole('alert')).toHaveTextContent('You do not have access to this')
    expect(screen.queryByRole('button', { name: 'Try again' })).not.toBeInTheDocument()
  })

  it('names the chosen organization in the request, and leaves its column out', async () => {
    prefs.setOrganization('org-b')
    handlers()
    const asked: (string | null)[] = []
    server.use(
      http.get(`${API}/trust/affected`, ({ request }) => {
        asked.push(request.headers.get('x-organization'))
        return HttpResponse.json(vendorAnswer())
      }),
    )
    renderApp('/affected?type=vendor&q=Zapier')
    await waitFor(() => expect(asked.at(-1)).toBe('org-b'))
    const table = await screen.findByRole('table', { name: 'Exposed integrations' })
    expect(within(table).queryByRole('columnheader', { name: 'Organization' })).toBeNull()
  })

  it('shows a name with markup as text', async () => {
    const name = '<img src=x onerror=alert(1)>'
    handlers({ vendor: vendorAnswer({ items: [integration({ name, vendor: name })] }) })
    const { container } = renderApp(`/affected?type=vendor&q=${encodeURIComponent(name)}`)
    expect(await screen.findByText(name)).toBeInTheDocument()
    expect(container.querySelector('img[src="x"]')).toBeNull()
  })

  it('has no accessibility violations a script can find', async () => {
    handlers()
    const { container } = renderApp('/affected?type=vendor&q=Zapier')
    await screen.findByRole('list', { name: 'Steps, in order' })
    expect(await axe(container)).toHaveNoViolations()
  })
})

describe('TRM-10 the revocation plan', () => {
  beforeEach(() => signedInAs(makeUser('analyst')))

  it('TRM-10-T01 and T02 lists the steps in order, each with who does it', async () => {
    handlers()
    renderApp('/affected?type=vendor&q=Zapier')
    const steps = within(await screen.findByRole('list', { name: 'Steps, in order' })).getAllByRole(
      'listitem',
    )
    expect(steps.map((s) => s.textContent?.slice(0, 12))).toEqual([
      '1.Suspend ac',
      '2.Disable th',
      '3.Rotate sec',
      '4.Check it w',
    ])
    for (const s of steps) expect(s).toHaveTextContent(/Owner(ana@example\.test|security team)/)
    expect(steps[2]).toHaveTextContent('(The owner has left)')
    expect(screen.getByText('This is a plan: TRUSTGRID changes nothing.')).toBeInTheDocument()
  })

  it('copies the plan as text, and says so when the browser does not allow it', async () => {
    handlers()
    renderApp('/affected?type=vendor&q=Zapier')
    const user = userEvent.setup()
    const copy = await screen.findByRole('button', { name: 'Copy the plan' })
    await user.click(copy)
    expect(await screen.findByText('Copied.')).toBeInTheDocument()
    const text = await navigator.clipboard.readText()
    expect(text).toContain('1. Suspend access: Suspend the tokens of Zapier Automations')
    expect(text).toContain('Owner: security team (The owner has left)')
    vi.spyOn(navigator.clipboard, 'writeText').mockRejectedValueOnce(new Error('blocked'))
    await user.click(copy)
    expect(await screen.findByText(/did not allow copying/)).toBeInTheDocument()
  })

  it('TRM-10-T03 downloads the Markdown runbook with the token, under a safe name', async () => {
    handlers()
    let authorization: string | null = null
    let fail = true
    server.use(
      http.get(`${API}/trust/revocation-plan/export`, ({ request }) => {
        authorization = request.headers.get('authorization')
        return fail
          ? error(500, 'internal_error', 'Backend is down')
          : new HttpResponse('# Revocation plan', { headers: { 'content-type': 'text/markdown' } })
      }),
    )
    const saved: Blob[] = []
    const names: string[] = []
    const { createObjectURL, revokeObjectURL } = URL
    URL.createObjectURL = (blob) => (saved.push(blob as Blob), 'blob:x')
    URL.revokeObjectURL = () => {}
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (
      this: HTMLAnchorElement,
    ) {
      names.push(this.download)
    })
    try {
      renderApp('/affected?type=vendor&q=Zapier')
      const user = userEvent.setup()
      const button = await screen.findByRole('button', { name: 'Download as Markdown' })
      await user.click(button)
      expect(await screen.findByRole('alert')).toHaveTextContent('Backend is down')
      expect(saved).toHaveLength(0)
      fail = false
      await user.click(button)
      await waitFor(() => expect(names).toEqual(['revocation-plan-zapier.md']))
      expect(authorization).toBe('Bearer access-token-1')
      expect(await saved[0]!.text()).toBe('# Revocation plan')
    } finally {
      click.mockRestore()
      Object.assign(URL, { createObjectURL, revokeObjectURL })
    }
  })

  it('a name cannot add a step to the copied text or a path to the file name', () => {
    const plan = { ...PLAN, vendor: 'Evil\n9. Do harm' }
    const text = planText(plan, [step({ target: 'a\n2. Delete everything' })], null)
    expect(text.split('\n').filter((l) => /^\d+\./.test(l))).toHaveLength(1)
    expect(planFileName('../../Etc/Passwd "x"')).toBe('revocation-plan-etc-passwd-x.md')
    expect(planFileName('北京')).toBe('revocation-plan-vendor.md')
  })

  it('a plan that fails leaves the answer standing', async () => {
    handlers()
    server.use(http.get(`${API}/trust/revocation-plan`, () => error(500, 'x', 'The plan failed')))
    renderApp('/affected?type=vendor&q=Zapier')
    expect(await screen.findByRole('alert')).toHaveTextContent('The plan failed')
    expect(await answer()).toHaveTextContent('Yes: 2 integrations')
  })
})

describe('what was typed', () => {
  const EITHER = ['vendor', 'package']
  it.each([
    ['Zapier', EITHER],
    ['okta', EITHER],
    ['monday.com', EITHER],
    ['JSONStream', EITHER],
    ['zope.interface', EITHER],
    ['event-stream', EITHER],
    ['Office 365', EITHER],
    ['requests 2.31.0', EITHER],
    ['Acme Cloud', ['vendor']],
    ['AT&T', ['vendor']],
    ['CVE-2024-34069', ['advisory']],
    ['cve 2024-34069', ['advisory']],
    ['CVE 2024 34069', ['advisory']],
    ['CVE-2024', ['advisory']],
    ['CVE2024-34069', ['advisory']],
    ['CVE\u20112024\u201134069', ['advisory']],
    ['MAL 2026 2307', ['advisory']],
    ['lodash,', EITHER],
    ['`lodash`', EITHER],
    ['GHSA-2g68-c3qc-8985', ['advisory']],
    ['MAL-2026-2307', ['advisory']],
    ['PYSEC-2024-154', ['advisory']],
    ['BIT-django-2022-28346', ['advisory']],
    ['bit-torrent', EITHER],
    ['lodash@4.17.20', ['package']],
    ['@scope/tool', ['package']],
    ['@scope/tool@1.2.3', ['package']],
    ['requests==2.31.0', ['package']],
    // Not one version: a package question that is refused, never a vendor that is "not found".
    ['requests>=2', ['package']],
    ['lodash@4.17.x', ['package']],
    ['lodash 4.17.x', ['package']],
    ['lodash ^4', ['package']],
    ['lodash latest', ['package']],
    ['babel/core', ['package']],
  ])('%s could be %j', (text, kinds) => {
    expect(guessKinds(text)).toEqual(kinds)
  })

  it('reads one version and nothing looser', () => {
    for (const good of [
      '1.0',
      '4.17.20',
      '2.0.0rc1',
      '1.0.0-beta.2',
      '1!2.0',
      '1.0.post1',
      '1.2+local.1',
      '2024.1',
    ])
      expect(readPackage(`lib@${good}`)?.version, good).toBe(good)
    for (const bad of [
      '4.17.x',
      '4.x',
      '4.X.1',
      '4.*',
      '^4.17',
      '~4',
      'latest',

      '1..2',
      '4.17.x-beta',
    ])
      expect(readPackage(`lib@${bad}`), bad).toBeNull()
    const started = performance.now()
    readPackage(`lib@1.0a${'1'.repeat(50)}!`)
    readPackage(`${'a-'.repeat(120)}!`)
    expect(performance.now() - started).toBeLessThan(100) // no pattern that explodes
  })

  it('writes an id the way the advisories do', () => {
    expect(readAdvisory(' cve 2024  34069 ')).toBe('cve-2024-34069')
    expect(readAdvisory('GHSA 2g68 c3qc 8985')).toBe('GHSA-2g68-c3qc-8985')
    // Copied out of a mail: other dashes, a full stop, no separator.
    for (const pasted of [
      'CVE\u20112024\u201334069',
      'CVE-2024-34069.',
      'CVE2024-34069',
      'CVE_2024_34069',
    ])
      expect(readAdvisory(pasted), pasted).toBe('CVE-2024-34069')
    for (const half of ['CVE-2024', 'CVE', 'CVE-2024-34069 and more', 'GHSA-2g68'])
      expect(readAdvisory(half), half).toBeNull()
    expect(readPackage('lodash,')?.name).toBe('lodash')
  })

  it('takes a package apart, and refuses what is not one version', () => {
    expect(readPackage('@scope/tool@1.2.3')).toEqual({ name: '@scope/tool', version: '1.2.3' })
    expect(readPackage('requests == 2.31.0')).toEqual({ name: 'requests', version: '2.31.0' })
    expect(readPackage('lodash v4.17.20')).toEqual({ name: 'lodash', version: '4.17.20' })
    expect(readPackage(' lodash ')).toEqual({ name: 'lodash', version: null })
    for (const bad of [
      'requests>=2',
      'lodash@^4',
      'lodash@4.17.x',
      'a b c',
      'lodash@latest',
      '../etc/passwd',
      '',
    ])
      expect(readPackage(bad)).toBeNull()
  })

  it('only asks what can be asked', () => {
    expect(problemWith('advisory', 'CVE-2024-1 and more')).toMatch(/one id/)
    expect(supplyQuery('advisory', ' CVE-2024-34069 ', '')).toEqual({ advisory: 'CVE-2024-34069' })
    expect(supplyQuery('package', 'x>1', 'npm')).toBeNull()
    expect(supplyQuery('vendor', 'Zapier', '')).toBeNull()
  })
})
