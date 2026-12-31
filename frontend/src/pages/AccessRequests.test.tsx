import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { delay, http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type { Elevation, ElevationPage, Verification, VerificationPage } from '@/api/access'
import { formatDateTime } from '@/lib/format'
import { prefs } from '@/lib/prefs'
import { makeIdentity, makeUser } from '@/test/fixtures'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'

const LONG = 'x'.repeat(240)
const later = (ms: number) => new Date(Date.now() + ms).toISOString()
const HOUR = 3_600_000

const elevation = (extra: Partial<Elevation> = {}): Elevation => ({
  id: 'el-1',
  organization_id: 'org-a',
  identity_id: 'id-1',
  identity_name: 'Example Operator',
  role: 'Global Administrator',
  scope: '*',
  reason: 'Restore the mail service',
  duration_minutes: 90,
  status: 'pending',
  requested_by: 'analyst@demo.test',
  requested_at: '2026-12-24T09:00:00Z',
  decided_by: null,
  decided_at: null,
  decision_reason: null,
  expires_at: null,
  ended_at: null,
  can_decide: true,
  ...extra,
})
const active = (extra: Partial<Elevation> = {}) =>
  elevation({
    id: 'el-2',
    status: 'active',
    decided_by: 'admin@demo.test',
    decided_at: later(-HOUR / 2),
    expires_at: later(HOUR + 30_000),
    ...extra,
  })
const check = (extra: Partial<Verification> = {}): Verification => ({
  id: 've-1',
  organization_id: 'org-a',
  request_type: 'password_reset',
  subject: 'ana@example.test',
  requested_via: 'email',
  note: null,
  status: 'pending',
  channel: null,
  evidence: null,
  created_by: 'analyst@demo.test',
  created_at: later(-60_000),
  completed_by: null,
  completed_at: null,
  expires_at: later(HOUR + 30_000),
  action: 'Reset the password of ana@example.test',
  ...extra,
})
const VERIFIED = check({
  id: 've-2',
  status: 'verified',
  channel: 'phone_on_file',
  evidence: 'Called the number on file',
  completed_by: 'lead@demo.test',
  completed_at: later(-30_000),
})

interface Seen {
  method: string
  path: string
  query: URLSearchParams
  body: unknown
  organization: string | null
}
function handlers({
  elevations = [elevation()],
  checks = [check(), VERIFIED],
}: { elevations?: Elevation[]; checks?: Verification[] } = {}) {
  const seen: Seen[] = []
  let access = elevations
  let list = checks
  const note = async (request: Request) => {
    const url = new URL(request.url)
    const text = await request.text()
    seen.push({
      method: request.method,
      path: url.pathname.replace(API, ''),
      query: url.searchParams,
      body: text ? (JSON.parse(text) as unknown) : null,
      organization: request.headers.get('x-organization'),
    })
  }
  server.use(
    http.get(`${API}/elevations`, async ({ request }) => {
      await note(request)
      const status = new URL(request.url).searchParams.get('status')
      const items = access.filter((e) => !status || e.status === status)
      return HttpResponse.json({
        items,
        total: items.length,
        page: 1,
        page_size: 25,
        by_status: {},
      } satisfies ElevationPage)
    }),
    http.post(`${API}/elevations`, async ({ request }) => {
      await note(request)
      const made = elevation({ id: 'el-9', can_decide: false })
      access = [made, ...access]
      return HttpResponse.json(made, { status: 201 })
    }),
    http.post(`${API}/elevations/:id/:move`, async ({ request, params }) => {
      await note(request)
      const to = { approve: 'active', reject: 'rejected', revoke: 'revoked' } as const
      const status = to[params.move as keyof typeof to]
      access = access.map((e) => (e.id === params.id ? { ...e, status } : e))
      return HttpResponse.json(access.find((e) => e.id === params.id))
    }),
    http.get(`${API}/verifications`, async ({ request }) => {
      await note(request)
      const status = new URL(request.url).searchParams.get('status')
      const items = list.filter((e) => !status || e.status === status)
      return HttpResponse.json({
        items,
        total: items.length,
        page: 1,
        page_size: 25,
        by_status: {},
      } satisfies VerificationPage)
    }),
    http.post(`${API}/verifications`, async ({ request }) => {
      await note(request)
      list = [check({ id: 've-9' }), ...list]
      return HttpResponse.json(list[0], { status: 201 })
    }),
    http.post(`${API}/verifications/:id/:move`, async ({ request, params }) => {
      await note(request)
      const status = params.move === 'perform' ? ('used' as const) : ('verified' as const)
      list = list.map((c) => (c.id === params.id ? { ...c, status } : c))
      return HttpResponse.json(list.find((c) => c.id === params.id))
    }),
    http.get(`${API}/identities`, async ({ request }) => {
      await note(request)
      return HttpResponse.json({
        items: [
          makeIdentity(1, { name: 'Example Operator', external_id: 'op@example.test' }),
          makeIdentity(2, { name: 'Example Operator', external_id: 'op2@x.test', enabled: false }),
        ],
        total: 12,
        page: 1,
        page_size: 8,
      })
    }),
    ...overviewHandlers(),
  )
  return seen
}
const rowsOf = async (name: string) =>
  within(await screen.findByRole('table', { name }))
    .getAllByRole('row')
    .slice(1)
const posts = (seen: Seen[]) => seen.filter((s) => s.method === 'POST')

beforeEach(() => {
  prefs.setOrganization('org-a')
  signedInAs(makeUser('admin'))
})
afterEach(() => delete document.documentElement.dataset.theme)

describe('IDN-14 temporary access', () => {
  it('IDN-14-T01 asks for a role for an identity that was searched for', async () => {
    const seen = handlers()
    renderApp('/access-requests')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Ask for access' }))
    const dialog = await screen.findByRole('dialog', { name: 'Ask for temporary access' })
    await user.click(within(dialog).getByRole('button', { name: 'Send the request' }))
    expect(within(dialog).getByText('Choose who gets the role.')).toBeInTheDocument()
    expect(within(dialog).getByText('Name the role.')).toBeInTheDocument()
    expect(within(dialog).getByText('Say why it is needed.')).toBeInTheDocument()
    expect(posts(seen)).toEqual([])

    await user.type(within(dialog).getByLabelText('Who gets it'), 'oper')
    // Two people with one name are told apart, and a switched-off account is marked.
    const [first, second] = await within(dialog).findAllByRole('radio', {
      name: /Example Operator/,
    })
    expect(second!.closest('label')).toHaveTextContent('switched off')
    expect(dialog).toHaveTextContent('2 of 12 shown')
    await user.click(first!)
    await user.type(within(dialog).getByLabelText('Role'), 'Global Administrator')
    await user.selectOptions(within(dialog).getByLabelText('For how long'), '120')
    await user.type(within(dialog).getByLabelText('Why'), 'Restore the mail service')
    await user.click(within(dialog).getByRole('button', { name: 'Send the request' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(posts(seen)).toMatchObject([
      {
        path: '/elevations',
        organization: 'org-a',
        body: {
          identity_id: 'id-1',
          role: 'Global Administrator',
          scope: '*',
          reason: 'Restore the mail service',
          duration_minutes: 120,
        },
      },
    ])
    expect(await screen.findByText(/someone else has to approve it/i)).toBeInTheDocument()
  })

  it('pressing Enter in the search does not send the request', async () => {
    const seen = handlers()
    renderApp('/access-requests')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Ask for access' }))
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('Who gets it'), 'oper{Enter}')
    await within(dialog).findAllByRole('radio')
    expect(within(dialog).queryByText('Name the role.')).not.toBeInTheDocument()
    expect(posts(seen)).toEqual([])
  })

  it('IDN-14-T02 shows the approver exactly what is granted, then approves it', async () => {
    const seen = handlers()
    renderApp('/access-requests')
    const user = userEvent.setup()
    await user.click(
      await screen.findByRole('button', {
        name: 'Approve Global Administrator for Example Operator',
      }),
    )
    const dialog = await screen.findByRole('dialog')
    for (const part of ['Example Operator', 'Global Administrator', 'everywhere', '1 h 30 min'])
      expect(dialog).toHaveTextContent(part)
    expect(dialog).toHaveTextContent('The time counts from now')
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(posts(seen)).toMatchObject([
      { path: '/elevations/el-1/approve', organization: 'org-a', body: null },
    ])
    // Its button is gone; the keyboard stays in the page.
    await waitFor(() =>
      expect(document.querySelector('main')).toContainElement(
        document.activeElement as HTMLElement,
      ),
    )
  })

  it.each([
    ['Reject', elevation(), 'reject', 'Reject'],
    ['End', active(), 'revoke', 'End the access'],
  ] as const)('%s needs a reason', async (verb, item, move, submit) => {
    const seen = handlers({ elevations: [item] })
    renderApp('/access-requests')
    const user = userEvent.setup()
    await user.click(
      await screen.findByRole('button', {
        name: `${verb} Global Administrator for Example Operator`,
      }),
    )
    const dialog = await screen.findByRole('dialog')
    await user.click(within(dialog).getByRole('button', { name: submit }))
    expect(within(dialog).getByText('Say why, in a few words.')).toBeInTheDocument()
    expect(posts(seen)).toEqual([])
    await user.type(within(dialog).getByLabelText('Why'), 'Not needed')
    await user.click(within(dialog).getByRole('button', { name: submit }))
    await waitFor(() =>
      expect(posts(seen)).toMatchObject([
        { path: `/elevations/${item.id}/${move}`, body: { reason: 'Not needed' } },
      ]),
    )
  })

  it('does not let "active" pass for a change in a real directory', async () => {
    handlers({ elevations: [active()] })
    renderApp('/access-requests')
    await rowsOf('Temporary access')
    expect(document.querySelector('main')).toHaveTextContent('No real system is changed')
  })

  it('IDN-14-T04 says that someone else must approve your own request', async () => {
    handlers({ elevations: [elevation({ can_decide: false })] })
    renderApp('/access-requests')
    const [row] = await rowsOf('Temporary access')
    expect(row).toHaveTextContent('Someone else must approve this')
    expect(row).toHaveTextContent(
      'nobody approves their own request, or access for their own account',
    )
    expect(within(row!).queryByRole('button')).not.toBeInTheDocument()
  })

  it.each([['admin' as const], ['analyst' as const]])(
    'a request that waited too long says only that, to an %s',
    async (role) => {
      signedInAs(makeUser(role))
      const decision_reason =
        'Nobody decided on this within 7 days. Ask again if it is still needed.'
      handlers({ elevations: [elevation({ can_decide: false, decision_reason })] })
      renderApp('/access-requests')
      const [row] = await rowsOf('Temporary access')
      expect(row).toHaveTextContent('Nobody decided on this within 7 days')
      expect(row).not.toHaveTextContent('Someone else must approve this')
      expect(row).not.toHaveTextContent('Waits for someone who may approve')
      expect(within(row!).queryByRole('button')).not.toBeInTheDocument()
    },
  )

  it('someone who may not approve is told who can', async () => {
    signedInAs(makeUser('analyst'))
    handlers({ elevations: [elevation(), active()] })
    renderApp('/access-requests')
    const [row] = await rowsOf('Temporary access')
    expect(row).toHaveTextContent('Waits for someone who may approve')
    expect(screen.queryByRole('button', { name: /^(Approve|Reject|End)/ })).not.toBeInTheDocument()
  })

  it('keeps the buttons to decide in view on a phone, where the table scrolls sideways', async () => {
    handlers()
    signedInAs(makeUser('enterprise'))
    renderApp('/access-requests')
    const approve = await screen.findByRole('button', { name: /^Approve/ })
    // jsdom lays nothing out: the class is what can be checked here, a picture shows the rest.
    expect(approve.closest('td')).toHaveClass('max-sm:sticky', 'max-sm:right-0')
  })

  it('a decision that came too late says why, and the list is read again', async () => {
    const seen = handlers()
    server.use(
      http.post(`${API}/elevations/:id/approve`, () =>
        error(409, 'conflict', 'This request was already rejected'),
      ),
    )
    renderApp('/access-requests')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: /^Approve/ }))
    const dialog = await screen.findByRole('dialog')
    const before = seen.length
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }))
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('already rejected')
    expect(seen.length).toBeGreaterThan(before)
  })

  it('shows how long is left and when it ends, in the zone of the viewer', async () => {
    const item = active()
    handlers({ elevations: [item] })
    renderApp('/access-requests')
    const [row] = await rowsOf('Temporary access')
    expect(row).toHaveTextContent('1 h left')
    expect(row).toHaveTextContent(`Ends ${formatDateTime(item.expires_at)}`)
    expect(screen.getByText(/Times are in your time zone/)).toBeInTheDocument()
  })

  it('IDN-14-T03 turns to expired without a reload, and asks the server until it agrees', async () => {
    const seen = handlers({ elevations: [active({ expires_at: later(1200) })] })
    renderApp('/access-requests')
    const [row] = await rowsOf('Temporary access')
    expect(row).toHaveTextContent('Active')
    expect(row).toHaveTextContent('Less than a minute left')
    const before = seen.length
    expect(
      await screen.findByText('Expired', { selector: 'td *' }, { timeout: 3000 }),
    ).toBeVisible()
    // Only the server takes the role away: until it says so, that is not claimed.
    expect((await rowsOf('Temporary access'))[0]).toHaveTextContent('The role is being taken away')
    await waitFor(() => expect(seen.length).toBeGreaterThan(before))
  })

  it('shows how a request ended, by whom and why', async () => {
    handlers({
      elevations: [
        elevation({
          status: 'rejected',
          decided_by: 'admin@demo.test',
          decided_at: '2026-12-24T10:00:00Z',
          decision_reason: 'Use the helpdesk role',
        }),
        elevation({ id: 'x', status: 'expired', ended_at: '2026-12-24T12:00:00Z' }),
        elevation({ id: 'y', status: 'on_the_moon' as Elevation['status'] }),
      ],
    })
    renderApp('/access-requests')
    const [rejected, expired, odd] = await rowsOf('Temporary access')
    expect(rejected).toHaveTextContent('Rejected')
    expect(rejected).toHaveTextContent('admin@demo.test')
    expect(rejected).toHaveTextContent('Use the helpdesk role')
    expect(expired).toHaveTextContent('Expired')
    expect(expired).toHaveTextContent('Ended')
    expect(odd).toHaveTextContent('on_the_moon')
  })

  it('platform staff choose an organization before asking', async () => {
    prefs.setOrganization(null)
    handlers()
    renderApp('/access-requests')
    expect(await screen.findByText(/Choose an organization at the top/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Ask for access' })).not.toBeInTheDocument()
    expect((await rowsOf('Temporary access'))[0]).toHaveTextContent('Northwind Traders')
  })

  it('a reader sees the list and no way to ask', async () => {
    signedInAs(makeUser('viewer'))
    handlers()
    renderApp('/access-requests')
    await rowsOf('Temporary access')
    expect(screen.queryByRole('button', { name: 'Ask for access' })).not.toBeInTheDocument()
  })

  it('filters by status in the address, and an empty answer says why', async () => {
    const seen = handlers()
    renderApp('/access-requests?status=active')
    expect(await screen.findByText('No request with this status')).toBeInTheDocument()
    expect(seen.find((s) => s.path === '/elevations')?.query.get('status')).toBe('active')
    await userEvent.setup().click(screen.getByRole('button', { name: 'Show all' }))
    expect(await rowsOf('Temporary access')).toHaveLength(1)
  })
})

describe('RSP-08 second-channel checks', () => {
  const page = '/access-requests?tab=checks'

  it('RSP-08-T01 starts a check, and warns about contact details in the request', async () => {
    const seen = handlers()
    renderApp(page)
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Start a check' }))
    const dialog = await screen.findByRole('dialog', { name: 'Start a second-channel check' })
    await user.click(within(dialog).getByRole('button', { name: 'Start the check' }))
    expect(within(dialog).getByText('Say how the request came in.')).toBeInTheDocument()
    expect(within(dialog).getByText('Name the account or person.')).toBeInTheDocument()
    expect(posts(seen)).toEqual([])
    await user.selectOptions(within(dialog).getByLabelText('What was asked for'), 'mfa_reset')
    await user.type(within(dialog).getByLabelText('For which account or person'), 'ana@x.test')
    await user.selectOptions(within(dialog).getByLabelText('How the request came in'), 'chat')
    await user.click(within(dialog).getByRole('button', { name: 'Start the check' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(posts(seen)).toMatchObject([
      {
        path: '/verifications',
        organization: 'org-a',
        body: { request_type: 'mfa_reset', subject: 'ana@x.test', requested_via: 'chat' },
      },
    ])
  })

  it('RSP-08-T02 never offers the channel the request came through, and says why', async () => {
    const seen = handlers()
    renderApp(page)
    const user = userEvent.setup()
    await user.click(
      await screen.findByRole('button', { name: 'Record the result for ana@example.test' }),
    )
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).queryByRole('radio', { name: 'Email' })).not.toBeInTheDocument()
    expect(within(dialog).getByRole('radio', { name: 'Phone number on file' })).toBeInTheDocument()
    expect(dialog).toHaveTextContent('The request came by email, so email is not offered')
    expect(dialog).toHaveTextContent(/no passwords, codes or keys/i)
    await user.click(within(dialog).getByRole('button', { name: 'Save the result' }))
    expect(within(dialog).getByText('Choose the channel you used.')).toBeInTheDocument()
    expect(within(dialog).getByText('Say what the result was.')).toBeInTheDocument()
    expect(within(dialog).getByText('Say what was checked.')).toBeInTheDocument()
    expect(posts(seen)).toEqual([])
    await user.click(within(dialog).getByRole('radio', { name: 'Phone number on file' }))
    await user.click(within(dialog).getByRole('radio', { name: /^Confirmed/ }))
    await user.type(
      within(dialog).getByLabelText('What was checked'),
      'Called, asked for the ticket',
    )
    await user.click(within(dialog).getByRole('button', { name: 'Save the result' }))
    await waitFor(() =>
      expect(posts(seen)).toMatchObject([
        {
          path: '/verifications/ve-1/complete',
          organization: 'org-a',
          body: {
            channel: 'phone_on_file',
            passed: true,
            evidence: 'Called, asked for the ticket',
          },
        },
      ]),
    )
  })

  it('RSP-08-T03 nothing can be done before the check is verified, and then once', async () => {
    const seen = handlers()
    renderApp(page)
    const user = userEvent.setup()
    const [pending, verified] = await rowsOf('Second-channel checks')
    expect(pending).toHaveTextContent('Not verified, so nothing may be done yet')
    expect(within(pending!).queryByRole('button', { name: /^Do it/ })).not.toBeInTheDocument()
    expect(verified).toHaveTextContent('Phone number on file')
    expect(verified).toHaveTextContent('Called the number on file')
    expect(verified).toHaveTextContent('lead@demo.test')
    await user.click(
      within(verified!).getByRole('button', {
        name: 'Do it: Reset the password of ana@example.test',
      }),
    )
    const dialog = await screen.findByRole('dialog')
    expect(dialog).toHaveTextContent('simulated systems only')
    expect(dialog).toHaveTextContent('once')
    await user.click(within(dialog).getByRole('button', { name: 'Do it now' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(posts(seen).map((s) => s.path)).toEqual(['/verifications/ve-2/perform'])
    await waitFor(async () =>
      expect((await rowsOf('Second-channel checks'))[1]).toHaveTextContent('Verified and used'),
    )
    expect(screen.queryByRole('button', { name: /^Do it/ })).not.toBeInTheDocument()
  })

  it('a check that allows nothing is only a record', async () => {
    handlers({ checks: [{ ...VERIFIED, action: null }] })
    renderApp(page)
    const [row] = await rowsOf('Second-channel checks')
    expect(row).toHaveTextContent('Only a record')
    expect(within(row!).queryByRole('button')).not.toBeInTheDocument()
  })

  it('RSP-08-T04 a check that ran out of time turns to expired without a reload', async () => {
    handlers({ checks: [check({ expires_at: later(1200) })] })
    renderApp(page)
    expect(
      await screen.findByRole('button', { name: 'Record the result for ana@example.test' }),
    ).toBeInTheDocument()
    expect(
      await screen.findByText('Expired', { selector: 'td *' }, { timeout: 3000 }),
    ).toBeVisible()
    expect(screen.queryByRole('button', { name: /^Record/ })).not.toBeInTheDocument()
  })

  it('a check that did not pass allows nothing', async () => {
    handlers({ checks: [{ ...VERIFIED, status: 'failed' }] })
    renderApp(page)
    const [row] = await rowsOf('Second-channel checks')
    expect(row).toHaveTextContent('Not confirmed')
    expect(row).toHaveTextContent('Do not do what was asked')
    expect(within(row!).queryByRole('button')).not.toBeInTheDocument()
  })

  it('a reader has no buttons, and nobody mistakes the target for a real system', async () => {
    signedInAs(makeUser('viewer'))
    handlers()
    renderApp(page)
    await rowsOf('Second-channel checks')
    expect(document.querySelector('main')).toHaveTextContent('simulated systems only')
    expect(
      within(document.querySelector('main')!).queryByRole('button', { name: /Start|Record|Do it/ }),
    ).not.toBeInTheDocument()
  })

  it('no checks yet is said plainly', async () => {
    handlers({ checks: [] })
    renderApp(page)
    expect(await screen.findByText('No checks yet')).toBeInTheDocument()
  })
})

describe('access requests: the page', () => {
  it.each([
    ['/access-requests', 'elevations', 'Loading requests'],
    ['/access-requests?tab=checks', 'verifications', 'Loading checks'],
  ])(
    '%s shows loading, an error with a retry, and a refusal without one',
    async (url, path, label) => {
      handlers()
      let answer = () => error(500, 'internal_error', 'Backend is down')
      server.use(
        http.get(`${API}/${path}`, async () => {
          await delay(20)
          return answer()
        }),
      )
      const { unmount } = renderApp(url)
      expect(await screen.findByRole('status', { name: label })).toBeInTheDocument()
      expect(await screen.findByRole('alert')).toHaveTextContent('Backend is down')
      expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument()
      unmount()
      answer = () => error(403, 'forbidden', 'Not allowed for your role')
      renderApp(url)
      expect(await screen.findByRole('alert')).toHaveTextContent('You do not have access to this')
      expect(screen.queryByRole('button', { name: 'Try again' })).not.toBeInTheDocument()
    },
  )

  it('works with the keyboard: tabs, and focus back after Escape', async () => {
    handlers()
    renderApp('/access-requests')
    const user = userEvent.setup()
    const button = await screen.findByRole('button', { name: /^Approve/ })
    button.focus()
    await user.keyboard('{Enter}')
    await screen.findByRole('dialog')
    await user.keyboard('{Escape}')
    await waitFor(() => expect(button).toHaveFocus())
    screen.getByRole('tab', { name: 'Temporary access' }).focus()
    await user.keyboard('{ArrowRight}')
    expect(await screen.findByRole('table', { name: 'Second-channel checks' })).toBeInTheDocument()
  })

  it('shows what people typed as text, and lets long text wrap', async () => {
    handlers({
      elevations: [elevation({ identity_name: '<b>x</b>', reason: LONG })],
      checks: [{ ...VERIFIED, subject: '<b>x</b>', evidence: LONG }],
    })
    for (const url of ['/access-requests', '/access-requests?tab=checks']) {
      const { unmount } = renderApp(url)
      expect(await screen.findByText('<b>x</b>')).toBeInTheDocument()
      expect(screen.getByText(LONG).closest('.wrap-anywhere')).toBeTruthy()
      unmount()
    }
  })

  it('a customer has no such page', async () => {
    signedInAs(makeUser('customer'))
    handlers()
    renderApp('/access-requests')
    expect(await screen.findByRole('heading', { name: /do not have access/i })).toBeInTheDocument()
  })

  it.each(['light', 'dark'])('has no accessibility violations a script can find, %s', async (t) => {
    if (t === 'dark') document.documentElement.dataset.theme = 'dark'
    handlers({ elevations: [elevation(), active()] })
    const user = userEvent.setup()
    const first = renderApp('/access-requests')
    await rowsOf('Temporary access')
    expect(await axe(first.container)).toHaveNoViolations()
    await user.click(screen.getByRole('button', { name: 'Ask for access' }))
    await user.type(screen.getByLabelText('Who gets it'), 'oper')
    await screen.findAllByRole('radio')
    expect(await axe(screen.getByRole('dialog'))).toHaveNoViolations()
    first.unmount()
    const second = renderApp('/access-requests?tab=checks')
    await rowsOf('Second-channel checks')
    expect(await axe(second.container)).toHaveNoViolations()
    await user.click(screen.getByRole('button', { name: /^Record/ }))
    expect(await axe(await screen.findByRole('dialog'))).toHaveNoViolations()
  })
})
