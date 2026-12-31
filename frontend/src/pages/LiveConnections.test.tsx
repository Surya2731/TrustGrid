import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type { LiveConnection, LiveConnectionCreate, LiveConnectionList } from '@/api/live'
import { prefs } from '@/lib/prefs'
import { makeUser } from '@/test/fixtures'
import { makeConnection, makeConnections } from '@/test/live'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'

const SECRET = 'the-client-secret-value'
const HOSTILE = '<img src=x onerror=alert(1)>'
interface Call {
  method: string
  path: string
  body: unknown
  organization: string | null
}

/** A small backend that behaves as the contract says. */
const serve = (list: LiveConnectionList = makeConnections()) => {
  const state = { ...list, items: [...list.items] }
  const calls: Call[] = []
  const note = async (request: Request) => {
    const text = await request.text()
    calls.push({
      method: request.method,
      path: new URL(request.url).pathname.replace(`${API}/live-connections`, ''),
      body: text ? JSON.parse(text) : null,
      organization: request.headers.get('X-Organization'),
    })
  }
  const change = (id: unknown, extra: Partial<LiveConnection>) => {
    const at = state.items.findIndex((c) => c.id === id)
    state.items[at] = { ...state.items[at]!, ...extra }
    return HttpResponse.json(state.items[at])
  }
  server.use(
    http.get(`${API}/live-connections`, () => HttpResponse.json(state)),
    http.post(`${API}/live-connections`, async ({ request }) => {
      await note(request)
      const { kind, name, settings } = calls.at(-1)!.body as LiveConnectionCreate
      const made = makeConnection(9, { kind, name, settings, checked_at: null })
      state.items.push(made)
      return HttpResponse.json(made, { status: 201 })
    }),
    http.post(`${API}/live-connections/:id/check`, async ({ request, params }) => {
      await note(request)
      return change(params.id, { checked_at: '2026-11-10T12:00:00Z', problem: null })
    }),
    http.patch(`${API}/live-connections/:id`, async ({ request, params }) => {
      await note(request)
      return change(params.id, calls.at(-1)!.body as { enabled: boolean })
    }),
    http.delete(`${API}/live-connections/:id`, async ({ request, params }) => {
      await note(request)
      state.items = state.items.filter((c) => c.id !== params.id)
      return new HttpResponse(null, { status: 204 })
    }),
    http.get(`${API}/organizations`, () =>
      HttpResponse.json({
        items: [
          { id: 'org-a', name: 'Northwind Traders' },
          { id: 'org-b', name: 'Contoso Health' },
        ],
        total: 2,
      }),
    ),
    ...overviewHandlers(),
  )
  return { calls }
}
const enter = (role: 'admin' | 'analyst' | 'viewer' | 'enterprise' = 'admin', org = true) => {
  if (org) prefs.setOrganization('org-a')
  signedInAs(makeUser(role))
  return renderApp('/live-connections')
}
const card = (name = 'Test tenant 1') => screen.findByRole('region', { name })

describe('RSP-10 live connections', () => {
  it('RSP-10-T01 while live actions are off it says how to enable them, and offers nothing', async () => {
    serve(
      makeConnections([makeConnection(1, { enabled: true })], {
        allowed: false,
        how_to_enable: 'Set TRUSTGRID_ENABLE_LIVE_ACTIONS=true on the server.',
      }),
    )
    enter()
    const note = await screen.findByRole('note')
    expect(note).toHaveTextContent('Live actions are off')
    expect(note).toHaveTextContent('TRUSTGRID_ENABLE_LIVE_ACTIONS=true')
    expect(await card()).toHaveTextContent('on, but live actions are off')
    expect(screen.queryByRole('button', { name: 'Connect a system' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^Check/ })).not.toBeInTheDocument()
    // Switching off and removing are always possible.
    expect(screen.getByRole('button', { name: 'Switch off Test tenant 1' })).toBeEnabled()
    expect(screen.getByRole('button', { name: 'Remove Test tenant 1…' })).toBeEnabled()
  })

  it.each([
    [
      'Microsoft Entra ID',
      { Tenant: 'tenant-1', 'Client id': 'client-1', 'Client secret': SECRET },
      {
        kind: 'entra',
        settings: { tenant: 'tenant-1', client_id: 'client-1' },
        credential: { client_secret: SECRET },
      },
    ],
    [
      'Okta',
      { Domain: ' company.okta.example ', 'API token': SECRET },
      {
        kind: 'okta',
        settings: { domain: 'company.okta.example' },
        credential: { token: SECRET },
      },
    ],
    [
      'AWS',
      { Account: '123456789012', 'Access key id': 'key-id', 'Secret access key': SECRET },
      {
        kind: 'aws',
        settings: { account: '123456789012' },
        credential: { access_key_id: 'key-id', secret_access_key: SECRET },
      },
    ],
  ])(
    'connects %s with exactly what the server asks for, switched off',
    async (system, typed, sent) => {
      const { calls } = serve()
      const { queryClient } = enter()
      const user = userEvent.setup()
      await user.click(await screen.findByRole('button', { name: 'Connect a system' }))
      const dialog = screen.getByRole('dialog')
      expect(dialog).toHaveTextContent('For Northwind Traders. It starts switched off')
      await user.selectOptions(within(dialog).getByLabelText('System'), system)
      await user.type(within(dialog).getByLabelText('Name'), 'Test system')
      for (const [label, value] of Object.entries(typed))
        await user.type(within(dialog).getByLabelText(label), value)
      await user.click(within(dialog).getByRole('button', { name: 'Connect' }))
      expect(await screen.findByText(/Test system is connected, and switched off/)).toBeVisible()
      expect(calls).toEqual([
        { method: 'POST', path: '', body: { name: 'Test system', ...sent }, organization: 'org-a' },
      ])
      expect(await card('Test system')).toHaveTextContent('switched off')
      // The secret is nowhere any more: not on the page, not in what the app remembers.
      await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
      expect(document.body.innerHTML).not.toContain(SECRET)
      const remembered = [
        ...queryClient
          .getQueryCache()
          .getAll()
          .map((q) => q.state),
        ...queryClient
          .getMutationCache()
          .getAll()
          .map((m) => m.state),
        { ...localStorage },
        { ...sessionStorage },
      ]
      expect(JSON.stringify(remembered)).not.toContain(SECRET)
    },
  )

  it('types credentials hidden, and forgets them when the dialog closes or the system changes', async () => {
    serve()
    enter()
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Connect a system' }))
    const secret = screen.getByLabelText('Client secret')
    expect(secret).toHaveAttribute('type', 'password')
    expect(secret).toHaveAttribute('autocomplete', 'new-password')
    await user.type(secret, SECRET)
    await user.selectOptions(screen.getByLabelText('System'), 'Okta')
    expect(screen.getByLabelText('API token')).toHaveValue('')
    await user.selectOptions(screen.getByLabelText('System'), 'Microsoft Entra ID')
    expect(screen.getByLabelText('Client secret')).toHaveValue('')
    await user.type(screen.getByLabelText('Client secret'), SECRET)
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
    await user.click(await screen.findByRole('button', { name: 'Connect a system' }))
    expect(screen.getByLabelText('Client secret')).toHaveValue('')
  })

  it('says what is missing or wrong before anything is sent', async () => {
    const { calls } = serve()
    enter()
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Connect a system' }))
    await user.selectOptions(screen.getByLabelText('System'), 'AWS')
    await user.type(screen.getByLabelText('Account'), '1234')
    await user.click(screen.getByRole('button', { name: 'Connect' }))
    expect(screen.getByText('Give it a name.')).toBeInTheDocument()
    expect(screen.getByText('An AWS account number has 12 digits.')).toBeInTheDocument()
    expect(screen.getByText('Fill in the secret access key.')).toBeInTheDocument()
    expect(screen.getByLabelText('Name')).toHaveFocus()
    await user.selectOptions(screen.getByLabelText('System'), 'Okta')
    await user.type(screen.getByLabelText('Domain'), 'https://company.okta.example')
    await user.click(screen.getByRole('button', { name: 'Connect' }))
    expect(screen.getByText(/without https/)).toBeInTheDocument()
    expect(calls).toHaveLength(0)
  })

  it('switching on takes a confirmation that says real accounts will be changed', async () => {
    const { calls } = serve(makeConnections([makeConnection(1)]))
    enter()
    const user = userEvent.setup()
    const on = await screen.findByRole('button', { name: 'Switch on Test tenant 1…' })
    await user.click(on)
    const dialog = screen.getByRole('dialog', { name: 'Switch on Test tenant 1?' })
    expect(dialog).toHaveTextContent('Real accounts will be changed')
    expect(dialog).toHaveTextContent('runs in Northwind Traders can change real accounts')
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    expect(calls).toHaveLength(0)
    expect(await screen.findByRole('button', { name: 'Switch on Test tenant 1…' })).toHaveFocus()
    await user.click(screen.getByRole('button', { name: 'Switch on Test tenant 1…' }))
    await user.click(screen.getByRole('button', { name: 'Switch on for real accounts' }))
    await waitFor(async () => expect(await card()).toHaveTextContent('on: changes real accounts'))
    expect(calls).toMatchObject([
      { method: 'PATCH', body: { enabled: true }, organization: 'org-a' },
    ])
    // The safe direction needs no question.
    await user.click(screen.getByRole('button', { name: 'Switch off Test tenant 1' }))
    await waitFor(async () => expect(await card()).toHaveTextContent('switched off'))
    expect(calls.at(-1)).toMatchObject({ method: 'PATCH', body: { enabled: false } })
  })

  it.each([
    ['was never checked', { checked_at: null }],
    ['had a problem at the last check', { problem: 'The secret has expired' }],
  ])('one that %s cannot be switched on until a check has passed', async (_, extra) => {
    const { calls } = serve(makeConnections([makeConnection(1, extra)]))
    enter()
    const user = userEvent.setup()
    const on = await screen.findByRole('button', { name: 'Switch on Test tenant 1…' })
    expect(on).toBeDisabled()
    expect(on).toHaveAccessibleDescription(/^Check it first/)
    await user.click(on)
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Check Test tenant 1' }))
    await waitFor(() => expect(on).toBeEnabled())
    expect(screen.queryByText(/^Check it first/)).not.toBeInTheDocument()
    expect(calls.map((c) => c.method)).toEqual(['POST'])
  })

  it('one that is on can be switched off whatever its last check said', async () => {
    const { calls } = serve(
      makeConnections([makeConnection(1, { enabled: true, checked_at: null, problem: 'Gone' })]),
    )
    enter()
    await userEvent
      .setup()
      .click(await screen.findByRole('button', { name: 'Switch off Test tenant 1' }))
    await waitFor(() => expect(calls).toMatchObject([{ body: { enabled: false } }]))
  })

  it('a check says that it worked, or what is wrong', async () => {
    serve(makeConnections([makeConnection(1)]))
    enter()
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Check Test tenant 1' }))
    expect(
      await screen.findByText('Test tenant 1 answered. Nothing was changed there.'),
    ).toBeVisible()
    server.use(
      http.post(`${API}/live-connections/:id/check`, () =>
        HttpResponse.json(makeConnection(1, { problem: 'The secret has expired' })),
      ),
    )
    await user.click(screen.getByRole('button', { name: 'Check Test tenant 1' }))
    expect(await screen.findByText(/there is a problem: The secret has expired/)).toBeVisible()
    server.use(
      http.post(`${API}/live-connections/:id/check`, () =>
        error(409, 'conflict', 'Outside calls are switched off'),
      ),
    )
    await user.click(screen.getByRole('button', { name: 'Check Test tenant 1' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Outside calls are switched off')
  })

  it('removing asks first, and a refusal keeps the question open with the reason', async () => {
    const { calls } = serve(makeConnections([makeConnection(1)]))
    server.use(
      http.delete(
        `${API}/live-connections/:id`,
        () => error(409, 'conflict', 'A run is using it'),
        { once: true },
      ),
    )
    enter()
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Remove Test tenant 1…' }))
    const dialog = screen.getByRole('dialog')
    expect(dialog).toHaveTextContent('This cannot be undone')
    await user.click(within(dialog).getByRole('button', { name: 'Remove it' }))
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('A run is using it')
    await user.click(within(dialog).getByRole('button', { name: 'Remove it' }))
    expect(await screen.findByText('No real system is connected')).toBeInTheDocument()
    expect(screen.getByText('Test tenant 1 and its credential were removed.')).toBeInTheDocument()
    expect(calls).toMatchObject([{ method: 'DELETE', organization: 'org-a' }])
  })

  it.each(['viewer', 'analyst', 'enterprise'] as const)(
    'a role that may only look (%s) sees the list and no buttons',
    async (role) => {
      serve(makeConnections([makeConnection(1, { enabled: true })]))
      enter(role)
      const box = await card()
      expect(box).toHaveTextContent('on: changes real accounts')
      expect(box).toHaveTextContent('It cannot be shown')
      expect(within(box).queryByRole('button')).not.toBeInTheDocument()
      expect(screen.queryByRole('button', { name: 'Connect a system' })).not.toBeInTheDocument()
    },
  )

  it('looking at every organization, one has to be chosen before connecting', async () => {
    serve(makeConnections([makeConnection(1), makeConnection(2, { organization_id: 'org-b' })]))
    enter('admin', false)
    expect(await screen.findByText(/Choose an organization at the top/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Connect a system' })).not.toBeInTheDocument()
    expect(await card('Test tenant 2')).toHaveTextContent('Contoso Health')
  })

  it('offers only the systems that are not connected yet', async () => {
    serve(makeConnections([makeConnection(1)]))
    enter()
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Connect a system' }))
    const options = within(screen.getByLabelText('System')).getAllByRole('option')
    expect(options.map((o) => o.textContent)).toEqual(['Okta', 'AWS'])
  })

  it('shows hostile names as text, and has no accessibility problems, dialogs included', async () => {
    serve(makeConnections([makeConnection(1, { name: HOSTILE, problem: HOSTILE })]))
    enter()
    await card(HOSTILE)
    expect(document.querySelector('img[src="x"]')).toBeNull()
    expect(await axe(document.body)).toHaveNoViolations()
    const user = userEvent.setup()
    await user.click(screen.getByRole('button', { name: 'Connect a system' }))
    expect(await axe(screen.getByRole('dialog'))).toHaveNoViolations()
  })
})
