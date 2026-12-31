import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type { PlatformOverview } from '@/api/types'
import { makeUser } from '@/test/fixtures'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'

type Row = PlatformOverview['items'][number]
const row = (id: string, name: string, extra: Partial<Row> = {}): Row => ({
  id,
  name,
  active: true,
  created_at: null,
  identities: 1200,
  enterprise_users: 1,
  customer_users: 2,
  events: 5000,
  last_event_at: null,
  collectors: 4,
  collectors_failing: 0,
  ...extra,
})

const serve = (items: Row[]) =>
  server.use(
    http.get(`${API}/organizations/overview`, () =>
      HttpResponse.json({ items, total: items.length, staff_users: 4 }),
    ),
    ...overviewHandlers(),
  )

const tile = (name: string) => screen.getByText(name).closest('div')!

describe('UI-17 platform console', () => {
  it('UI-17-T06 shows every organization, its accounts, data and collectors', async () => {
    signedInAs(makeUser('admin'))
    serve([
      row('org-a', 'Northwind Traders', { collectors_failing: 1 }),
      row('org-b', 'Contoso Health', { active: false }),
    ])
    const { container } = renderApp('/platform')
    const table = await screen.findByRole('table', { name: 'Organizations' })
    expect(within(table).getByText('1 failing')).toBeInTheDocument()
    expect(within(table).getByText('disabled')).toBeInTheDocument()
    expect(tile('Platform accounts')).toHaveTextContent('4')
    expect(tile('Enterprise and customer accounts')).toHaveTextContent('6')
    expect(tile('Collectors on')).toHaveTextContent('8')
    expect(await axe(container)).toHaveNoViolations()
  })

  it('UI-17-T07 opening an organization switches to it', async () => {
    signedInAs(makeUser('admin'))
    serve([row('org-b', 'Contoso Health')])
    renderApp('/platform')
    await userEvent
      .setup()
      .click(await screen.findByRole('button', { name: 'Open Contoso Health' }))
    expect(await screen.findByRole('heading', { name: 'Overview' })).toBeInTheDocument()
    expect(screen.getByLabelText('Organization')).toHaveValue('org-b')
  })

  it('UI-17-T08 adding an enterprise shows its administrator password once', async () => {
    signedInAs(makeUser('admin'))
    serve([row('org-a', 'Northwind Traders')])
    let sent: unknown
    let taken = true
    server.use(
      http.post(`${API}/organizations/onboard`, async ({ request }) => {
        sent = await request.json()
        if (taken) return error(409, 'conflict', 'An organization with that name already exists')
        return HttpResponse.json(
          {
            organization: { id: 'org-c', name: 'Fabrikam', active: true, identities: 0 },
            admin: { id: 'u', email: 'it@fabrikam.test', role: 'enterprise' },
            temporary_password: 'Zq7-Temp-Pass-99',
          },
          { status: 201 },
        )
      }),
    )
    renderApp('/platform')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Add enterprise' }))
    const dialog = await screen.findByRole('dialog')
    const submit = within(dialog).getByRole('button', { name: 'Add enterprise' })
    expect(submit).toBeDisabled()
    await user.type(within(dialog).getByLabelText('Organization name'), 'Fabrikam')
    await user.type(within(dialog).getByLabelText("Administrator's email"), 'it@fabrikam.test')
    await user.click(submit)
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('already exists')
    taken = false
    await user.click(submit)
    expect(await screen.findByTestId('temporary-password')).toHaveTextContent('Zq7-Temp-Pass-99')
    expect(sent).toEqual({ name: 'Fabrikam', admin_email: 'it@fabrikam.test' })
    await user.click(screen.getByRole('button', { name: 'I have saved it' }))
    expect(screen.queryByTestId('temporary-password')).not.toBeInTheDocument()
  })

  it.each(['viewer', 'enterprise', 'customer'] as const)(
    'UI-17-T09 a %s neither sees the console in the menu nor opens it',
    async (role) => {
      signedInAs(makeUser(role))
      server.use(...overviewHandlers())
      renderApp('/platform')
      expect(await screen.findByRole('heading', { name: /do not have access/i })).toBeVisible()
      expect(screen.queryByRole('link', { name: 'Platform console' })).not.toBeInTheDocument()
    },
  )
})
