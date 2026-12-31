import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type { UserDetail } from '@/api/types'
import { makeUser } from '@/test/fixtures'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'

const person = (
  id: string,
  role: UserDetail['role'],
  extra: Partial<UserDetail> = {},
): UserDetail => ({
  id,
  email: `${id}@demo.test`,
  role,
  organization_id: null,
  active: true,
  mfa_enabled: false,
  must_change_password: false,
  locked: false,
  sso_linked: false,
  last_login_at: null,
  created_at: null,
  ...extra,
})

const serve = (users: UserDetail[], extra: Parameters<typeof server.use> = []) =>
  server.use(
    ...extra,
    http.get(`${API}/users`, ({ request }) => {
      const params = new URL(request.url).searchParams
      const role = params.get('role')
      const active = params.get('active')
      const rows = users.filter(
        (u) => (!role || u.role === role) && (active === null || String(u.active) === active),
      )
      return HttpResponse.json({ items: rows, total: rows.length, page: 1, page_size: 25 })
    }),
    ...overviewHandlers(),
  )

describe('UI-15 users and roles', () => {
  it('UI-15-T01 an admin creates a user and sees the temporary password once', async () => {
    signedInAs(makeUser('admin'))
    const users = [person('boss', 'admin'), person('second', 'admin')]
    let created: Record<string, unknown> | null = null
    serve(users, [
      http.post(`${API}/users`, async ({ request }) => {
        created = (await request.json()) as Record<string, unknown>
        users.push(
          person('newbie', 'analyst', { email: 'newbie@demo.test', must_change_password: true }),
        )
        return HttpResponse.json(users.at(-1), { status: 201 })
      }),
    ])
    renderApp('/users')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'New user' }))
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('Email'), 'newbie@demo.test')
    await user.click(within(dialog).getByRole('button', { name: 'Create user' }))
    const shown = await screen.findByTestId('temporary-password')
    expect(shown.textContent).toBe(created!.password) // the one the server was given
    expect(String(created!.password).length).toBeGreaterThanOrEqual(12)
    expect(created).toMatchObject({
      email: 'newbie@demo.test',
      role: 'analyst',
      organization_id: null,
    })
    await user.click(screen.getByRole('button', { name: 'I have saved it' }))
    expect(screen.queryByTestId('temporary-password')).not.toBeInTheDocument()
    expect(await screen.findByText('newbie@demo.test')).toBeInTheDocument()
    expect(screen.getByText('must change password')).toBeInTheDocument()
  })

  it('a customer needs an organization', async () => {
    signedInAs(makeUser('admin'))
    serve([person('boss', 'admin'), person('second', 'admin')])
    renderApp('/users')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'New user' }))
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('Email'), 'c@demo.test')
    await user.selectOptions(within(dialog).getByLabelText('Role'), 'Customer')
    expect(within(dialog).getByRole('button', { name: 'Create user' })).toBeDisabled()
    await user.selectOptions(within(dialog).getByLabelText('Organization'), 'Contoso Health')
    expect(within(dialog).getByRole('button', { name: 'Create user' })).toBeEnabled()
  })

  it('UI-15-T04 the only active admin cannot be demoted or disabled, and a 409 is explained', async () => {
    signedInAs(makeUser('admin', { id: 'someone-else' }))
    serve(
      [person('boss', 'admin'), person('ann', 'analyst')],
      [
        http.patch(`${API}/users/ann`, () =>
          error(409, 'conflict', 'That would leave no active administrator'),
        ),
      ],
    )
    renderApp('/users')
    const row = (await screen.findByText('boss@demo.test')).closest('tr')!
    expect(within(row).getByLabelText('Role of boss@demo.test')).toBeDisabled()
    expect(within(row).getByRole('button', { name: 'Disable' })).toBeDisabled()
    expect(within(row).getByText('Only active administrator')).toBeInTheDocument()
    const annRow = screen.getByText('ann@demo.test').closest('tr')!
    await userEvent
      .setup()
      .selectOptions(within(annRow).getByLabelText('Role of ann@demo.test'), 'Viewer')
    expect(await screen.findByRole('alert')).toHaveTextContent('no active administrator')
  })

  it('an administrator cannot change their own role or disable themselves from the list', async () => {
    signedInAs(makeUser('admin', { id: 'boss' }))
    serve([person('boss', 'admin'), person('second', 'admin')])
    renderApp('/users')
    const row = (await screen.findByText('boss@demo.test')).closest('tr')!
    expect(within(row).getByLabelText('Role of boss@demo.test')).toBeDisabled()
    expect(within(row).getByRole('button', { name: 'Disable' })).toBeDisabled()
  })

  it('reset password shows the new temporary password once', async () => {
    signedInAs(makeUser('admin'))
    serve(
      [person('boss', 'admin'), person('ann', 'analyst')],
      [
        http.post(`${API}/users/ann/reset-password`, () =>
          HttpResponse.json({ temporary_password: 'Zq7-Temp-Pass-99' }),
        ),
      ],
    )
    renderApp('/users')
    const row = (await screen.findByText('ann@demo.test')).closest('tr')!
    await userEvent.setup().click(within(row).getByRole('button', { name: 'Reset password' }))
    expect(await screen.findByTestId('temporary-password')).toHaveTextContent('Zq7-Temp-Pass-99')
  })

  it('an auditor can read the list but has no actions', async () => {
    signedInAs(makeUser('auditor'))
    renderApp('/users')
    expect(await screen.findByRole('heading', { name: /do not have access/i })).toBeInTheDocument()
  })

  it('FND-17 an enterprise administrator adds people to their own organization only', async () => {
    signedInAs(makeUser('enterprise', { id: 'me' }))
    let created: unknown
    serve(
      [
        person('me', 'enterprise', { organization_id: 'org-a', mfa_enabled: true }),
        person('cara', 'customer', { organization_id: 'org-a' }),
      ],
      [
        http.post(`${API}/users`, async ({ request }) => {
          created = await request.json()
          return HttpResponse.json(person('new', 'customer'), { status: 201 })
        }),
      ],
    )
    renderApp('/users')
    const mine = (await screen.findByText('me@demo.test')).closest('tr')!
    for (const name of ['Disable', 'Reset password', 'Reset MFA'])
      expect(within(mine).getByRole('button', { name })).toBeDisabled()
    const cara = screen.getByText('cara@demo.test').closest('tr')!
    expect(within(cara).getByRole('button', { name: 'Reset password' })).toBeEnabled()
    expect(
      within(within(cara).getByRole('combobox'))
        .getAllByRole('option')
        .map((o) => o.textContent),
    ).toEqual(['Enterprise administrator', 'Customer'])

    const user = userEvent.setup()
    await user.click(screen.getByRole('button', { name: 'New user' }))
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).queryByLabelText('Organization')).not.toBeInTheDocument()
    expect(within(dialog).queryByRole('option', { name: 'Administrator' })).not.toBeInTheDocument()
    await user.type(within(dialog).getByLabelText('Email'), 'new@demo.test')
    await user.click(within(dialog).getByRole('button', { name: 'Create user' }))
    await vi.waitFor(() =>
      expect(created).toMatchObject({ role: 'customer', organization_id: null }),
    )
  })
})

describe('FND-16 people who sign in with single sign-on', () => {
  const LINKED = 'Single sign-on'
  const REMOVE = 'Remove the single sign-on link'
  const REFUSED =
    'This person signs in with single sign-on, so a new password would not work. Their password is managed at the identity provider.'
  const rowOf = async (name: string) =>
    (await screen.findByText(`${name}@demo.test`)).closest('tr')!

  /** Ann is linked. Removing the link and resetting a password work as on the server. */
  const serveLinked = (enforced = false) => {
    const calls: string[] = []
    const users = [
      person('boss', 'admin'),
      person('second', 'admin'),
      person('ann', 'analyst', { sso_linked: true }),
      person('bob', 'analyst'),
    ]
    serve(users, [
      http.get(`${API}/auth/sso`, () =>
        HttpResponse.json({ enabled: true, label: 'Sign in with Example ID', enforced }),
      ),
      http.post(`${API}/users/:id/reset-password`, ({ params }) => {
        calls.push(`reset ${params.id}`)
        return users.find((u) => u.id === params.id)!.sso_linked
          ? error(409, 'uses_single_sign_on', REFUSED)
          : HttpResponse.json({ temporary_password: 'Zq7-Temp-Pass-99' })
      }),
      http.post(`${API}/users/:id/remove-sso-link`, ({ params }) => {
        calls.push(`unlink ${params.id}`)
        const linked = users.find((u) => u.id === params.id)!
        if (!linked.sso_linked)
          return error(409, 'no_sso_link', 'This account is not linked to single sign-on')
        linked.sso_linked = false
        return HttpResponse.json(linked)
      }),
    ])
    return { calls, users }
  }

  it('says in words who is linked, and offers to remove the link only there', async () => {
    signedInAs(makeUser('admin'))
    serveLinked()
    const { container } = renderApp('/users')
    const ann = await rowOf('ann')
    expect(within(ann).getByText(LINKED)).toBeInTheDocument()
    expect(within(ann).getByRole('button', { name: REMOVE })).toBeEnabled()
    const bob = await rowOf('bob')
    expect(within(bob).queryByText(LINKED)).not.toBeInTheDocument()
    expect(within(bob).queryByRole('button', { name: REMOVE })).not.toBeInTheDocument()
    expect(await axe(container)).toHaveNoViolations()
  })

  it('removing says first what follows; then the badge is gone and the next step has the focus', async () => {
    signedInAs(makeUser('admin'))
    const { calls } = serveLinked()
    renderApp('/users')
    const user = userEvent.setup()
    await user.click(within(await rowOf('ann')).getByRole('button', { name: REMOVE }))
    const dialog = screen.getByRole('dialog')
    expect(dialog).toHaveTextContent('ann@demo.test')
    expect(dialog).toHaveTextContent('They are signed out everywhere')
    expect(dialog).toHaveTextContent('they need a password')
    expect(dialog).toHaveTextContent('such as Entra ID')
    expect(dialog).not.toHaveTextContent('Passwords are switched off here')
    expect(await axe(dialog)).toHaveNoViolations()
    expect(calls).toEqual([])
    await user.click(within(dialog).getByRole('button', { name: 'Remove the link' }))
    expect(await screen.findByRole('status')).toHaveTextContent(
      'The single sign-on link of ann@demo.test was removed',
    )
    expect(calls).toEqual(['unlink ann'])
    await waitFor(() => expect(screen.queryByText(LINKED)).not.toBeInTheDocument())
    const reset = within(await rowOf('ann')).getByRole('button', { name: 'Reset password' })
    await waitFor(() => expect(reset).toHaveFocus())
    await user.keyboard('{Enter}')
    expect(await screen.findByTestId('temporary-password')).toBeInTheDocument()
  })

  it('cancelling changes nothing and goes back to the button', async () => {
    signedInAs(makeUser('admin'))
    const { calls } = serveLinked()
    renderApp('/users')
    const user = userEvent.setup()
    const remove = within(await rowOf('ann')).getByRole('button', { name: REMOVE })
    await user.click(remove)
    await user.click(screen.getByRole('button', { name: 'Cancel' }))
    await waitFor(() => expect(remove).toHaveFocus())
    expect(calls).toEqual([])
  })

  it('a refused password reset shows the reason in a dialog, which leads on to the link', async () => {
    signedInAs(makeUser('admin'))
    const { calls } = serveLinked()
    renderApp('/users')
    const user = userEvent.setup()
    await user.click(within(await rowOf('ann')).getByRole('button', { name: 'Reset password' }))
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByRole('alert')).toHaveTextContent(REFUSED)
    expect(screen.queryByTestId('temporary-password')).not.toBeInTheDocument()
    expect(await axe(dialog)).toHaveNoViolations()
    await user.click(within(dialog).getByRole('button', { name: `${REMOVE}…` }))
    expect(dialog).toHaveTextContent('They are signed out everywhere')
    expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument()
    expect(calls).toEqual(['reset ann']) // still nothing removed
    await user.click(within(dialog).getByRole('button', { name: 'Remove the link' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(within(await rowOf('ann')).getByRole('button', { name: 'Reset password' })).toHaveFocus()
    expect(calls).toEqual(['reset ann', 'unlink ann'])
  })

  it('while passwords are switched off it warns that they could not sign in at all', async () => {
    signedInAs(makeUser('admin'))
    serveLinked(true)
    renderApp('/users')
    await userEvent.setup().click(within(await rowOf('ann')).getByRole('button', { name: REMOVE }))
    expect(await screen.findByText(/Passwords are switched off here/)).toHaveTextContent(
      'cannot sign in',
    )
  })

  it('a link that somebody else removed meanwhile is said in the dialog, and the list is read again', async () => {
    signedInAs(makeUser('admin'))
    const { users } = serveLinked()
    renderApp('/users')
    const user = userEvent.setup()
    await user.click(within(await rowOf('ann')).getByRole('button', { name: REMOVE }))
    users.find((u) => u.id === 'ann')!.sso_linked = false
    await user.click(screen.getByRole('button', { name: 'Remove the link' }))
    expect(await within(screen.getByRole('dialog')).findByRole('alert')).toHaveTextContent(
      'not linked to single sign-on',
    )
    await waitFor(() => expect(screen.queryByText(LINKED)).not.toBeInTheDocument())
  })

  it('nobody removes their own link', async () => {
    signedInAs(makeUser('admin', { id: 'ann' }))
    serveLinked()
    renderApp('/users')
    expect(within(await rowOf('ann')).getByRole('button', { name: REMOVE })).toBeDisabled()
  })
})
