import { screen, waitFor } from '@testing-library/react'
import { axe } from 'vitest-axe'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { renderApp, overviewHandlers, signedInAs } from '@/test/render'
import { makeUser } from '@/test/fixtures'
import { API, error, server } from '@/test/server'

const TOKEN = 'access-token-secret-value-123'

const loginAs = async (email: string, password: string) => {
  const user = userEvent.setup()
  await user.type(await screen.findByLabelText('Email'), email)
  await user.type(screen.getByLabelText('Password'), password)
  await user.click(screen.getByRole('button', { name: 'Sign in' }))
  return user
}

const tokens = () =>
  HttpResponse.json({
    access_token: TOKEN,
    refresh_token: 'r',
    token_type: 'bearer',
    expires_in: 900,
  })

describe('UI-17 one sign-in, three doors', () => {
  it('UI-17-T01 each portal has its own address and tells the server which one it is', async () => {
    let sent: unknown
    server.use(
      ...overviewHandlers(),
      http.post(`${API}/auth/login`, async ({ request }) => {
        sent = await request.json()
        return tokens()
      }),
      http.get(`${API}/users/me`, () => HttpResponse.json(makeUser('enterprise'))),
    )
    const { container } = renderApp('/login/enterprise')
    expect(await screen.findByRole('heading', { name: 'Enterprise sign in' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Enterprise' })).toHaveAttribute('aria-current', 'page')
    expect(await axe(container)).toHaveNoViolations()
    await loginAs('admin@northwind.demo', 'Demo-Passw0rd!2026')
    expect(await screen.findByRole('heading', { name: 'Overview' })).toBeInTheDocument()
    expect(sent).toMatchObject({ portal: 'enterprise' })
  })

  it('UI-17-T02 the shared sign-in names no portal', async () => {
    let sent: object = {}
    server.use(
      ...overviewHandlers(),
      http.post(`${API}/auth/login`, async ({ request }) => {
        sent = (await request.json()) as object
        return tokens()
      }),
      http.get(`${API}/users/me`, () => HttpResponse.json(makeUser('customer'))),
    )
    renderApp('/login')
    await loginAs('customer@northwind.demo', 'Demo-Passw0rd!2026')
    expect(await screen.findByRole('heading', { name: 'Overview' })).toBeInTheDocument()
    expect(sent).not.toHaveProperty('portal')
  })

  it('UI-17-T03 the wrong door names the right one and links to it', async () => {
    server.use(
      http.post(`${API}/auth/login`, () =>
        HttpResponse.json(
          {
            code: 'wrong_portal',
            message: 'This account signs in on the customer page',
            details: { portal: 'customer' },
            request_id: 'r',
          },
          { status: 403 },
        ),
      ),
    )
    renderApp('/login/admin')
    const user = await loginAs('customer@northwind.demo', 'Demo-Passw0rd!2026')
    expect(await screen.findByRole('alert')).toHaveTextContent('customer page')
    await user.click(screen.getByRole('link', { name: 'Go to the customer sign-in' }))
    expect(await screen.findByRole('heading', { name: 'Customer sign in' })).toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    expect(screen.getByLabelText('Email')).toHaveValue('customer@northwind.demo') // not typed twice
  })

  it('UI-17-T04 the admin door opens the console for an administrator only', async () => {
    server.use(
      ...overviewHandlers(),
      http.get(`${API}/organizations/overview`, () =>
        HttpResponse.json({ items: [], total: 0, staff_users: 3 }),
      ),
      http.post(`${API}/auth/login`, tokens),
      http.get(`${API}/users/me`, () => HttpResponse.json(makeUser('admin'))),
    )
    const first = renderApp('/login/admin')
    await loginAs('admin@demo.test', 'Demo-Passw0rd!2026')
    expect(await screen.findByRole('heading', { name: 'Platform console' })).toBeInTheDocument()
    first.unmount()
    server.use(http.get(`${API}/users/me`, () => HttpResponse.json(makeUser('viewer'))))
    renderApp('/login/admin')
    await loginAs('viewer@demo.test', 'Demo-Passw0rd!2026')
    expect(await screen.findByRole('heading', { name: 'Overview' })).toBeInTheDocument()
  })

  it('UI-17-T05 an address that names no portal goes to the shared sign-in', async () => {
    renderApp('/login/constructor')
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
  })
})

describe('UI-01 login and session handling', () => {
  it('UI-01-T01 a valid login shows the overview', async () => {
    server.use(
      ...overviewHandlers(),
      http.post(`${API}/auth/login`, () =>
        HttpResponse.json({
          access_token: TOKEN,
          refresh_token: 'r',
          token_type: 'bearer',
          expires_in: 900,
        }),
      ),
      http.get(`${API}/users/me`, () => HttpResponse.json(makeUser('analyst'))),
    )
    renderApp('/')
    await loginAs('analyst@demo.test', 'Demo-Passw0rd!2026')
    expect(await screen.findByRole('heading', { name: 'Overview' })).toBeInTheDocument()
    expect(await screen.findByText('120')).toBeInTheDocument() // the identities tile
  })

  it('UI-01-T02 a wrong password shows an error and stays on the login page', async () => {
    server.use(
      http.post(`${API}/auth/login`, () => error(401, 'unauthorized', 'Invalid email or password')),
    )
    renderApp('/')
    await loginAs('analyst@demo.test', 'wrong-wrong-wrong')
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid email or password')
    expect(screen.getByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
    expect(screen.getByLabelText('Password')).toHaveValue('')
  })

  it('UI-01-T03 an expired session sends the user to the login page with a notice', async () => {
    signedInAs(makeUser('analyst'))
    server.use(...overviewHandlers())
    renderApp('/')
    expect(await screen.findByRole('heading', { name: 'Overview' })).toBeInTheDocument()
    // From now on the API refuses the token and the refresh cookie is no longer good.
    server.use(
      http.get(`${API}/identities`, () => error(401, 'unauthorized', 'Token expired')),
      http.post(`${API}/auth/refresh`, () =>
        error(401, 'unauthorized', 'Invalid or expired refresh token'),
      ),
    )
    await userEvent.setup().click(screen.getByRole('link', { name: 'Identities' }))
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
    expect(screen.getByRole('status')).toHaveTextContent('Your session has ended')
  })

  it('UI-01-T04 the token is never written to browser storage', async () => {
    server.use(
      ...overviewHandlers(),
      http.post(`${API}/auth/login`, () =>
        HttpResponse.json({
          access_token: TOKEN,
          refresh_token: 'refresh-secret-xyz',
          token_type: 'bearer',
          expires_in: 900,
        }),
      ),
      http.get(`${API}/users/me`, () => HttpResponse.json(makeUser('analyst'))),
    )
    renderApp('/')
    await loginAs('analyst@demo.test', 'Demo-Passw0rd!2026')
    await screen.findByRole('heading', { name: 'Overview' })
    const everything = JSON.stringify({ ...localStorage, ...sessionStorage }) + document.cookie
    expect(everything).not.toContain(TOKEN)
    expect(everything).not.toContain('refresh-secret-xyz')
  })

  it('sends a signed-out visitor to the login page and returns them to where they were going', async () => {
    server.use(
      ...overviewHandlers(),
      http.get(`${API}/identities`, () =>
        HttpResponse.json({ items: [], total: 0, page: 1, page_size: 25 }),
      ),
      http.post(`${API}/auth/login`, () =>
        HttpResponse.json({
          access_token: TOKEN,
          refresh_token: 'r',
          token_type: 'bearer',
          expires_in: 900,
        }),
      ),
      http.get(`${API}/users/me`, () => HttpResponse.json(makeUser('analyst'))),
    )
    renderApp('/identities')
    await loginAs('analyst@demo.test', 'Demo-Passw0rd!2026')
    expect(await screen.findByRole('heading', { name: 'Identities' })).toBeInTheDocument()
  })

  it('UI-15-T02 an account with MFA is asked for a code after the password, and can use a recovery code', async () => {
    let received: unknown
    server.use(
      ...overviewHandlers(),
      http.post(`${API}/auth/login`, () =>
        HttpResponse.json({ mfa_required: true, challenge_token: 'challenge-1', expires_in: 300 }),
      ),
      http.post(`${API}/auth/mfa/verify`, async ({ request }) => {
        received = await request.json()
        const body = received as { code: string }
        return body.code === '123456' || body.code.includes('-')
          ? HttpResponse.json({
              access_token: TOKEN,
              refresh_token: 'r',
              token_type: 'bearer',
              expires_in: 900,
            })
          : error(401, 'invalid_code', 'Invalid code')
      }),
      http.get(`${API}/users/me`, () =>
        HttpResponse.json(makeUser('analyst', { mfa_enabled: true })),
      ),
    )
    renderApp('/')
    const user = await loginAs('analyst@demo.test', 'Demo-Passw0rd!2026')
    expect(await screen.findByRole('heading', { name: 'Enter your code' })).toBeInTheDocument()
    await user.type(screen.getByLabelText('Authentication code'), '000000')
    await user.click(screen.getByRole('button', { name: 'Verify' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid code') // no detail about why
    await user.click(screen.getByRole('button', { name: 'Use a recovery code' }))
    await user.type(screen.getByLabelText('Recovery code'), 'abcd-1234')
    await user.click(screen.getByRole('button', { name: 'Verify' }))
    await waitFor(() =>
      expect(received).toEqual({ challenge_token: 'challenge-1', code: 'abcd-1234' }),
    )
    expect(await screen.findByRole('heading', { name: 'Overview' })).toBeInTheDocument()
  })
})
