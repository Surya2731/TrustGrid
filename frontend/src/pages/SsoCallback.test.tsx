import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { StrictMode } from 'react'
import { BrowserRouter } from 'react-router-dom'
import { axe } from 'vitest-axe'
import { session } from '@/api/client'
import type { CurrentUser } from '@/api/types'
import { App } from '@/App'
import { AuthProvider } from '@/auth/AuthProvider'
import { makeUser } from '@/test/fixtures'
import { overviewHandlers, renderApp } from '@/test/render'
import { API, error, server } from '@/test/server'

const CODE = 'one-time-code-from-the-provider'
const TOKEN = 'token-after-sso'
const tokens = () =>
  HttpResponse.json({
    access_token: TOKEN,
    refresh_token: 'r',
    token_type: 'bearer',
    expires_in: 900,
  })
const info = (extra = {}) =>
  http.get(`${API}/auth/sso`, () =>
    HttpResponse.json({
      enabled: true,
      label: 'Sign in with Example ID',
      enforced: false,
      ...extra,
    }),
  )

/** As main.tsx does it: the browser's own history, and effects that run twice. */
const visit = (address: string) => {
  session.setToken(null)
  session.setOrganization(null)
  window.history.replaceState(null, '', address)
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <StrictMode>
      <QueryClientProvider client={queryClient}>
        <BrowserRouter>
          <AuthProvider>
            <App />
          </AuthProvider>
        </BrowserRouter>
      </QueryClientProvider>
    </StrictMode>,
  )
}

const serve = (
  answer: () => Response | Promise<Response> = tokens,
  user: CurrentUser = makeUser('admin'),
) => {
  const calls: { query: Record<string, string>; authorization: string | null }[] = []
  const addresses: string[] = []
  server.use(
    http.get(`${API}/auth/sso/callback`, ({ request }) => {
      addresses.push(window.location.href)
      calls.push({
        query: Object.fromEntries(new URL(request.url).searchParams),
        authorization: request.headers.get('Authorization'),
      })
      return answer()
    }),
    http.get(`${API}/users/me`, ({ request }) =>
      request.headers.get('Authorization') === `Bearer ${TOKEN}`
        ? HttpResponse.json(user)
        : error(401, 'unauthorized', 'Sign in'),
    ),
    http.get(`${API}/organizations/overview`, () =>
      HttpResponse.json({ items: [], total: 0, staff_users: 3 }),
    ),
    info(),
    ...overviewHandlers(),
  )
  return { calls, addresses }
}

afterEach(() => window.history.replaceState(null, '', '/'))

describe('FND-16 the button on the sign-in page', () => {
  it('is on the admin page only, and leads to the server', async () => {
    server.use(info())
    const { container, unmount } = renderApp('/login/admin')
    const link = await screen.findByRole('link', { name: 'Sign in with Example ID' })
    expect(link).toHaveAttribute('href', '/api/v1/auth/sso/login')
    expect(screen.getByLabelText('Password')).toBeInTheDocument()
    expect(screen.queryByRole('note')).not.toBeInTheDocument()
    expect(await axe(container)).toHaveNoViolations()
    unmount()
    for (const door of ['/login', '/login/enterprise', '/login/customer']) {
      const answered = vi.fn()
      server.events.on('response:mocked', answered)
      const page = renderApp(door)
      await waitFor(() => expect(answered.mock.calls.length).toBeGreaterThan(1))
      await screen.findByLabelText('Password')
      expect(screen.queryByRole('link', { name: /Example ID/ })).not.toBeInTheDocument()
      server.events.removeAllListeners()
      page.unmount()
    }
  })

  it('FND-16-T04 when it is enforced, every page says that passwords are for emergency accounts', async () => {
    server.use(info({ enforced: true }))
    const first = renderApp('/login/admin')
    expect(await screen.findByRole('note')).toHaveTextContent(
      'Passwords are switched off here. They work only for emergency accounts.',
    )
    expect(screen.getByLabelText('Password')).toBeInTheDocument() // those accounts still need it
    first.unmount()
    for (const door of ['/login/enterprise', '/login/customer']) {
      const page = renderApp(door)
      expect(await screen.findByRole('note')).toHaveTextContent('Passwords are switched off here')
      page.unmount()
    }
    renderApp('/login')
    await screen.findByRole('note')
    await userEvent.setup().click(screen.getByRole('link', { name: 'admin page' }))
    expect(await screen.findByRole('link', { name: /Example ID/ })).toBeInTheDocument()
  })

  it.each([
    ['switched off', () => HttpResponse.json({ enabled: false, label: 'x', enforced: true })],
    ['not answering', () => error(503, 'unavailable', 'Try later')],
  ])('is not there when single sign-on is %s, and the password form is', async (_, answer) => {
    const asked = vi.fn(answer)
    server.use(http.get(`${API}/auth/sso`, asked))
    renderApp('/login/admin')
    await waitFor(() => expect(asked).toHaveBeenCalled())
    expect(await screen.findByLabelText('Password')).toBeInTheDocument()
    expect(screen.queryByRole('note')).not.toBeInTheDocument()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    expect(screen.queryByText('or with a password')).not.toBeInTheDocument()
  })
})

describe('FND-16 coming back from the identity provider', () => {
  it('sends code and state once, without them in the address any more, and signs in', async () => {
    const { calls, addresses } = serve()
    const entries = window.history.length
    visit(`/sso/callback?code=${CODE}&state=st-1&session_state=other#frag`)
    expect(await screen.findByRole('heading', { name: 'Platform console' })).toBeInTheDocument()
    expect(calls).toEqual([{ query: { code: CODE, state: 'st-1' }, authorization: null }])
    expect(addresses[0]).toMatch(/\/sso\/callback$/) // already gone when the request leaves
    expect(window.history.length).toBe(entries) // replaced, so Back does not find it either
    expect(window.location.pathname).toBe('/platform')
    const kept = JSON.stringify([{ ...localStorage }, { ...sessionStorage }, window.history.state])
    expect(kept).not.toContain(CODE)
    expect(kept).not.toContain(TOKEN)
  })

  it('goes on to the page that was asked for before signing in', async () => {
    serve(tokens, makeUser('analyst'))
    server.use(
      http.get(`${API}/identities`, () =>
        HttpResponse.json({ items: [], total: 0, page: 1, page_size: 25 }),
      ),
    )
    const first = visit('/identities?class=human')
    await screen.findByRole('heading', { name: 'Sign in' })
    const user = userEvent.setup()
    await user.click(screen.getByRole('link', { name: 'Admin' }))
    const link = await screen.findByRole('link', { name: /Example ID/ })
    link.addEventListener('click', (e) => e.preventDefault()) // jsdom cannot leave the page
    await user.click(link)
    first.unmount()
    visit(`/sso/callback?code=${CODE}&state=st-1`)
    expect(await screen.findByRole('heading', { name: 'Identities' })).toBeInTheDocument()
    expect(window.location.search).toBe('?class=human')
    expect(sessionStorage).toHaveLength(0)
  })

  it('never goes to another site, whatever is in the storage of the tab', async () => {
    sessionStorage.setItem('tg.return', '//evil.example/x')
    serve()
    visit(`/sso/callback?code=${CODE}&state=st-1`)
    expect(await screen.findByRole('heading', { name: 'Platform console' })).toBeInTheDocument()
  })

  it('asks for the second step when the account has one', async () => {
    let verified: unknown
    const { calls } = serve(() =>
      HttpResponse.json({ mfa_required: true, challenge_token: 'challenge-9', expires_in: 300 }),
    )
    server.use(
      http.post(`${API}/auth/mfa/verify`, async ({ request }) => {
        verified = await request.json()
        return tokens()
      }),
    )
    visit(`/sso/callback?code=${CODE}&state=st-1`)
    expect(await screen.findByRole('heading', { name: 'Enter your code' })).toBeInTheDocument()
    const user = userEvent.setup()
    await user.type(screen.getByLabelText('Authentication code'), '123456')
    await user.click(screen.getByRole('button', { name: 'Verify' }))
    expect(await screen.findByRole('heading', { name: 'Platform console' })).toBeInTheDocument()
    expect(verified).toEqual({ challenge_token: 'challenge-9', code: '123456' })
    expect(calls).toHaveLength(1)
  })

  it('the second step is also asked for when somebody was still signed in here', async () => {
    serve(() =>
      HttpResponse.json({ mfa_required: true, challenge_token: 'challenge-9', expires_in: 300 }),
    )
    server.use(http.post(`${API}/auth/refresh`, tokens))
    visit(`/sso/callback?code=${CODE}&state=st-1`)
    expect(await screen.findByRole('heading', { name: 'Enter your code' })).toBeInTheDocument()
    expect(session.hasToken()).toBe(false)
  })

  it('a forced step comes before anything else, as after a password', async () => {
    serve(tokens, makeUser('admin', { restriction: 'mfa_enrolment' }))
    visit(`/sso/callback?code=${CODE}&state=st-1`)
    await waitFor(() => expect(window.location.pathname).toBe('/platform'))
    expect(screen.queryByRole('heading', { name: 'Platform console' })).not.toBeInTheDocument()
    expect(await screen.findByRole('heading', { level: 1 })).toBeInTheDocument()
  })

  it.each([
    [
      '?error=access_denied&error_description=%3Cimg%3E&state=st-1',
      { error: 'access_denied', state: 'st-1' },
      400,
      'sso_failed',
      'The sign-in could not be completed. Please start it again.',
    ],
    [
      `?code=${CODE}&state=st-1`,
      { code: CODE, state: 'st-1' },
      403,
      'sso_no_access',
      'You have no access to TRUSTGRID. Ask an administrator.',
    ],
    [
      `?code=${CODE}`,
      { code: CODE },
      400,
      'sso_failed',
      'The sign-in could not be completed. Please start it again.',
    ],
  ])(
    'FND-16-T03 %s is refused with the reason and a way back',
    async (search, query, status, code, message) => {
      sessionStorage.setItem('tg.return', '/identities')
      const { calls } = serve(() => error(status, code, message))
      const { container } = visit(`/sso/callback${search}`)
      expect(await screen.findByRole('alert')).toHaveTextContent(message)
      expect(screen.getByRole('heading', { name: 'You are not signed in' })).toBeInTheDocument()
      expect(calls.map((c) => c.query)).toEqual([query])
      expect(sessionStorage).toHaveLength(0) // the page they were on the way to is forgotten too
      expect(document.body).not.toHaveTextContent(CODE)
      expect(document.body).not.toHaveTextContent('<img>')
      expect(await axe(container)).toHaveNoViolations()
      await userEvent.setup().click(screen.getByRole('link', { name: 'Back to the sign-in page' }))
      expect(await screen.findByRole('link', { name: /Example ID/ })).toBeInTheDocument()
    },
  )

  it('signs in all the same when the browser blocks storage', async () => {
    const blocked = vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new DOMException('blocked', 'SecurityError')
    })
    serve()
    visit(`/sso/callback?code=${CODE}&state=st-1`)
    expect(await screen.findByRole('heading', { name: 'Platform console' })).toBeInTheDocument()
    blocked.mockRestore()
  })

  it('signing out forgets the page that was kept', async () => {
    serve()
    server.use(http.post(`${API}/auth/logout`, () => new HttpResponse(null, { status: 204 })))
    visit(`/sso/callback?code=${CODE}&state=st-1`)
    await screen.findByRole('heading', { name: 'Platform console' })
    sessionStorage.setItem('tg.return', '/identities')
    const user = userEvent.setup()
    await user.click(screen.getByRole('button', { name: makeUser('admin').email }))
    await user.click(await screen.findByRole('menuitem', { name: 'Sign out' }))
    await screen.findByRole('heading', { name: /sign in/i })
    expect(sessionStorage).toHaveLength(0)
  })

  it('opened by itself it asks the server nothing', async () => {
    const { calls } = serve()
    visit('/sso/callback')
    expect(await screen.findByRole('alert')).toHaveTextContent('none was under way')
    expect(calls).toHaveLength(0)
  })
})
