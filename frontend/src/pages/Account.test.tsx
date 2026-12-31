import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { makeUser } from '@/test/fixtures'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'

const setup = {
  secret: 'JBSWY3DPEHPK3PXP',
  otpauth_uri: 'otpauth://totp/TRUSTGRID:a@demo.test?secret=JBSWY3DPEHPK3PXP',
  recovery_codes: ['aaaa-1111', 'bbbb-2222'],
}

describe('UI-15 account and security', () => {
  beforeEach(() => {
    signedInAs(makeUser('analyst'))
    server.use(
      ...overviewHandlers(),
      http.get(`${API}/auth/sessions`, () =>
        HttpResponse.json({
          items: [
            { id: 's1', created_at: '2026-11-18T09:00:00Z', current: true },
            { id: 's2', created_at: '2026-11-17T09:00:00Z', current: false },
          ],
        }),
      ),
    )
  })

  it('UI-15-T03 enrolling an authenticator shows the key and recovery codes once and confirms with a code', async () => {
    let confirmed: unknown
    let enabled = false
    server.use(
      http.post(`${API}/auth/mfa/setup`, () => HttpResponse.json(setup)),
      http.post(`${API}/auth/mfa/confirm`, async ({ request }) => {
        confirmed = await request.json()
        enabled = true
        return HttpResponse.json({ mfa_enabled: true })
      }),
      http.get(`${API}/users/me`, () =>
        HttpResponse.json(makeUser('analyst', { mfa_enabled: enabled })),
      ),
    )
    renderApp('/account')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Set up an authenticator app' }))
    expect(await screen.findByText('JBSWY3DPEHPK3PXP')).toBeInTheDocument()
    expect(screen.getByText('aaaa-1111')).toBeInTheDocument()
    expect(await screen.findByAltText('QR code for the authenticator app')).toBeInTheDocument()
    await user.type(screen.getByLabelText('Authentication code'), '654321')
    expect(screen.getByRole('button', { name: 'Turn on' })).toBeDisabled() // not until the codes are saved
    await user.click(screen.getByLabelText('I have saved my recovery codes'))
    await user.click(screen.getByRole('button', { name: 'Turn on' }))
    expect(await screen.findByText('Authenticator app turned on.')).toBeInTheDocument()
    expect(confirmed).toEqual({ code: '654321' })
    expect(screen.queryByText('JBSWY3DPEHPK3PXP')).not.toBeInTheDocument() // gone for good
    expect(screen.getByText('On')).toBeInTheDocument()
  })

  it('a wrong confirmation code shows the API message and keeps the setup open', async () => {
    server.use(
      http.post(`${API}/auth/mfa/setup`, () => HttpResponse.json(setup)),
      http.post(`${API}/auth/mfa/confirm`, () => error(401, 'invalid_code', 'Invalid code')),
    )
    renderApp('/account')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Set up an authenticator app' }))
    await user.type(await screen.findByLabelText('Authentication code'), '000000')
    await user.click(screen.getByLabelText('I have saved my recovery codes'))
    await user.click(screen.getByRole('button', { name: 'Turn on' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid code')
    expect(screen.getByText('JBSWY3DPEHPK3PXP')).toBeInTheDocument()
  })

  it('changing the password checks the two entries match and shows the API message on failure', async () => {
    server.use(
      http.post(`${API}/auth/password`, () =>
        error(401, 'unauthorized', 'Current password is wrong'),
      ),
    )
    renderApp('/account')
    const user = userEvent.setup()
    await user.type(await screen.findByLabelText('Current password'), 'old-old-old-old')
    await user.type(screen.getByLabelText('New password'), 'a brand new long passphrase')
    await user.type(screen.getByLabelText('Repeat the new password'), 'something else entirely')
    expect(screen.getByText('The two passwords differ')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Change password' })).toBeDisabled()
    await user.clear(screen.getByLabelText('Repeat the new password'))
    await user.type(screen.getByLabelText('Repeat the new password'), 'a brand new long passphrase')
    await user.click(screen.getByRole('button', { name: 'Change password' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Current password is wrong')
  })

  it('lists sessions and ends another one', async () => {
    let ended = ''
    server.use(
      http.delete(
        `${API}/auth/sessions/:id`,
        ({ params }) => ((ended = String(params.id)), new HttpResponse(null, { status: 204 })),
      ),
    )
    renderApp('/account')
    await screen.findByText('this device')
    await userEvent.setup().click(screen.getByRole('button', { name: 'End session' }))
    await vi.waitFor(() => expect(ended).toBe('s2'))
  })

  it('a user who must choose a new password sees nothing else until they have', async () => {
    signedInAs(makeUser('analyst', { restriction: 'password_change' }))
    renderApp('/')
    expect(
      await screen.findByRole('heading', { name: 'Choose a new password' }),
    ).toBeInTheDocument()
    expect(screen.queryByRole('navigation', { name: 'Main' })).not.toBeInTheDocument()
  })

  it('a user whose role requires MFA is asked to set it up first', async () => {
    signedInAs(makeUser('admin', { restriction: 'mfa_enrolment' }))
    renderApp('/users')
    expect(
      await screen.findByRole('heading', { name: 'Set up an authenticator app' }),
    ).toBeInTheDocument()
  })
})
