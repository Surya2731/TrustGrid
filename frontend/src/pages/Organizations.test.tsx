import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { makeUser } from '@/test/fixtures'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'

describe('organizations', () => {
  it('an administrator adds an organization and disables another', async () => {
    signedInAs(makeUser('admin'))
    let added: unknown
    let patched: unknown
    server.use(
      http.post(
        `${API}/organizations`,
        async ({ request }) => (
          (added = await request.json()),
          HttpResponse.json(
            { id: 'org-c', name: 'Fabrikam', active: true, identities: 0, created_at: null },
            { status: 201 },
          )
        ),
      ),
      http.patch(
        `${API}/organizations/org-b`,
        async ({ request }) => (
          (patched = await request.json()),
          HttpResponse.json({ id: 'org-b' })
        ),
      ),
      ...overviewHandlers(),
    )
    renderApp('/organizations')
    const user = userEvent.setup()
    await user.type(await screen.findByLabelText('Name'), 'Fabrikam')
    await user.click(screen.getByRole('button', { name: 'Add' }))
    await vi.waitFor(() => expect(added).toEqual({ name: 'Fabrikam' }))
    const row = (await screen.findByRole('cell', { name: 'Contoso Health' })).closest('tr')!
    await user.click(within(row).getByRole('button', { name: 'Disable' }))
    await vi.waitFor(() => expect(patched).toEqual({ active: false }))
  })

  it('shows the API message when the name is already taken', async () => {
    signedInAs(makeUser('admin'))
    server.use(
      http.post(`${API}/organizations`, () =>
        error(409, 'conflict', 'An organization with that name already exists'),
      ),
      ...overviewHandlers(),
    )
    renderApp('/organizations')
    const user = userEvent.setup()
    await user.type(await screen.findByLabelText('Name'), 'Contoso Health')
    await user.click(screen.getByRole('button', { name: 'Add' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('already exists')
  })

  it('a viewer can look at an organization but not add or disable one', async () => {
    signedInAs(makeUser('viewer'))
    server.use(...overviewHandlers())
    renderApp('/organizations')
    const row = (await screen.findByRole('cell', { name: 'Contoso Health' })).closest('tr')!
    expect(within(row).getByRole('button', { name: 'View' })).toBeInTheDocument()
    expect(within(row).queryByRole('button', { name: 'Disable' })).not.toBeInTheDocument()
    expect(screen.queryByText('Add an organization')).not.toBeInTheDocument()
  })
})
