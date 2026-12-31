import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { makeUser } from '@/test/fixtures'
import { renderApp, signedInAs } from '@/test/render'
import { API, server } from '@/test/server'

const datasets = [
  { kind: 'synthetic', source: null, identities: 255, imports: 0, events: 4000 },
  { kind: 'real', source: 'entra', identities: 40, imports: 2, events: 0 },
]

describe('datasets', () => {
  beforeEach(() =>
    server.use(
      http.get(`${API}/organizations`, () => HttpResponse.json({ items: [], total: 0 })),
      http.get(`${API}/datasets`, () => HttpResponse.json({ items: datasets })),
    ),
  )

  it('an administrator deletes synthetic data only after typing the word, and the request names it', async () => {
    signedInAs(makeUser('admin'))
    let url: URL | null = null
    server.use(
      http.delete(
        `${API}/datasets`,
        ({ request }) => ((url = new URL(request.url)), HttpResponse.json({ identities: 255 })),
      ),
    )
    renderApp('/datasets')
    const user = userEvent.setup()
    const row = (await screen.findByText('synthetic')).closest('tr')!
    await user.click(within(row).getByRole('button', { name: 'Delete…' }))
    const dialog = await screen.findByRole('dialog')
    const confirm = within(dialog).getByRole('button', { name: 'Delete' })
    expect(confirm).toBeDisabled()
    await user.type(within(dialog).getByLabelText('Confirmation'), 'synthetic')
    await user.click(confirm)
    await vi.waitFor(() => expect(url).not.toBeNull())
    expect(url!.searchParams.get('kind')).toBe('synthetic')
    expect(url!.searchParams.get('confirm')).toBe('synthetic')
  })

  it('real data needs its source repeated', async () => {
    signedInAs(makeUser('admin'))
    let url: URL | null = null
    server.use(
      http.delete(
        `${API}/datasets`,
        ({ request }) => ((url = new URL(request.url)), HttpResponse.json({})),
      ),
    )
    renderApp('/datasets')
    const user = userEvent.setup()
    const row = (await screen.findByText('entra')).closest('tr')!
    await user.click(within(row).getByRole('button', { name: 'Delete…' }))
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('Confirmation'), 'entra')
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }))
    await vi.waitFor(() => expect(url).not.toBeNull())
    expect(url!.searchParams.get('source')).toBe('entra')
    expect(url!.searchParams.get('confirm')).toBe('entra')
  })

  it('a viewer sees the datasets but has no delete button', async () => {
    signedInAs(makeUser('viewer'))
    renderApp('/datasets')
    expect(await screen.findByText('synthetic')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Delete…' })).not.toBeInTheDocument()
  })
})
