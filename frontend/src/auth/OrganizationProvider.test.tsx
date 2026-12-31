import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { delay, http, HttpResponse } from 'msw'
import { prefs } from '@/lib/prefs'
import { makeUser } from '@/test/fixtures'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, server } from '@/test/server'

const organizations = {
  items: ['org-a', 'org-b'].map((id) => ({
    id,
    name: id === 'org-a' ? 'Northwind Traders' : 'Contoso Health',
    active: true,
    created_at: '2026-12-01T00:00:00Z',
    users: 1,
  })),
}

const identities = (seen: (string | null)[], slowFor?: string) =>
  http.get(`${API}/identities`, async ({ request }) => {
    const named = request.headers.get('x-organization')
    seen.push(named)
    if (named === slowFor) await delay('infinite')
    return HttpResponse.json({
      items: [],
      total: named === 'org-b' ? 222 : 987,
      page: 1,
      page_size: 1,
    })
  })

describe('the organization being viewed', () => {
  it('a saved choice is used from the first request after a reload', async () => {
    prefs.setOrganization('org-b')
    signedInAs(makeUser('analyst'))
    const seen: (string | null)[] = []
    server.use(
      http.get(`${API}/organizations`, async () => {
        await delay(50) // the list of organizations is the slow answer
        return HttpResponse.json(organizations)
      }),
      identities(seen),
      ...overviewHandlers(),
    )
    renderApp('/')
    expect(await screen.findAllByText('222')).not.toHaveLength(0)
    expect(new Set(seen)).toEqual(new Set(['org-b']))
    expect(screen.queryByText('987')).not.toBeInTheDocument()
  })

  it('switching never leaves the last organization on the screen under the new name', async () => {
    signedInAs(makeUser('analyst'))
    server.use(
      http.get(`${API}/organizations`, () => HttpResponse.json(organizations)),
      identities([], 'org-b'),
      ...overviewHandlers(),
    )
    renderApp('/')
    expect(await screen.findAllByText('987')).not.toHaveLength(0)
    await userEvent
      .setup()
      .selectOptions(screen.getByRole('combobox', { name: 'Organization' }), 'org-b')
    await waitFor(() => expect(screen.queryByText('987')).not.toBeInTheDocument())
  })
})

it('a page starts fresh in the next organization: nothing typed or ticked is carried over', async () => {
  signedInAs(makeUser('analyst'))
  server.use(
    http.get(`${API}/organizations`, () => HttpResponse.json(organizations)),
    ...overviewHandlers(),
  )
  renderApp('/identities')
  const user = userEvent.setup()
  const switcher = await screen.findByRole('combobox', { name: 'Organization' })
  await screen.findByRole('heading', { level: 1 })
  const before = document.querySelector('main')?.firstElementChild
  expect(before).toBeInTheDocument()
  await user.selectOptions(switcher, 'org-b')
  await waitFor(() => expect(before).not.toBeInTheDocument())
})

it('choosing the organization a page asked for keeps the file; changing it later drops it', async () => {
  signedInAs(makeUser('analyst'))
  server.use(
    http.get(`${API}/organizations`, () => HttpResponse.json(organizations)),
    ...overviewHandlers(),
  )
  renderApp('/import')
  const user = userEvent.setup()
  const switcher = await screen.findByRole('combobox', { name: 'Organization' })
  const picker = await waitFor(() => {
    const found = document.querySelector<HTMLInputElement>('input[type="file"]')
    expect(found).not.toBeNull()
    return found as HTMLInputElement
  })
  await user.upload(picker, new File(['source,external_id\n'], 'people.csv', { type: 'text/csv' }))
  expect(await screen.findByText(/people\.csv/)).toBeInTheDocument()
  await user.selectOptions(switcher, 'org-a')
  await waitFor(() => expect(switcher).toHaveValue('org-a'))
  expect(screen.getByText(/people\.csv/)).toBeInTheDocument()
  await user.selectOptions(switcher, 'org-b')
  await waitFor(() => expect(screen.queryByText(/people\.csv/)).not.toBeInTheDocument())
})
