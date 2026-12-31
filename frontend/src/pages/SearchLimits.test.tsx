import { screen, within } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { makeIdentity, makeUser } from '@/test/fixtures'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'

// The server refuses a longer text, and a page that is refused shows an error and no answer.
describe('what can be typed is what the server takes', () => {
  it.each([
    ['/identities', 'Search', 100],
    ['/identities', 'Source', 64],
    ['/integrations', 'Search', 100],
    ['/integrations', 'Source', 64],
    ['/correlation', 'Search', 100],
    ['/users', 'Search', 100],
  ])('on %s, "%s" takes %i characters', async (route, label, limit) => {
    server.use(http.get(`${API}/*`, () => error(500, 'internal_error', 'Not part of this test')))
    server.use(...overviewHandlers())
    signedInAs(makeUser('admin'))
    renderApp(route)
    expect(await screen.findByLabelText(label)).toHaveAttribute('maxlength', String(limit))
  })
})

describe('a very long name', () => {
  it('wraps in the list of identities, so the other columns stay in sight', async () => {
    signedInAs(makeUser('analyst'))
    const long = 'x'.repeat(250)
    server.use(
      http.get(`${API}/identities`, () =>
        HttpResponse.json({
          items: [makeIdentity(1, { name: long, external_id: long, source: 'y'.repeat(64) })],
          total: 1,
          page: 1,
          page_size: 25,
        }),
      ),
    )
    renderApp('/identities')
    const table = await screen.findByRole('table', { name: 'Identities' })
    const cells = within(table).getAllByRole('cell')
    expect(cells[0]).toHaveClass('wrap-anywhere')
    expect(cells[2]).toHaveClass('wrap-anywhere')
  })
})
