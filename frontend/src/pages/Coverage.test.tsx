import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type { ProblemCoverageBoard } from '@/api/platform'
import { makeUser } from '@/test/fixtures'
import { NOTE, makeBoard } from '@/test/platform'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'

const open = async (board: ProblemCoverageBoard = makeBoard()) => {
  signedInAs(makeUser('viewer'))
  server.use(
    ...overviewHandlers(),
    http.get(`${API}/coverage/problems`, () => HttpResponse.json(board)),
  )
  const app = renderApp('/coverage')
  const list = await screen.findByRole('list', { name: 'Problems' })
  return {
    ...app,
    list,
    row: (id: string) => within(list).getByRole('article', { name: new RegExp(`^${id} `) }),
  }
}

describe('problem coverage', () => {
  it('UI-09-T01 shows the 17 problems with their feature and test counts', async () => {
    const { list, row } = await open()
    expect(within(list).getAllByRole('article')).toHaveLength(17)
    expect(
      within(list)
        .getAllByRole('article')
        .map((r) => within(r).getByRole('heading').textContent),
    ).toEqual(Array.from({ length: 17 }, (_, i) => `P${i + 1} Problem number ${i + 1}.`))
    const second = row('P2')
    expect(second).toHaveTextContent('Problem number 2.')
    expect(second).toHaveTextContent('What the report found about 2.')
    expect(second).toHaveTextContent('1 of 3 features built')
    expect(second).toHaveTextContent('5 of 12 tests pass')
    expect(row('P1')).toHaveTextContent('2 of 2 features built')
    expect(row('P3')).toHaveTextContent('0 of 4 tests pass')
  })

  it('draws the counts as bars of the same share', async () => {
    const { row } = await open()
    const widths = [...row('P2').querySelectorAll<HTMLElement>('[data-bar]')].map(
      (bar) => bar.style.width,
    )
    expect(widths.map(parseFloat)).toEqual([expect.closeTo(33.3, 1), expect.closeTo(41.7, 1)])
  })

  it('does not break on a problem without features or tests', async () => {
    const board = makeBoard()
    board.items[0] = {
      ...board.items[0]!,
      status: 'not_started',
      features: [],
      feature_count: 0,
      features_done: 0,
      tests: 0,
      tests_green: 0,
    }
    const { row } = await open(board)
    expect(row('P1')).toHaveTextContent('0 of 0 features built')
    expect(row('P1').innerHTML).not.toContain('NaN')
    await userEvent.click(within(row('P1')).getByRole('button'))
    expect(row('P1')).toHaveTextContent('Nothing is planned for it yet.')
  })

  it('UI-09-T02 each status has its own colour, shape and words', async () => {
    const { row } = await open()
    const mark = (id: string) => row(id).querySelector<HTMLElement>('[data-status]')!
    expect(mark('P1')).toHaveTextContent('Built and tested')
    expect(mark('P2')).toHaveTextContent('In progress')
    expect(mark('P3')).toHaveTextContent('Not started')
    expect(mark('P1').querySelector('svg')).toHaveClass('text-ok')
    expect(mark('P2').querySelector('svg')).toHaveClass('text-warn')
    expect(mark('P3').querySelector('svg')).toHaveClass('text-muted')
    const shapes = ['P1', 'P2', 'P3'].map((id) => mark(id).querySelector('svg')!.innerHTML)
    expect(new Set(shapes).size).toBe(3)
  })

  it('says what green means before anything green is seen', async () => {
    const { list } = await open()
    const note = screen.getByRole('note', { name: 'What the numbers mean' })
    expect(note).toHaveTextContent(NOTE)
    expect(note).toHaveTextContent('25 Dec 2026')
    expect(note.compareDocumentPosition(list)).toBe(Node.DOCUMENT_POSITION_FOLLOWING)
  })

  it('opens a problem to its features', async () => {
    const { row } = await open()
    const button = within(row('P2')).getByRole('button', { name: /features of P2/i })
    expect(button).toHaveAttribute('aria-expanded', 'false')
    await userEvent.click(button)
    expect(button).toHaveAttribute('aria-expanded', 'true')
    const features = within(within(row('P2')).getByRole('list', { name: 'Features of P2' }))
    const items = features.getAllByRole('listitem')
    expect(items).toHaveLength(3)
    expect(items[1]).toHaveTextContent('TEL-72')
    expect(items[1]).toHaveTextContent('In progress')
    expect(items[1]).toHaveTextContent('2 of 5 tests pass')
    await userEvent.click(button)
    expect(within(row('P2')).queryByRole('list')).not.toBeInTheDocument()
  })

  it('opens and closes them all at once', async () => {
    const { list } = await open()
    await userEvent.click(screen.getByRole('button', { name: 'Show all features' }))
    expect(within(list).getAllByRole('list')).toHaveLength(17)
    await userEvent.click(screen.getByRole('button', { name: 'Hide all features' }))
    expect(within(list).queryAllByRole('list')).toHaveLength(0)
  })

  it('counts the problems by status and filters on one', async () => {
    const { list } = await open()
    const filters = within(screen.getByRole('group', { name: 'Filter by status' }))
    const begun = filters.getByRole('button', { name: /In progress/ })
    expect(begun).toHaveTextContent('6')
    await userEvent.click(begun)
    expect(begun).toHaveAttribute('aria-pressed', 'true')
    expect(within(list).getAllByRole('article')).toHaveLength(6)
    await userEvent.click(begun)
    expect(within(list).getAllByRole('article')).toHaveLength(17)
  })

  it('says so when the board is empty', async () => {
    signedInAs(makeUser('viewer'))
    server.use(
      ...overviewHandlers(),
      http.get(`${API}/coverage/problems`, () => HttpResponse.json(makeBoard({ items: [] }))),
    )
    renderApp('/coverage')
    expect(await screen.findByText('No problems to show')).toBeVisible()
  })

  it('offers to try again when loading fails, and not when it is refused', async () => {
    signedInAs(makeUser('viewer'))
    let status = 500
    server.use(
      ...overviewHandlers(),
      http.get(`${API}/coverage/problems`, () =>
        status === 200
          ? HttpResponse.json(makeBoard())
          : error(status, 'internal_error', 'Something broke'),
      ),
    )
    const app = renderApp('/coverage')
    expect(await screen.findByRole('alert')).toHaveTextContent('Something broke')
    status = 200
    await userEvent.click(screen.getByRole('button', { name: 'Try again' }))
    expect(await screen.findByRole('list', { name: 'Problems' })).toBeVisible()
    app.unmount()
    status = 403
    renderApp('/coverage')
    expect(await screen.findByRole('alert')).toHaveTextContent('You do not have access to this')
    expect(screen.queryByRole('button', { name: 'Try again' })).not.toBeInTheDocument()
  })

  it.each(['light', 'dark'])(
    'has no accessibility problems in the %s theme',
    async (theme) => {
      if (theme === 'dark') document.documentElement.dataset.theme = 'dark'
      const { container } = await open()
      await userEvent.click(screen.getByRole('button', { name: 'Show all features' }))
      expect(await axe(container)).toHaveNoViolations()
      delete document.documentElement.dataset.theme
    },
    20_000,
  )
})
