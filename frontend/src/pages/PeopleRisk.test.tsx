import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type { PersonRisk, PersonRiskList } from '@/api/exposure'
import { prefs } from '@/lib/prefs'
import { makeUser } from '@/test/fixtures'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'

const LONG = 'x'.repeat(240)
const person = (extra: Partial<PersonRisk> = {}): PersonRisk => ({
  id: '33333333-3333-4333-8333-333333333333',
  organization_id: 'org-a',
  reference: 'C-101',
  name: 'Example Person One',
  kind: 'candidate',
  level: 'high',
  score: 70,
  signals: [
    {
      code: 'shared_device',
      severity: 'high',
      text: 'Uses the same device as another candidate',
      shared_with: ['C-102'],
    },
    {
      code: 'geo_mismatch',
      severity: 'medium',
      text: 'Gives one country, connects from another',
      shared_with: [],
    },
  ],
  review: 'none',
  review_note: null,
  reviewed_by: null,
  reviewed_at: null,
  synthetic: true,
  updated_at: '2026-12-24T09:00:00Z',
  ...extra,
})
const QUIET = person({
  id: '44444444-4444-4444-8444-444444444444',
  reference: 'C-103',
  name: 'Example Person Three',
  kind: 'contractor',
  level: 'low',
  score: 0,
  signals: [],
  review: 'cleared',
  review_note: 'Works from a shared office',
  reviewed_by: 'lead@demo.test',
  reviewed_at: '2026-12-23T09:00:00Z',
})

function handlers(people = [person(), QUIET], extra: Partial<PersonRiskList> = {}) {
  const seen: { url: URL; body?: unknown; organization: string | null }[] = []
  let items = people
  server.use(
    http.get(`${API}/people-risk`, ({ request }) => {
      const url = new URL(request.url)
      seen.push({ url, organization: request.headers.get('x-organization') })
      const level = url.searchParams.get('level')
      const found = items.filter((p) => !level || p.level === level)
      return HttpResponse.json({
        items: found,
        total: found.length,
        page: Number(url.searchParams.get('page')),
        page_size: 25,
        by_level: {},
        ...extra,
      } satisfies PersonRiskList)
    }),
    http.patch(`${API}/people-risk/:id`, async ({ request, params }) => {
      const body = (await request.json()) as { review: PersonRisk['review']; note: string }
      seen.push({
        url: new URL(request.url),
        body,
        organization: request.headers.get('x-organization'),
      })
      items = items.map((p) =>
        p.id === params.id
          ? {
              ...p,
              review: body.review,
              review_note: body.note,
              reviewed_by: 'analyst@demo.test',
              reviewed_at: '2026-12-25T09:00:00Z',
            }
          : p,
      )
      return HttpResponse.json(items.find((p) => p.id === params.id))
    }),
    ...overviewHandlers(),
  )
  return seen
}
const rows = async () =>
  within(await screen.findByRole('table', { name: 'People to look at' }))
    .getAllByRole('row')
    .slice(1)

describe('IDN-13 contractor risk', () => {
  beforeEach(() => {
    prefs.setOrganization(null)
    signedInAs(makeUser('analyst'))
  })
  afterEach(() => delete document.documentElement.dataset.theme)

  it('IDN-13-T05 says who decides, and why each person is listed', async () => {
    handlers()
    renderApp('/people-risk')
    const [first, quiet] = await rows()
    expect(document.querySelector('main')).toHaveTextContent('TRUSTGRID rejects nobody')
    expect(first).toHaveTextContent('Example Person One')
    expect(first).toHaveTextContent('C-101')
    expect(first).toHaveTextContent('Uses the same device as another candidate')
    expect(first).toHaveTextContent('Shared with C-102')
    expect(first).toHaveTextContent('Gives one country, connects from another')
    expect(first).toHaveTextContent('Nobody has looked yet')
    expect(quiet).toHaveTextContent('Example Person Three')
  })

  it('IDN-13-T04 low with no signals is not a finding', async () => {
    handlers()
    renderApp('/people-risk')
    const [, quiet] = await rows()
    expect(quiet).toHaveTextContent('Nothing to look at')
    expect(quiet).not.toHaveTextContent(/\blow\b|score/i)
  })

  it('never accuses anyone, on the page or in the review', async () => {
    handlers([person({ review: 'confirmed', review_note: 'Spoke to HR' }), person({ id: 'x' })])
    renderApp('/people-risk')
    await rows()
    await userEvent
      .setup()
      .click(screen.getAllByRole('button', { name: /^(Review|Change the review of)/ })[0]!)
    await screen.findByRole('dialog')
    expect(document.body.textContent).not.toMatch(
      /fraud|fake|impost|criminal|liar|suspicious|suspect|malicious|guilty|bogus/i,
    )
  })

  it('shows who decided, when, and why', async () => {
    handlers()
    renderApp('/people-risk')
    const [, quiet] = await rows()
    expect(quiet).toHaveTextContent('Cleared')
    expect(quiet).toHaveTextContent('Works from a shared office')
    expect(quiet).toHaveTextContent('lead@demo.test')
    expect(quiet).toHaveTextContent('23 Dec 2026')
  })

  it('records a decision only with a note, in the organization of that person', async () => {
    const seen = handlers()
    renderApp('/people-risk')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Review Example Person One' }))
    const dialog = await screen.findByRole('dialog', { name: 'Review Example Person One' })
    await user.click(within(dialog).getByRole('button', { name: 'Save the review' }))
    expect(within(dialog).getByText('Choose what you decided.')).toBeInTheDocument()
    await user.click(within(dialog).getByRole('radio', { name: /^Checking/ }))
    await user.type(within(dialog).getByLabelText('Why'), '   ')
    await user.click(within(dialog).getByRole('button', { name: 'Save the review' }))
    expect(within(dialog).getByText('Say why, in a few words.')).toBeInTheDocument()
    expect(within(dialog).getByLabelText('Why')).toHaveFocus()
    expect(seen.some((s) => s.body)).toBe(false)
    await user.type(within(dialog).getByLabelText('Why'), 'Asked the agency')
    await user.click(within(dialog).getByRole('button', { name: 'Save the review' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    const sent = seen.find((s) => s.body)
    expect(sent?.body).toEqual({ review: 'checking', note: 'Asked the agency' })
    expect(sent?.organization).toBe('org-a')
    await waitFor(async () => expect((await rows())[0]).toHaveTextContent('Asked the agency'))
    expect((await rows())[0]).toHaveTextContent('analyst@demo.test')
  })

  it('a review that is refused keeps the text', async () => {
    handlers()
    server.use(
      http.patch(`${API}/people-risk/:id`, () => error(404, 'not_found', 'No such person')),
    )
    renderApp('/people-risk')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Review Example Person One' }))
    const dialog = await screen.findByRole('dialog')
    await user.click(within(dialog).getByRole('radio', { name: /^Cleared/ }))
    await user.type(within(dialog).getByLabelText('Why'), 'Same household')
    await user.click(within(dialog).getByRole('button', { name: 'Save the review' }))
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('No such person')
    expect(within(dialog).getByLabelText('Why')).toHaveValue('Same household')
  })

  it('someone who may only read sees no review button, and a viewer no page', async () => {
    signedInAs(makeUser('auditor'))
    handlers()
    const { unmount } = renderApp('/people-risk')
    await rows()
    expect(screen.queryByRole('button', { name: /review/i })).not.toBeInTheDocument()
    unmount()
    signedInAs(makeUser('viewer'))
    renderApp('/people-risk')
    expect(await screen.findByRole('heading', { name: /do not have access/i })).toBeInTheDocument()
  })

  it('filters by level in the address, and says when that is why nothing shows', async () => {
    const seen = handlers()
    renderApp('/people-risk?level=medium')
    expect(await screen.findByText('Nobody at this level')).toBeInTheDocument()
    expect(seen[0]?.url.searchParams.get('level')).toBe('medium')
    await userEvent.setup().click(screen.getByRole('button', { name: 'Show everyone' }))
    expect(await rows()).toHaveLength(2)
  })

  it('no records is not a clean result, and links to the import', async () => {
    handlers([])
    renderApp('/people-risk')
    expect(await screen.findByText('No records loaded')).toBeInTheDocument()
    expect(document.querySelector('main')).toHaveTextContent('nobody was compared')
    await userEvent
      .setup()
      .click(screen.getByRole('link', { name: 'Import candidates and contractors' }))
    expect(await screen.findByLabelText('Kind of data')).toHaveValue('people')
  })

  it('goes to the last page there is when a link names one that is gone', async () => {
    const seen = handlers([person()], { total: 30 })
    renderApp('/people-risk?page=9')
    await rows()
    await waitFor(() => expect(seen.at(-1)?.url.searchParams.get('page')).toBe('2'))
  })

  it('shows loading, an error with a retry, and a refusal without one', async () => {
    handlers()
    server.use(
      http.get(`${API}/people-risk`, () => error(500, 'internal_error', 'Backend is down')),
    )
    const { unmount } = renderApp('/people-risk')
    expect(await screen.findByRole('status', { name: 'Loading people' })).toBeInTheDocument()
    expect(await screen.findByRole('alert')).toHaveTextContent('Backend is down')
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument()
    unmount()
    server.use(http.get(`${API}/people-risk`, () => error(403, 'forbidden', 'Not allowed')))
    renderApp('/people-risk')
    expect(await screen.findByRole('alert')).toHaveTextContent('You do not have access to this')
    expect(screen.queryByRole('button', { name: 'Try again' })).not.toBeInTheDocument()
  })

  it('works with the keyboard: opens, closes and gives focus back', async () => {
    handlers()
    renderApp('/people-risk')
    const user = userEvent.setup()
    const button = await screen.findByRole('button', { name: 'Review Example Person One' })
    button.focus()
    await user.keyboard('{Enter}')
    await screen.findByRole('dialog')
    await user.keyboard('{Escape}')
    await waitFor(() => expect(button).toHaveFocus())
  })

  it('an administrator deletes every record, not only the ones filtered on the page', async () => {
    prefs.setOrganization('org-a')
    signedInAs(makeUser('admin'))
    handlers()
    const seen: (string | null)[] = []
    server.use(
      http.delete(`${API}/people-risk`, ({ request }) => {
        seen.push(request.headers.get('x-organization'))
        return HttpResponse.json({ deleted: 2 })
      }),
    )
    renderApp('/people-risk?level=high')
    expect(await rows()).toHaveLength(1)
    const user = userEvent.setup()
    await user.click(screen.getByRole('button', { name: 'Delete all records…' }))
    const dialog = await screen.findByRole('dialog')
    await waitFor(() => expect(dialog).toHaveTextContent('2 people of Northwind Traders'))
    expect(dialog).toHaveTextContent('what was decided about them')
    await user.type(within(dialog).getByLabelText('Confirmation'), 'Northwind Traders')
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }))
    expect(
      await screen.findByText('2 people of Northwind Traders were deleted.'),
    ).toBeInTheDocument()
    expect(seen).toEqual(['org-a'])
  })

  it('someone who may not delete is not offered it', async () => {
    handlers()
    renderApp('/people-risk')
    await rows()
    expect(document.querySelector('main')).not.toHaveTextContent(/delete/i)
  })

  it('shows names and notes as text, and lets long ones wrap', async () => {
    handlers([person({ name: '<b>Name</b>', review: 'checking', review_note: LONG })])
    renderApp('/people-risk')
    expect(await screen.findByText('<b>Name</b>')).toBeInTheDocument()
    expect(screen.getByText(LONG).closest('.wrap-anywhere')).toBeTruthy()
  })

  it.each(['light', 'dark'])('has no accessibility violations a script can find, %s', async (t) => {
    if (t === 'dark') document.documentElement.dataset.theme = 'dark'
    handlers()
    const { container } = renderApp('/people-risk')
    await rows()
    expect(await axe(container)).toHaveNoViolations()
    await userEvent.setup().click(screen.getByRole('button', { name: 'Review Example Person One' }))
    expect(await axe(await screen.findByRole('dialog'))).toHaveNoViolations()
  })
})
