import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import { makeUser } from '@/test/fixtures'
import { renderApp, signedInAs } from '@/test/render'
import { API, server } from '@/test/server'

const acct = (id: string, source: string, external_id: string, name: string, enabled = true) => ({
  identity_id: id,
  source,
  external_id,
  name,
  enabled,
})
const PERSON = {
  id: 'a',
  name: 'Ana M. Diaz',
  accounts: [
    acct('a', 'ad', 'adiaz', 'Ana Diaz'),
    acct('b', 'idp', 'ana.diaz@x.test', 'Ana M. Diaz', false),
  ],
  sources: ['ad', 'idp'],
  links: [{ a: 'a', b: 'b', method: 'exact_email', confidence: 1, reason: 'the same email' }],
  mixed_status: true,
}
const CANDIDATE = {
  a: acct('c', 'cloud', 'j.rivera', 'j.rivera'),
  b: acct('d', 'idp', 'jose.rivera@x.test', 'Jose Rivera'),
  method: 'name_match',
  confidence: 0.8,
  reason: 'a first initial and the same last name (j and jose)',
}
const SUMMARY = {
  accounts: 40,
  sources: 3,
  people: 36,
  people_in_several_directories: 3,
  accounts_linked: 8,
  candidates: 1,
  mixed_status: 1,
  linked_decisions: 0,
  unlinked_decisions: 0,
  candidate_threshold: 0.6,
}

function handlers(over: Partial<typeof SUMMARY> = {}, people: unknown[] = [PERSON]) {
  const posted: unknown[] = []
  server.use(
    http.get(`${API}/organizations`, () => HttpResponse.json({ items: [], total: 0 })),
    http.get(`${API}/identities/correlation-summary`, () =>
      HttpResponse.json({ ...SUMMARY, ...over }),
    ),
    http.get(`${API}/identities/correlation`, () =>
      HttpResponse.json({ items: people, total: people.length, page: 1, page_size: 25 }),
    ),
    http.get(`${API}/identities/correlation-candidates`, () =>
      HttpResponse.json({ items: [CANDIDATE], total: 1, page: 1, page_size: 25 }),
    ),
    http.post(`${API}/identities/correlation-decisions`, async ({ request }) => {
      posted.push(await request.json())
      return HttpResponse.json({ saved: 1 })
    }),
  )
  return posted
}

describe('IDN-09 correlation page', () => {
  beforeEach(() => signedInAs(makeUser('analyst')))

  it('lists each person with their accounts, how they were linked and mixed status', async () => {
    handlers()
    renderApp('/correlation')
    const table = await screen.findByRole('table', { name: 'People in several directories' })
    const row = within(table).getAllByRole('row')[1]!
    expect(row).toHaveTextContent('Ana M. Diaz')
    expect(row).toHaveTextContent('ad, idp')
    expect(row).toHaveTextContent('adiaz')
    expect(row).toHaveTextContent('disabled')
    expect(row).toHaveTextContent('the same email address')
    expect(row).toHaveTextContent('off in one place, on in another')
  })

  it('summarises people, candidates and what it rests on', async () => {
    handlers()
    renderApp('/correlation')
    const tile = (await screen.findByText('People in several directories')).closest('div')!
    expect(tile).toHaveTextContent('3')
    expect(tile).toHaveTextContent('8 accounts linked')
    expect(screen.getByText('Candidates to confirm').closest('div')).toHaveTextContent(
      'shown from 60% confidence',
    )
  })

  it('splits an account off a person, saying it is not the same person', async () => {
    const posted = handlers()
    renderApp('/correlation')
    await userEvent
      .setup()
      .click(
        await screen.findByRole('button', { name: 'Not the same person: idp ana.diaz@x.test' }),
      )
    await vi.waitFor(() =>
      expect(posted).toEqual([{ identity_id: 'b', others: ['a'], decision: 'unlinked' }]),
    )
  })

  it('shows candidates with their confidence and reason, and records the decision', async () => {
    const posted = handlers()
    renderApp('/correlation?tab=candidates')
    const table = await screen.findByRole('table', { name: 'Candidate links' })
    expect(within(table).getByText('80%')).toBeInTheDocument()
    expect(within(table).getByText(/a first initial and the same last name/)).toBeInTheDocument()
    const user = userEvent.setup()
    await user.click(
      within(table).getByRole('button', { name: 'Same person: j.rivera and Jose Rivera' }),
    )
    await vi.waitFor(() =>
      expect(posted).toEqual([{ identity_id: 'c', others: ['d'], decision: 'linked' }]),
    )
    await user.click(
      within(table).getByRole('button', { name: 'Different people: j.rivera and Jose Rivera' }),
    )
    await vi.waitFor(() => expect(posted).toHaveLength(2))
  })

  it('does not offer decisions to someone who cannot make them', async () => {
    signedInAs(makeUser('viewer'))
    handlers()
    renderApp('/correlation?tab=candidates')
    const table = await screen.findByRole('table', { name: 'Candidate links' })
    expect(within(table).getByText('Needs an analyst')).toBeInTheDocument()
    expect(within(table).queryByRole('button')).toBeNull()
  })

  it('says there is nothing to correlate when only one directory is loaded', async () => {
    handlers({ sources: 1, people_in_several_directories: 0 }, [])
    renderApp('/correlation')
    expect(await screen.findByText(/Only one directory is loaded/)).toBeInTheDocument()
    expect(screen.getByText('Nobody is in more than one directory')).toBeInTheDocument()
  })

  it('shows a name with markup as text', async () => {
    handlers({}, [
      { ...PERSON, name: '<img src=x onerror=alert(1)>', accounts: [acct('a', 'ad', 'x', '<b>')] },
    ])
    const { container } = renderApp('/correlation')
    expect(await screen.findByText('<img src=x onerror=alert(1)>')).toBeInTheDocument()
    expect(container.querySelector('img[src="x"]')).toBeNull()
  })

  it('has no accessibility violations a script can find', async () => {
    handlers()
    const { container } = renderApp('/correlation')
    await screen.findByRole('table', { name: 'People in several directories' })
    expect(await axe(container)).toHaveNoViolations()
  })
})
