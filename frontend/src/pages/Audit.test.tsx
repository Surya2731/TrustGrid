import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type { AuditCheck, AuditEntry } from '@/api/audit'
import { HEAD, makeCheck, makeEntry } from '@/test/audit'
import { makeUser } from '@/test/fixtures'
import { makePage, uid } from '@/test/incidents'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'

const serve = (entries: AuditEntry[], check: AuditCheck = makeCheck()) => {
  const asked: { params: URLSearchParams; organization: string | null }[] = []
  server.use(
    ...overviewHandlers(),
    http.get(`${API}/audit`, ({ request }) => {
      const params = new URL(request.url).searchParams
      asked.push({ params, organization: request.headers.get('X-Organization') })
      const rows = entries.filter(
        (e) =>
          e.action.startsWith(params.get('action') ?? '') &&
          (!params.get('actor') || e.actor.email === params.get('actor')) &&
          (!params.get('target_type') || e.target_type === params.get('target_type')) &&
          (!params.get('target_id') || e.target_id === params.get('target_id')),
      )
      return HttpResponse.json(makePage(rows, params))
    }),
    http.get(`${API}/audit/verify`, () => HttpResponse.json(check)),
  )
  return asked
}
const table = () => screen.findByRole('table', { name: 'Audit log' })
const sent = (asked: { params: URLSearchParams }[]) => Object.fromEntries(asked.at(-1)!.params)

const LOGIN = makeEntry(2, {
  action: 'auth.login',
  organization_id: null,
  target_type: 'user',
  target_id: uid(7001),
  before: null,
  after: { mfa: false },
})

describe('the audit log', () => {
  it('shows an auditor who did what, and when, in the order of the server', async () => {
    signedInAs(makeUser('auditor'))
    const asked = serve([
      makeEntry(3, {
        actor: { id: null, email: null, role: 'system' },
        action: 'elevation.expired',
      }),
      LOGIN,
      makeEntry(1),
    ])
    renderApp('/audit')
    const rows = within(await table())
      .getAllByRole('row')
      .slice(1)
    expect(rows).toHaveLength(3)
    expect(rows[0]).toHaveTextContent('TRUSTGRID itself')
    expect(rows[1]).toHaveTextContent('Signed in')
    expect(rows[2]).toHaveTextContent('admin@demo.test')
    expect(rows[2]).toHaveTextContent('Changed the settings: stale days')
    await waitFor(() => expect(rows[2]).toHaveTextContent('Northwind Traders'))
    expect(sent(asked)).toEqual({ page: '1', page_size: '50' })
    expect(screen.getByText(/Times are in your time zone/)).toBeVisible()
  })

  it.each(['analyst', 'viewer', 'enterprise'] as const)('is not for the role %s', async (role) => {
    signedInAs(makeUser(role))
    const asked = serve([makeEntry(1)])
    renderApp('/audit')
    await screen.findByRole('navigation', { name: 'Main' })
    expect(screen.queryByRole('link', { name: 'Audit log' })).not.toBeInTheDocument()
    expect(screen.queryByRole('heading', { name: 'Audit log' })).not.toBeInTheDocument()
    expect(asked).toHaveLength(0)
  })

  it('goes through the pages, and back to the first on a filter', async () => {
    signedInAs(makeUser('auditor'))
    const asked = serve(Array.from({ length: 120 }, (_, i) => makeEntry(120 - i)))
    renderApp('/audit')
    await table()
    const user = userEvent.setup()
    await user.click(screen.getByRole('button', { name: 'Next page' }))
    expect(await screen.findByText('51–100 of 120')).toBeVisible()
    await user.selectOptions(screen.getByLabelText('What was done'), 'Signed in')
    await waitFor(() => expect(sent(asked)).toMatchObject({ page: '1', action: 'auth.login' }))
  })

  it('sends every filter of the API as it is, and clears them', async () => {
    signedInAs(makeUser('auditor'))
    const asked = serve([makeEntry(1)])
    renderApp(
      '/audit?who=ana@example.test&action=user.&type=user&target=u-1' +
        '&from=2026-12-01T00:00:00.000Z&to=2026-12-02T00:00:00.000Z',
    )
    expect(await screen.findByText('No entry matches')).toBeVisible()
    expect(sent(asked)).toEqual({
      actor: 'ana@example.test',
      action: 'user.',
      target_type: 'user',
      target_id: 'u-1',
      since: '2026-12-01T00:00:00.000Z',
      until: '2026-12-02T00:00:00.000Z',
      page: '1',
      page_size: '50',
    })
    expect(screen.getByLabelText('Who')).toHaveAttribute('maxlength', '254')
    expect(screen.getByLabelText('Id of what it was done to')).toHaveAttribute('maxlength', '64')
    expect(screen.getByLabelText('What was done')).toHaveDisplayValue('Users: all')
    await userEvent.click(screen.getByRole('button', { name: 'Clear the filters' }))
    await table()
    expect(sent(asked)).toEqual({ page: '1', page_size: '50' })
  })

  it('shows before and after in a drawer, and gives the focus back', async () => {
    signedInAs(makeUser('auditor'))
    serve([
      makeEntry(9, {
        before: { stale_days: 60, mode: 'off' },
        after: { stale_days: 90, mode: 'off' },
      }),
    ])
    renderApp('/audit')
    const user = userEvent.setup()
    const open = within(await table()).getByRole('button', { name: /^Changed the settings/ })
    await user.click(open)
    const drawer = await screen.findByRole('dialog')
    const values = within(drawer).getByRole('table', { name: 'Values before and after' })
    expect(within(values).getByRole('row', { name: /stale days 60 90 changed/ })).toBeVisible()
    expect(within(values).getByRole('row', { name: /^mode off off$/ })).toBeVisible()
    expect(drawer).toHaveTextContent('Entry 9')
    expect(drawer).toHaveTextContent('settings.updated')
    expect(drawer).toHaveTextContent('2026-12-20T12:00:00.000Z')
    expect(drawer).toHaveTextContent('req-9')
    expect(await axe(drawer)).toHaveNoViolations()
    await user.keyboard('{Escape}')
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    expect(open).toHaveFocus()
  }, 20_000)

  it('leads from an entry to all others about the same thing, or by the same person', async () => {
    signedInAs(makeUser('auditor'))
    const asked = serve([LOGIN, makeEntry(1)])
    renderApp('/audit')
    const user = userEvent.setup()
    await user.click(within(await table()).getByRole('button', { name: /^Signed in/ }))
    await user.click(await screen.findByRole('button', { name: 'All entries about this user' }))
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument()
    await waitFor(() =>
      expect(sent(asked)).toMatchObject({ target_type: 'user', target_id: uid(7001) }),
    )
    await user.click(within(await table()).getByRole('button', { name: /^Signed in/ }))
    await user.click(await screen.findByRole('button', { name: 'All entries by admin@demo.test' }))
    await waitFor(() =>
      expect(sent(asked)).toEqual({ actor: 'admin@demo.test', page: '1', page_size: '50' }),
    )
  })

  it('says that sign-ins are left out while one organization is chosen', async () => {
    localStorage.setItem('tg.org', 'org-a')
    signedInAs(makeUser('auditor'))
    const asked = serve([makeEntry(1)])
    renderApp('/audit')
    await table()
    expect(asked.at(-1)!.organization).toBe('org-a')
    expect(screen.getByText(/Only entries of Northwind Traders/)).toBeVisible()
  })

  it('shows what is wrong and tries again', async () => {
    signedInAs(makeUser('auditor'))
    server.use(http.get(`${API}/audit`, () => error(500, 'internal_error', 'It broke')))
    renderApp('/audit')
    const retry = await screen.findByRole('button', { name: /again/i })
    serve([makeEntry(1)])
    await userEvent.click(retry)
    expect(await table()).toBeVisible()
  })

  it('exports what is left by the filter that a file can have, and says so', async () => {
    signedInAs(makeUser('auditor'))
    serve([makeEntry(1)])
    let query = ''
    server.use(
      http.get(`${API}/exports/audit`, ({ request }) => {
        query = new URL(request.url).search
        return error(500, 'internal_error', 'Not part of this test')
      }),
    )
    renderApp('/audit?action=settings.&who=admin@demo.test')
    await table()
    expect(screen.getByText('In the file, only “What was done” counts as a filter.')).toBeVisible()
    await userEvent.click(screen.getByRole('button', { name: 'Export CSV' }))
    await waitFor(() => expect(query).toBe('?q=settings.'))
  })
})

describe('the check of the audit log', () => {
  const check = async (answer: AuditCheck) => {
    signedInAs(makeUser('auditor'))
    serve([makeEntry(1)], answer)
    const { container } = renderApp('/audit')
    await table()
    await userEvent.click(screen.getByRole('button', { name: 'Check the log' }))
    return container
  }

  it('says in plain words that nothing was changed, and what to note', async () => {
    const container = await check(makeCheck())
    const result = await screen.findByText(/Nothing was changed/)
    expect(result).toHaveTextContent(
      'Nothing was changed. All 312 entries are as they were written, and none is missing between them.',
    )
    expect(screen.getByText(HEAD)).toBeVisible()
    expect(screen.getByText(/cut off/)).toBeVisible()
    expect(await axe(container)).toHaveNoViolations()
  }, 20_000)

  it('names the entries that were changed, and where some are missing', async () => {
    await check(
      makeCheck({
        ok: false,
        problems: [
          { seq: 12, kind: 'changed' },
          { seq: 40, kind: 'missing_before' },
        ],
      }),
    )
    expect(await screen.findByText(/This log cannot be trusted as it is/)).toBeVisible()
    const list = screen.getByRole('list', { name: 'What is wrong' })
    expect(list).toHaveTextContent('Entry 12 was changed after it was written.')
    expect(list).toHaveTextContent('One or more entries just before entry 40 are missing.')
  })

  it('keeps a long list of problems short', async () => {
    const problems = Array.from({ length: 45 }, (_, i) => ({
      seq: i + 1,
      kind: 'changed' as const,
    }))
    await check(makeCheck({ ok: false, problems }))
    const list = await screen.findByRole('list', { name: 'What is wrong' })
    expect(within(list).getAllByRole('listitem')).toHaveLength(21)
    expect(list).toHaveTextContent('25 more')
  })

  it('does not take a failed check for a good one', async () => {
    signedInAs(makeUser('auditor'))
    serve([makeEntry(1)])
    server.use(http.get(`${API}/audit/verify`, () => error(500, 'internal_error', 'It broke')))
    renderApp('/audit')
    await table()
    await userEvent.click(screen.getByRole('button', { name: 'Check the log' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('It broke')
    expect(screen.queryByText(/Nothing was changed/)).not.toBeInTheDocument()
  })
})
