import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type { LiveConnectionList } from '@/api/live'
import type { RunDetail } from '@/api/response'
import { makeUser } from '@/test/fixtures'
import { makeDetail, makePage, uid } from '@/test/incidents'
import { makeConnection, makeConnections } from '@/test/live'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { makePlaybooks, makeRun, planned } from '@/test/response'
import { API, error, server } from '@/test/server'

const ON = makeConnections([makeConnection(1, { enabled: true })])
const dry = (n: number, extra: Partial<RunDetail> = {}) =>
  makeRun(n, {
    dry_run: true,
    live: true,
    status: 'done',
    actions: planned().map((a) => ({ ...a, status: 'planned' })),
    ...extra,
  })

const serve = (runs: RunDetail[], connections: LiveConnectionList = ON) => {
  const items = [...runs]
  const asked: unknown[] = []
  const approved: string[] = []
  server.use(
    http.get(`${API}/playbooks`, () => HttpResponse.json(makePlaybooks())),
    http.get(`${API}/live-connections`, () => HttpResponse.json(connections)),
    http.get(`${API}/runs`, ({ request }) =>
      HttpResponse.json(makePage(items, new URL(request.url).searchParams)),
    ),
    http.get(`${API}/runs/:id`, ({ params }) =>
      HttpResponse.json(items.find((r) => r.id === params.id)),
    ),
    http.post(`${API}/playbooks/:id/run`, async ({ request }) => {
      const body = (await request.json()) as { dry_run: boolean; live?: boolean }
      asked.push(body)
      const made = body.dry_run
        ? dry(50 + asked.length, { live: body.live ?? false })
        : makeRun(50 + asked.length, { live: body.live ?? false })
      items.unshift(made)
      return HttpResponse.json(made, { status: 202 })
    }),
    http.post(`${API}/runs/:id/approve`, ({ params }) => {
      approved.push(String(params.id))
      const at = items.findIndex((r) => r.id === params.id)
      items[at] = { ...items[at]!, status: 'done' }
      return HttpResponse.json(items[at])
    }),
    http.get(`${API}/incidents`, ({ request }) =>
      HttpResponse.json(makePage([makeDetail(1)], new URL(request.url).searchParams)),
    ),
    http.get(`${API}/incidents/${uid(1)}`, () => HttpResponse.json(makeDetail(1))),
    ...overviewHandlers(),
  )
  return { asked, approved }
}
const enter = (route: string, role: 'enterprise' | 'viewer' = 'enterprise') => {
  signedInAs(makeUser(role))
  return renderApp(route)
}
const START = `/response?incident=${uid(1)}&start=yes&playbook=PB-001`

describe('RSP-10 runs on real systems', () => {
  it('RSP-10-T01 the dialog offers them only while one is connected and switched on', async () => {
    for (const connections of [
      makeConnections(),
      makeConnections([makeConnection(1)]),
      makeConnections([makeConnection(1, { enabled: true })], { allowed: false }),
      makeConnections([makeConnection(1, { enabled: true, organization_id: 'org-b' })]),
    ]) {
      const read = vi.fn()
      serve([], connections)
      server.use(
        http.get(`${API}/live-connections`, () => (read(), HttpResponse.json(connections))),
      )
      const page = enter(START)
      await screen.findByRole('button', { name: 'Start the dry run' })
      await waitFor(() => expect(read).toHaveBeenCalled())
      expect(screen.queryByRole('group', { name: 'Where' })).not.toBeInTheDocument()
      page.unmount()
    }
  })

  it('RSP-10-T02 from the dialog only a dry run reaches them, and simulated systems come first', async () => {
    const { asked } = serve([])
    enter(START)
    const where = await screen.findByRole('group', { name: 'Where' })
    expect(within(where).getByRole('radio', { name: /Simulated systems/ })).toBeChecked()
    const user = userEvent.setup()
    await user.click(screen.getByRole('radio', { name: /^Full run on simulated systems/ }))
    await user.click(within(where).getByRole('radio', { name: /Real systems: dry run/ }))
    expect(
      screen.queryByRole('radio', { name: /^Full run on simulated systems/ }),
    ).not.toBeInTheDocument()
    expect(await axe(screen.getByRole('dialog'))).toHaveNoViolations()
    await user.click(screen.getByRole('button', { name: 'Start the dry run on real systems' }))
    expect(await screen.findByText(/they were only read, and nothing was changed/)).toBeVisible()
    expect(asked).toEqual([{ incident_id: uid(1), dry_run: true, live: true }])
  })

  it('the real one is asked for from its finished dry run, after a confirmation of its own', async () => {
    const { asked } = serve([dry(1)])
    enter(`/response?run=${uid(1)}`)
    const user = userEvent.setup()
    await user.click(
      await screen.findByRole('button', { name: 'Ask for a run on the real systems' }),
    )
    const box = screen.getByRole('region', { name: 'Ask for a run on the real systems?' })
    expect(box).toHaveFocus()
    expect(box).toHaveTextContent('Real accounts will be changed')
    expect(box).toHaveTextContent('somebody has to approve it first')
    expect(box).toHaveTextContent('ann@example.test')
    expect(asked).toHaveLength(0)
    await user.click(within(box).getByRole('button', { name: 'Ask for it' }))
    await waitFor(() =>
      expect(asked).toEqual([{ incident_id: uid(1), dry_run: false, live: true }]),
    )
    expect(await screen.findByText(/This run is on the real systems/)).toBeVisible()
  })

  it('the finished dry run on simulated systems leads to a simulated run only', async () => {
    const { asked } = serve([dry(1, { live: false })])
    enter(`/response?run=${uid(1)}`)
    await userEvent
      .setup()
      .click(await screen.findByRole('button', { name: 'Ask for the full run' }))
    await waitFor(() => expect(asked).toEqual([{ incident_id: uid(1), dry_run: false }]))
    expect(
      screen.queryByRole('button', { name: 'Ask for a run on the real systems' }),
    ).not.toBeInTheDocument()
  })

  it('RSP-10-T02 a refusal is shown in the words of the server', async () => {
    serve([dry(1)])
    server.use(
      http.post(`${API}/playbooks/:id/run`, () =>
        error(409, 'dry_run_needed', 'The dry run is older than 24 hours. Do a new one first.'),
      ),
    )
    enter(`/response?run=${uid(1)}`)
    const user = userEvent.setup()
    await user.click(
      await screen.findByRole('button', { name: 'Ask for a run on the real systems' }),
    )
    await user.click(screen.getByRole('button', { name: 'Ask for it' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('older than 24 hours')
    expect(screen.getByRole('alert')).not.toHaveTextContent('loaded again')
  })

  it('approving one says again that real accounts will be changed', async () => {
    const { approved } = serve([makeRun(1, { live: true })])
    enter(`/response?run=${uid(1)}`)
    const user = userEvent.setup()
    expect(await screen.findByText(/This run is on the real systems/)).toHaveTextContent(
      'Real accounts will be changed',
    )
    await user.click(await screen.findByRole('button', { name: 'Approve' }))
    const box = screen.getByRole('region', { name: 'Approve RUN-0001?' })
    expect(box).toHaveTextContent('Real accounts will be changed')
    expect(approved).toHaveLength(0)
    await user.click(within(box).getByRole('button', { name: 'Approve and change real accounts' }))
    await waitFor(() => expect(approved).toEqual([uid(1)]))
  })

  it('approving a simulated one says that it is simulated, and nothing of real accounts', async () => {
    serve([makeRun(1)])
    enter(`/response?run=${uid(1)}`)
    await userEvent.setup().click(await screen.findByRole('button', { name: 'Approve' }))
    const box = screen.getByRole('region', { name: 'Approve RUN-0001?' })
    expect(box).toHaveTextContent('on simulated systems')
    expect(box).not.toHaveTextContent(/real/i)
  })

  it('in the list a run on real systems is marked, and a simulated one is not', async () => {
    serve([makeRun(1, { live: true }), makeRun(2), dry(3)])
    const { container } = enter('/response', 'viewer')
    const row = async (name: string) =>
      (await screen.findByRole('link', { name: new RegExp(`^${name}\\b`) })).closest('tr')!
    expect(await row('RUN-0001')).toHaveTextContent('real systems')
    expect(await row('RUN-0002')).not.toHaveTextContent('real systems')
    expect(await row('RUN-0003')).toHaveTextContent('real systems')
    expect(await row('RUN-0003')).toHaveTextContent('dry run')
    const about = screen.getByRole('note', { name: 'What actions reach' })
    await waitFor(() => expect(about).toHaveTextContent('change real accounts'))
    expect(about).not.toHaveTextContent('simulated systems only')
    expect(await axe(container)).toHaveNoViolations()
  })

  it('does not promise that nothing real is reached when that could not be read', async () => {
    serve([])
    server.use(http.get(`${API}/live-connections`, () => error(500, 'internal', 'broken')))
    enter('/response')
    await waitFor(() =>
      expect(screen.getByRole('note', { name: 'What actions reach' })).toHaveTextContent(
        'Whether a real system is connected could not be read',
      ),
    )
  })
})
