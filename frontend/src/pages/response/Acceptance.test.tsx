// What the acceptance run of Sprint 5 found on the response screens, and the emergency stop.
import { act, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type { RunDetail } from '@/api/response'
import type { ContainmentStop } from '@/api/stop'
import { makeUser } from '@/test/fixtures'
import { makeDetail, makePage, uid } from '@/test/incidents'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import {
  finished,
  makeAction,
  makePlaybook,
  makePlaybooks,
  makeRun,
  planned,
} from '@/test/response'
import { API, error, server } from '@/test/server'

const RUNNING: ContainmentStop = { stopped: false, since: null, by: null, reason: null }
const STOPPED: ContainmentStop = {
  stopped: true,
  since: '2026-11-10T12:00:00Z',
  by: 'admin@demo.test',
  reason: 'A playbook hits the wrong hosts',
}

const serve = ({
  runs = [],
  stop = RUNNING,
  mode = 'approval',
  automatic = false,
}: {
  runs?: RunDetail[]
  stop?: ContainmentStop
  mode?: 'approval' | 'auto'
  automatic?: boolean
} = {}) => {
  const items = [...runs]
  const incident = { now: makeDetail(1) }
  const calls: { method: string; path: string; body: unknown }[] = []
  let state = stop
  const note = async (request: Request) => {
    const text = await request.text()
    const body = (text ? JSON.parse(text) : null) as Record<string, unknown>
    calls.push({
      method: request.method,
      path: new URL(request.url).pathname.replace(API, ''),
      body,
    })
    return body
  }
  const find = (id: unknown) => items.findIndex((r) => r.id === id)
  server.use(
    http.get(`${API}/response/stop`, () => HttpResponse.json(state)),
    http.put(`${API}/response/stop`, async ({ request }) => {
      const body = await note(request)
      state = body.stopped ? { ...STOPPED, reason: String(body.reason) } : RUNNING
      return HttpResponse.json(state)
    }),
    http.get(`${API}/playbooks`, () =>
      HttpResponse.json(
        makePlaybooks({
          action_mode: mode,
          items: [
            makePlaybook(1, {
              name: 'Contain a compromised identity',
              mode: automatic ? 'auto' : 'manual',
            }),
          ],
        }),
      ),
    ),
    http.get(`${API}/live-connections`, () =>
      HttpResponse.json({ items: [], allowed: false, how_to_enable: '' }),
    ),
    http.get(`${API}/runs`, ({ request }) => {
      const params = new URL(request.url).searchParams
      return HttpResponse.json(
        makePage(
          items.filter(
            (r) =>
              (!params.get('status') || r.status === params.get('status')) &&
              (!params.get('incident_id') || r.incident_id === params.get('incident_id')),
          ),
          params,
        ),
      )
    }),
    http.get(`${API}/runs/:id`, ({ params }) => HttpResponse.json(items[find(params.id)])),
    http.post(`${API}/runs/:id/stop`, async ({ request, params }) => {
      const { reason } = await note(request)
      const at = find(params.id)
      items[at] = {
        ...items[at]!,
        // One that is running goes on until its present step is over.
        status: items[at]!.status === 'running' ? 'running' : 'rejected',
        decision_reason: String(reason),
      }
      return HttpResponse.json(items[at])
    }),
    http.get(`${API}/incidents`, ({ request }) =>
      HttpResponse.json(
        makePage(
          [makeDetail(1), makeDetail(2, { organization_id: 'org-b' })],
          new URL(request.url).searchParams,
        ),
      ),
    ),
    http.get(`${API}/incidents/${uid(1)}`, () => HttpResponse.json(incident.now)),
    http.get(`${API}/incidents/${uid(2)}`, () =>
      HttpResponse.json(makeDetail(2, { organization_id: 'org-b' })),
    ),
    http.patch(`${API}/incidents/${uid(1)}`, async ({ request }) => {
      const { status } = await note(request)
      incident.now = {
        ...incident.now,
        status: status as 'investigating' | 'contained',
        next_statuses:
          status === 'contained' ? ['closed', 'investigating'] : ['contained', 'closed'],
      }
      return HttpResponse.json(incident.now)
    }),
    ...overviewHandlers(),
  )
  return { calls, change: (run: RunDetail) => (items[find(run.id)] = run) }
}

const enter = (
  route: string,
  role: 'admin' | 'analyst' | 'viewer' | 'enterprise' = 'enterprise',
  extra: Parameters<typeof makeUser>[1] = {},
) => {
  signedInAs(makeUser(role, extra))
  return renderApp(route)
}
const openRun = () =>
  waitFor(() => {
    const drawer = screen.getByRole('dialog')
    within(drawer).getByRole('list', { name: 'Steps' })
    return drawer
  })

const PROTECTED = 'It is a protected account'

describe('approving', () => {
  it('shows the steps that will run, counts them as the server does, and says what is left alone', async () => {
    serve({
      runs: [
        makeRun(1, {
          affected: 1,
          actions: [
            ...['End every session', 'Switch the account off'].map((name, n) =>
              makeAction(n + 1, {
                name,
                target: 'boss@example.test',
                status: 'skipped',
                reason: PROTECTED,
              }),
            ),
            makeAction(3, { name: 'Isolate the host', target_kind: 'host', target: 'ws-7' }),
          ],
        }),
      ],
    })
    enter(`/response?run=${uid(1)}`)
    const drawer = await openRun()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Approve' }))
    const confirm = within(drawer).getByRole('region', { name: 'Approve RUN-0001?' })
    expect(confirm).toHaveTextContent('acts on 1 target on simulated systems')
    const will = within(confirm).getByRole('list', { name: 'What it will act on' })
    expect(within(will).getAllByRole('listitem')).toHaveLength(1)
    expect(will).toHaveTextContent('Isolate the host')
    expect(will).not.toHaveTextContent('boss@example.test')
    const alone = within(confirm).getByRole('list', { name: 'Left alone' })
    expect(within(alone).getAllByRole('listitem')).toHaveLength(2)
    expect(alone).toHaveTextContent('boss@example.test')
    expect(alone).toHaveTextContent(PROTECTED)
    expect(await axe(drawer)).toHaveNoViolations()
  })

  it('does not speak of targets when only a message is left', async () => {
    serve({
      runs: [
        makeRun(1, {
          affected: 0,
          actions: [
            makeAction(1, { target: 'boss@example.test', status: 'skipped', reason: PROTECTED }),
            makeAction(2, {
              name: 'Tell the team',
              action: 'notify',
              target_kind: 'none',
              target: 'on-call',
            }),
          ],
        }),
      ],
    })
    enter(`/response?run=${uid(1)}`)
    const drawer = await openRun()
    // The channel is what a message goes to.
    expect(within(drawer).getByRole('list', { name: 'Steps' })).toHaveTextContent(
      'notify: channel on-call',
    )
    expect(drawer).not.toHaveTextContent('notify, no target')
    await userEvent.click(within(drawer).getByRole('button', { name: 'Approve' }))
    const confirm = within(drawer).getByRole('region', { name: 'Approve RUN-0001?' })
    expect(confirm).toHaveTextContent('acts on no account, host or other target')
    expect(within(confirm).getByRole('list', { name: 'What it will act on' })).toHaveTextContent(
      'channel on-call',
    )
  })

  it.each([
    ['run_expired', 'It waited too long', 'Ask for a new run'],
    ['second_person_needed', 'You asked for it yourself', 'somebody else who may approve'],
    ['incident_changed', 'The incident is not what it was', 'Look at the incident'],
    ['response_stopped', 'The emergency stop is on', 'once the stop is lifted'],
  ])('a 409 %s is explained', async (code, message, what) => {
    serve({ runs: [makeRun(1)] })
    server.use(http.post(`${API}/runs/:id/approve`, () => error(409, code, message)))
    enter(`/response?run=${uid(1)}`)
    const drawer = await openRun()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Approve' }))
    await userEvent.click(within(drawer).getByRole('button', { name: 'Approve and start' }))
    const alert = await within(drawer).findByRole('alert')
    expect(alert).toHaveTextContent(message)
    expect(alert).toHaveTextContent(what)
  })
})

describe('a waiting run that is open', () => {
  it('follows what somebody else decides, and gives the keyboard a place', async () => {
    const { change } = serve({ runs: [makeRun(1)] })
    enter(`/response?run=${uid(1)}`)
    const drawer = await openRun()
    within(drawer).getByRole('button', { name: 'Approve' }).focus()
    change(
      makeRun(1, {
        status: 'done',
        decided_by: 'lead@demo.test',
        actions: finished(),
        affected: 1,
      }),
    )
    expect(await within(drawer).findByText('done', {}, { timeout: 9000 })).toBeInTheDocument()
    expect(drawer).not.toHaveTextContent('Nothing has been changed yet')
    expect(drawer).toHaveTextContent('lead@demo.test')
    expect(document.activeElement).toHaveTextContent('done')
  }, 20_000)

  it('keeps what is being typed, and says that it was decided meanwhile', async () => {
    const { change } = serve({ runs: [makeRun(1)] })
    const user = userEvent.setup()
    enter(`/response?run=${uid(1)}`)
    const drawer = await openRun()
    await user.click(within(drawer).getByRole('button', { name: 'Reject' }))
    const box = within(drawer).getByLabelText('Why is it rejected?')
    await user.type(box, 'Wrong acc')
    change(makeRun(1, { status: 'running', decided_by: 'lead@demo.test' }))
    expect(await within(drawer).findByRole('alert', {}, { timeout: 9000 })).toHaveTextContent(
      'lead@demo.test approved it in the meantime',
    )
    expect(box).toHaveValue('Wrong acc')
    expect(box).toHaveFocus()
    const send = within(drawer).getByRole('button', { name: 'Reject the run' })
    expect(send).toHaveAttribute('aria-disabled', 'true')
    await user.click(send) // nothing is sent
    await user.click(within(drawer).getByRole('button', { name: 'Cancel' }))
    expect(within(drawer).queryByLabelText('Why is it rejected?')).toBeNull()
  }, 20_000)

  it('is not asked about while the tab is hidden', async () => {
    let reads = 0
    serve({ runs: [makeRun(1)] })
    server.use(
      http.get(`${API}/runs/:id`, () => {
        reads += 1
        return HttpResponse.json(makeRun(1))
      }),
    )
    enter(`/response?run=${uid(1)}`)
    await openRun()
    const visible = vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('hidden')
    act(() => void window.dispatchEvent(new Event('visibilitychange')))
    const before = reads
    await new Promise((resolve) => setTimeout(resolve, 6000))
    expect(reads).toBe(before)
    visible.mockRestore()
    act(() => void window.dispatchEvent(new Event('visibilitychange')))
    await waitFor(() => expect(reads).toBeGreaterThan(before), { timeout: 9000 })
  }, 25_000)
})

describe('asking for a run', () => {
  const START = `/response?incident=${uid(1)}&start=yes&playbook=PB-001`

  it('in automatic mode says that what a person asks for still waits', async () => {
    serve({ mode: 'auto', automatic: true })
    enter(START)
    const dialog = await screen.findByRole('dialog')
    expect(await within(dialog).findByRole('radio', { name: /Full run/ })).toBeInTheDocument()
    expect(dialog).toHaveTextContent('waits until someone approves it')
    expect(dialog).not.toHaveTextContent('without an approval')
  })

  it('says that one of the same playbook already waits for this incident, with a link', async () => {
    serve({
      runs: [
        makeRun(6),
        makeRun(7, { playbook_id: 'PB-002' }),
        makeRun(8, { incident_id: uid(2) }),
      ],
    })
    const user = userEvent.setup()
    enter(START)
    const dialog = await screen.findByRole('dialog')
    const said = await within(dialog).findByText(/already waits for approval/)
    expect(within(dialog).queryByRole('link', { name: 'RUN-0007' })).toBeNull()
    expect(within(dialog).queryByRole('link', { name: 'RUN-0008' })).toBeNull()
    await user.click(within(said).getByRole('link', { name: 'RUN-0006' }))
    const drawer = await openRun()
    expect(within(drawer).getByRole('heading', { name: /RUN-0006/ })).toBeInTheDocument()
  })

  it('says so on a finished dry run too, before the full run is asked for', async () => {
    serve({
      runs: [
        makeRun(5, {
          dry_run: true,
          status: 'done',
          actions: planned().map((a) => ({ ...a, status: 'planned' })),
        }),
        makeRun(6),
      ],
    })
    enter(`/response?run=${uid(5)}`)
    const drawer = await openRun()
    expect(await within(drawer).findByText(/already waits for approval/)).toHaveTextContent(
      'RUN-0006',
    )
  })

  it('without an organization says why the button is off, and offers that of an incident', async () => {
    serve()
    const user = userEvent.setup()
    enter('/response', 'analyst')
    const respond = await screen.findByRole('button', { name: 'Respond to an incident' })
    await waitFor(() => expect(respond).toBeDisabled())
    expect(respond).toHaveAccessibleDescription(/a run belongs to one organization/i)
    await user.click(screen.getByRole('button', { name: 'Start from an incident' }))
    const dialog = await screen.findByRole('dialog')
    const list = await within(dialog).findByLabelText('Incident')
    await within(dialog).findByRole('option', { name: /INC-0002 .*Contoso Health/ })
    await user.selectOptions(list, uid(2))
    await user.click(
      await within(dialog).findByRole('button', { name: 'Switch to Contoso Health' }),
    )
    expect(await screen.findByRole('button', { name: 'Start the dry run' })).toBeInTheDocument()
    expect(screen.getByLabelText('Organization')).toHaveValue('org-b')
  })
})

describe('the list of runs', () => {
  it('tells runs with the same number apart by their organization', async () => {
    serve({ runs: [makeRun(6), makeRun(16, { reference: 'RUN-0006', organization_id: 'org-b' })] })
    enter('/response', 'analyst')
    const contoso = await screen.findByRole('link', { name: 'RUN-0006, Contoso Health' })
    expect(contoso.closest('td')).toHaveTextContent('RUN-0006 · Contoso Health')
    expect(screen.getByRole('link', { name: 'RUN-0006, Northwind Traders' })).toBeInTheDocument()
  })

  it('names no organization where there is only one', async () => {
    serve({ runs: [makeRun(6)] })
    enter('/response')
    const link = await screen.findByRole('link', { name: 'RUN-0006' })
    expect(link.closest('td')).not.toHaveTextContent('·')
  })
})

describe('after containment', () => {
  const done = (extra: Partial<RunDetail> = {}) =>
    makeRun(1, {
      status: 'done',
      actions: finished(),
      finished_at: '2026-11-10T12:01:00Z',
      ...extra,
    })

  it('the finished run offers to mark its incident as contained', async () => {
    const { calls } = serve({ runs: [done()] })
    enter(`/response?run=${uid(1)}`)
    const drawer = await openRun()
    expect(await within(drawer).findByText(/INC-0001 is still open/)).toBeInTheDocument()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Mark as contained' }))
    const said = await within(drawer).findByText('INC-0001 is marked as contained.')
    expect(said).toHaveFocus()
    // An open incident goes by way of "investigating".
    const seen = makeDetail(1).updated_at
    expect(calls.map((c) => c.body)).toEqual([
      { status: 'investigating', seen_updated_at: seen },
      { status: 'contained', seen_updated_at: seen },
    ])
  })

  it('says where the incident is when the second of the two changes fails', async () => {
    serve({ runs: [done()] })
    let now = makeDetail(1)
    server.use(
      http.get(`${API}/incidents/${uid(1)}`, () => HttpResponse.json(now)),
      http.patch(`${API}/incidents/${uid(1)}`, async ({ request }) => {
        const { status } = (await request.json()) as { status: string }
        if (status === 'contained') return error(500, 'internal_error', 'It broke')
        now = makeDetail(1, { status: 'investigating', next_statuses: ['contained', 'closed'] })
        return HttpResponse.json(now)
      }),
    )
    enter(`/response?run=${uid(1)}`)
    const drawer = await openRun()
    await userEvent.click(await within(drawer).findByRole('button', { name: 'Mark as contained' }))
    const alert = await within(drawer).findByRole('alert')
    expect(alert).toHaveTextContent('now “investigating”')
    expect(alert).toHaveTextContent('It broke')
  })

  it.each([
    ['a dry run', { dry_run: true }, 'enterprise'],
    ['a run that acted on nothing', { affected: 0 }, 'enterprise'],
    ['a reader', {}, 'viewer'],
  ] as const)('not for %s', async (_, extra, role) => {
    serve({ runs: [done(extra)] })
    enter(`/response?run=${uid(1)}`, role)
    const drawer = await openRun()
    await new Promise((resolve) => setTimeout(resolve, 300))
    expect(within(drawer).queryByRole('button', { name: 'Mark as contained' })).toBeNull()
  })
})

describe('the emergency stop', () => {
  it('platform staff who may approve stop everything, with a confirmation and a reason', async () => {
    const { calls } = serve({ runs: [makeRun(1)] })
    const user = userEvent.setup()
    enter('/response', 'admin')
    await user.click(await screen.findByRole('button', { name: 'Stop all containment' }))
    const dialog = await screen.findByRole('dialog', { name: 'Stop all containment?' })
    expect(dialog).toHaveTextContent('every organization')
    await user.click(within(dialog).getByRole('button', { name: 'Stop all containment' }))
    expect(within(dialog).getByRole('alert')).toHaveTextContent('Say why')
    expect(calls).toHaveLength(0)
    await user.type(within(dialog).getByLabelText('Why is everything stopped?'), 'Wrong hosts')
    expect(await axe(dialog)).toHaveNoViolations()
    await user.click(within(dialog).getByRole('button', { name: 'Stop all containment' }))
    const banner = await screen.findByRole('region', { name: 'All containment is stopped' })
    expect(banner).toHaveTextContent('Wrong hosts')
    expect(banner).toHaveTextContent('admin@demo.test')
    expect(calls).toEqual([
      { method: 'PUT', path: '/response/stop', body: { stopped: true, reason: 'Wrong hosts' } },
    ])
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(banner.parentElement).toHaveFocus()
    expect(screen.queryByRole('button', { name: 'Stop all containment' })).toBeNull()

    // While it is on nothing can be approved, and the run says why.
    await user.click(await screen.findByRole('link', { name: /RUN-0001/ }))
    const drawer = await openRun()
    const approve = within(drawer).getByRole('button', { name: 'Approve' })
    expect(approve).toBeDisabled()
    expect(approve).toHaveAccessibleDescription(/All containment is stopped/)
    expect(within(drawer).getByRole('button', { name: 'Reject' })).toBeEnabled()
    await user.keyboard('{Escape}')

    await user.click(await screen.findByRole('button', { name: 'Lift the stop' }))
    const lift = await screen.findByRole('dialog', { name: 'Lift the stop?' })
    expect(lift).toHaveTextContent('it does not come back')
    await user.type(within(lift).getByLabelText('Why is it lifted?'), 'Fixed')
    await user.click(within(lift).getByRole('button', { name: 'Lift the stop' }))
    await waitFor(() =>
      expect(screen.queryByRole('region', { name: 'All containment is stopped' })).toBeNull(),
    )
    expect(calls.at(-1)!.body).toEqual({ stopped: false, reason: 'Fixed' })
  }, 20_000)

  it.each(['enterprise', 'analyst', 'viewer'] as const)(
    '%s sees the banner and no button to stop or lift',
    async (role) => {
      serve({ stop: STOPPED })
      enter('/response', role)
      const banner = await screen.findByRole('region', { name: 'All containment is stopped' })
      expect(banner).toHaveTextContent('A playbook hits the wrong hosts')
      expect(screen.queryByRole('button', { name: /Lift the stop|Stop all/ })).toBeNull()
    },
  )

  it('offers only dry runs while it is on', async () => {
    serve({ stop: STOPPED })
    enter(`/response?incident=${uid(1)}&start=yes&playbook=PB-001`)
    const dialog = await screen.findByRole('dialog')
    expect(await within(dialog).findByText(/A full run is not offered/)).toHaveTextContent(
      'all containment is stopped',
    )
    expect(within(dialog).getByRole('button', { name: 'Start the dry run' })).toBeEnabled()
  })

  it('is said on the incidents as well', async () => {
    serve({ stop: STOPPED })
    enter('/incidents')
    const banner = await screen.findByRole('region', { name: 'All containment is stopped' })
    expect(within(banner).queryByRole('button')).toBeNull()
  })

  it('a stop that cannot be read is not taken for "off" on the response page', async () => {
    serve()
    server.use(http.get(`${API}/response/stop`, () => error(500, 'internal_error', 'It broke')))
    enter('/response')
    expect(
      await screen.findByText(/Whether all containment is stopped could not be read/),
    ).toBeInTheDocument()
  })

  it('one running run can be stopped by those who may approve', async () => {
    const { calls, change } = serve({ runs: [makeRun(1, { status: 'running' })] })
    const user = userEvent.setup()
    enter(`/response?run=${uid(1)}`)
    const drawer = await openRun()
    await user.click(within(drawer).getByRole('button', { name: 'Stop this run' }))
    expect(drawer).toHaveTextContent('What was done already stays done')
    await user.type(within(drawer).getByLabelText('Why is it stopped?'), 'Wrong host')
    await user.click(within(drawer).getByRole('button', { name: 'Stop now' }))
    expect(await within(drawer).findByText('Stopping after the present step.')).toBeInTheDocument()
    expect(within(drawer).queryByRole('button', { name: 'Stop this run' })).toBeNull()
    change(makeRun(1, { status: 'failed' }))
    expect(await within(drawer).findByText('failed', {}, { timeout: 5000 })).toBeInTheDocument()
    expect(drawer).not.toHaveTextContent('Stopping after')
    expect(calls).toEqual([
      { method: 'POST', path: `/runs/${uid(1)}/stop`, body: { reason: 'Wrong host' } },
    ])
  })

  it('whoever asked for a waiting run may withdraw it, and nobody else', async () => {
    const { calls } = serve({ runs: [makeRun(1), makeRun(2, { requested_by: 'x@demo.test' })] })
    const user = userEvent.setup()
    const first = enter(`/response?run=${uid(1)}`, 'analyst')
    const drawer = await openRun()
    await user.click(within(drawer).getByRole('button', { name: 'Withdraw' }))
    await user.type(within(drawer).getByLabelText('Why is it withdrawn?'), 'My mistake')
    await user.click(within(drawer).getByRole('button', { name: 'Withdraw the run' }))
    expect(await within(drawer).findByText('rejected')).toBeInTheDocument()
    expect(calls).toEqual([
      { method: 'POST', path: `/runs/${uid(1)}/stop`, body: { reason: 'My mistake' } },
    ])
    first.unmount()
    enter(`/response?run=${uid(2)}`, 'analyst')
    expect(within(await openRun()).queryByRole('button', { name: 'Withdraw' })).toBeNull()
  })
})
