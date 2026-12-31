import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type { PlaybookList, RunDetail, RunStatus, SimulatedTarget } from '@/api/response'
import { makeUser } from '@/test/fixtures'
import { makeDetail, makePage, uid } from '@/test/incidents'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import {
  finished,
  makeAction,
  makePlaybook,
  makePlaybooks,
  makeRun,
  makeTarget,
  planned,
} from '@/test/response'
import { API, error, server } from '@/test/server'
import { stateRows, valueText } from './response/text'

const LONG = 'x'.repeat(240)
const HOSTILE = '<img src=x onerror=alert(1)>'

interface Call {
  path: string
  body: unknown
  organization: string | null
}

/** A small backend: an approved run finishes one step each time it is asked about. */
const serve = ({
  runs = [],
  playbooks = makePlaybooks(),
  targets = [],
}: { runs?: RunDetail[]; playbooks?: PlaybookList; targets?: SimulatedTarget[] } = {}) => {
  const items = [...runs]
  const systems = [...targets]
  const calls: Call[] = []
  const reads: string[] = []
  const lists: URLSearchParams[] = []
  const find = (id: unknown) => items.findIndex((r) => r.id === id)
  const note = async (request: Request) => {
    const text = await request.text()
    calls.push({
      path: new URL(request.url).pathname.replace(API, ''),
      body: text ? JSON.parse(text) : null,
      organization: request.headers.get('X-Organization'),
    })
  }
  const step = (run: RunDetail): RunDetail => {
    const next = run.actions.findIndex((a) => a.status === 'waiting' || a.status === 'running')
    if (next < 0)
      return { ...run, status: 'done', finished_at: '2026-11-10T12:01:00Z', can_roll_back: true }
    const actions = run.actions.map((a, i) => (i === next ? finished()[i]! : a))
    return { ...run, actions }
  }
  server.use(
    http.get(`${API}/playbooks`, () => HttpResponse.json(playbooks)),
    http.get(`${API}/live-connections`, () =>
      HttpResponse.json({ items: [], allowed: false, how_to_enable: 'Two settings are missing' }),
    ),
    http.post(`${API}/playbooks/:id/run`, async ({ request, params }) => {
      await note(request)
      const { incident_id, dry_run } = calls.at(-1)!.body as {
        incident_id: string
        dry_run: boolean
      }
      const made = makeRun(items.length + 60, {
        playbook_id: String(params.id),
        incident_id,
        dry_run,
        status: dry_run ? 'done' : 'waiting_approval',
        actions: planned().map((a) => (dry_run ? { ...a, status: 'planned' } : a)),
      })
      items.unshift(made)
      return HttpResponse.json(made, { status: 202 })
    }),
    http.get(`${API}/runs`, ({ request }) => {
      const params = new URL(request.url).searchParams
      lists.push(params)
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
    http.get(`${API}/runs/:id`, ({ params }) => {
      const at = find(params.id)
      if (at < 0) return error(404, 'not_found', 'No such run')
      reads.push(items[at]!.status)
      if (items[at]!.status === 'running') items[at] = step(items[at]!)
      return HttpResponse.json(items[at])
    }),
    http.post(`${API}/runs/:id/approve`, async ({ request, params }) => {
      await note(request)
      const at = find(params.id)
      items[at] = { ...items[at]!, status: 'running', decided_by: 'admin@demo.test' }
      return HttpResponse.json(items[at])
    }),
    http.post(`${API}/runs/:id/reject`, async ({ request, params }) => {
      await note(request)
      const at = find(params.id)
      const { reason } = calls.at(-1)!.body as { reason: string }
      items[at] = {
        ...items[at]!,
        status: 'rejected',
        decided_by: 'admin@demo.test',
        decision_reason: reason,
        actions: items[at]!.actions.map((a) => ({
          ...a,
          status: 'skipped',
          reason: 'The run was rejected',
        })),
      }
      return HttpResponse.json(items[at])
    }),
    http.post(`${API}/runs/:id/rollback`, async ({ request, params }) => {
      await note(request)
      const at = find(params.id)
      items[at] = {
        ...items[at]!,
        status: 'rolled_back',
        can_roll_back: false,
        actions: items[at]!.actions.map((a) => (a.reversible ? { ...a, rollback: 'done' } : a)),
      }
      for (const [i, t] of systems.entries())
        systems[i] = { ...t, state: { enabled: true }, changed_by_run: null }
      return HttpResponse.json(items[at])
    }),
    http.get(`${API}/simulated-targets`, ({ request }) => {
      const params = new URL(request.url).searchParams
      lists.push(params)
      return HttpResponse.json(
        makePage(
          systems.filter((t) => !params.get('kind') || t.kind === params.get('kind')),
          params,
        ),
      )
    }),
    http.get(`${API}/incidents`, ({ request }) =>
      HttpResponse.json(
        makePage([makeDetail(1), makeDetail(2)], new URL(request.url).searchParams),
      ),
    ),
    http.get(`${API}/incidents/:id`, ({ params }) =>
      params.id === uid(1)
        ? HttpResponse.json(makeDetail(1))
        : error(404, 'not_found', 'No such incident'),
    ),
    ...overviewHandlers(),
  )
  return { calls, reads, lists, change: (run: RunDetail) => (items[find(run.id)] = run) }
}

const enter = (
  route: string,
  role: 'admin' | 'analyst' | 'viewer' | 'enterprise' = 'enterprise',
) => {
  signedInAs(makeUser(role))
  return renderApp(route)
}
const openRun = async () =>
  // Asked for again each time: the dialog that started a run is still closing at first.
  waitFor(() => {
    const drawer = screen.getByRole('dialog')
    within(drawer).getByRole('list', { name: 'Steps' })
    return drawer
  })

describe('UI-08 playbook runs', () => {
  it('UI-08-T01 approving a waiting run starts it, and its steps progress to done', async () => {
    const { calls, reads } = serve({ runs: [makeRun(1)] })
    const user = userEvent.setup()
    enter('/response')
    await user.click(await screen.findByRole('link', { name: 'RUN-0001' }))
    const drawer = await openRun()
    await user.click(within(drawer).getByRole('button', { name: 'Approve' }))
    // Nothing starts on the first press: it shows exactly what will be touched.
    const confirm = within(drawer).getByRole('region', { name: 'Approve RUN-0001?' })
    expect(confirm).toHaveFocus()
    const targets = within(confirm).getByRole('list', { name: 'What it will act on' })
    expect(targets).toHaveTextContent('End every session')
    expect(targets).toHaveTextContent('ann@example.test')
    expect(targets).toHaveTextContent('Cannot be undone')
    expect(calls).toHaveLength(0)
    await user.click(within(confirm).getByRole('button', { name: 'Approve and start' }))
    expect(await within(drawer).findByText(/^running$/)).toBeInTheDocument()
    expect(calls).toEqual([{ path: `/runs/${uid(1)}/approve`, body: null, organization: 'org-a' }])

    await waitFor(() => expect(within(drawer).getByText('1 of 3 steps finished')).toBeVisible(), {
      timeout: 5000,
    })
    expect(await within(drawer).findByText(/^done$/, {}, { timeout: 12_000 })).toBeInTheDocument()
    expect(within(drawer).getByText('3 of 3 steps finished')).toBeInTheDocument()
    expect(within(drawer).getAllByText('Done')).toHaveLength(3)
    // Finished: it is not asked about any more.
    const seen = reads.length
    await new Promise((resolve) => setTimeout(resolve, 2000))
    expect(reads).toHaveLength(seen)
  }, 25_000)

  it('UI-08-T02 rejecting needs a reason, and nothing is executed', async () => {
    const { calls } = serve({ runs: [makeRun(1)] })
    const user = userEvent.setup()
    enter(`/response?run=${uid(1)}`)
    const drawer = await openRun()
    await user.click(within(drawer).getByRole('button', { name: 'Reject' }))
    await user.click(within(drawer).getByRole('button', { name: 'Reject the run' }))
    expect(within(drawer).getByRole('alert')).toHaveTextContent('Say why')
    expect(calls).toHaveLength(0)
    await user.type(within(drawer).getByLabelText('Why is it rejected?'), 'Wrong account')
    await user.click(within(drawer).getByRole('button', { name: 'Reject the run' }))
    expect(await within(drawer).findByText('rejected')).toBeInTheDocument()
    expect(calls.map((c) => [c.path, c.body])).toEqual([
      [`/runs/${uid(1)}/reject`, { reason: 'Wrong account' }],
    ])
    expect(drawer).toHaveTextContent('Wrong account')
    expect(drawer).toHaveTextContent('Nothing was changed')
    expect(within(drawer).queryByText('Done')).not.toBeInTheDocument()
    expect(within(drawer).getAllByText('Skipped')).toHaveLength(3)
    expect(drawer).not.toHaveTextContent('steps finished')
  })

  it('UI-08-T03 undoing a finished run restores the state, and says what cannot be undone', async () => {
    const { calls } = serve({
      runs: [makeRun(1, { status: 'done', actions: finished(), can_roll_back: true })],
      targets: [
        makeTarget('ann@example.test', { state: { enabled: false }, changed_by_run: 'RUN-0001' }),
      ],
    })
    const user = userEvent.setup()
    enter('/response?tab=systems')
    const before = await screen.findByRole('row', { name: /ann@example.test/ })
    expect(before).toHaveTextContent('enabled: no')
    expect(before).toHaveTextContent('RUN-0001')
    await user.click(screen.getByRole('tab', { name: 'Runs' }))
    await user.click(await screen.findByRole('link', { name: 'RUN-0001' }))
    const drawer = await openRun()
    await user.click(within(drawer).getByRole('button', { name: 'Undo this run' }))
    expect(within(drawer).getByRole('list', { name: 'Will be undone' })).toHaveTextContent(
      'Switch the account off',
    )
    expect(within(drawer).getByRole('list', { name: 'Cannot be undone' })).toHaveTextContent(
      'End every session',
    )
    await user.type(within(drawer).getByLabelText('Why is it undone?'), 'False alarm')
    await user.click(within(drawer).getByRole('button', { name: 'Undo now' }))
    expect(await within(drawer).findByText('undone')).toBeInTheDocument()
    expect(calls.map((c) => [c.path, c.body])).toEqual([
      [`/runs/${uid(1)}/rollback`, { reason: 'False alarm' }],
    ])
    const steps = within(within(drawer).getByRole('list', { name: 'Steps' })).getAllByRole(
      'listitem',
    )
    expect(steps[0]).toHaveTextContent('Cannot be undone: A session')
    expect(steps[1]).toHaveTextContent('Undone')
    await user.keyboard('{Escape}')
    await user.click(screen.getByRole('tab', { name: 'Simulated systems' }))
    await waitFor(() =>
      expect(screen.getByRole('row', { name: /ann@example.test/ })).toHaveTextContent(
        'enabled: yes',
      ),
    )
  })

  it('says why an undo failed, step by step, and lets it be tried again', async () => {
    serve({
      runs: [
        makeRun(1, {
          // The server leaves a run "done" when none of its steps could be undone.
          status: 'done',
          can_roll_back: true,
          actions: [
            makeAction(1, {
              name: 'Switch the account off',
              status: 'done',
              rollback: 'failed',
              rollback_reason: 'RUN-0009 changed it since',
            }),
          ],
        }),
      ],
    })
    const user = userEvent.setup()
    enter(`/response?run=${uid(1)}`)
    const drawer = await openRun()
    expect(drawer).toHaveTextContent('Not undone: RUN-0009 changed it since')
    expect(drawer).toHaveTextContent('Not every step could be undone')
    await user.click(await within(drawer).findByRole('button', { name: 'Undo this run' }))
    expect(within(drawer).getByRole('list', { name: 'Will be undone' })).toHaveTextContent(
      'Switch the account off',
    )
  })

  it('offers no undo in dry-run mode, with the reason', async () => {
    serve({
      playbooks: makePlaybooks({ action_mode: 'dry_run' }),
      runs: [makeRun(1, { status: 'done', actions: finished(), can_roll_back: true })],
    })
    enter(`/response?run=${uid(1)}`)
    const drawer = await openRun()
    expect(await within(drawer).findByText(/It cannot be undone now/)).toHaveTextContent(
      'dry-run mode',
    )
    expect(within(drawer).queryByRole('button', { name: 'Undo this run' })).toBeNull()
  })

  it('a dry run does not read as something that happened', async () => {
    serve({
      runs: [
        makeRun(1, {
          status: 'done',
          dry_run: true,
          actions: [
            makeAction(1, { status: 'planned', finished_at: '2026-11-10T12:00:00Z' }),
            makeAction(2, { status: 'no_change', finished_at: '2026-11-10T12:00:00Z' }),
          ],
        }),
      ],
    })
    enter(`/response?run=${uid(1)}`)
    const drawer = await openRun()
    expect(drawer).not.toHaveTextContent('steps finished')
    const steps = within(drawer).getByRole('list', { name: 'Steps' })
    expect(steps).not.toHaveTextContent('Finished')
  })

  it('shows each step with the state before and after, and why one was skipped', async () => {
    serve({
      runs: [
        makeRun(1, {
          status: 'failed',
          actions: [
            finished()[1]!,
            makeAction(2, { status: 'skipped', reason: 'The incident is not critical' }),
            makeAction(3, { status: 'timed_out', reason: 'No answer in 30 seconds' }),
            makeAction(4, { status: 'no_change', reason: 'It was off already' }),
          ],
        }),
      ],
    })
    enter(`/response?run=${uid(1)}`)
    const drawer = await openRun()
    const steps = within(drawer).getByRole('list', { name: 'Steps' })
    const [first, second, third, fourth] = [...steps.children] as HTMLElement[]
    const table = within(first!).getByRole('table', { name: 'State of Switch the account off' })
    expect(within(table).getByRole('row', { name: /enabled/ })).toHaveTextContent(
      'enabledyesno, changed',
    )
    expect(within(table).getByRole('row', { name: /mfa/ })).not.toHaveTextContent('changed')
    expect(second).toHaveTextContent('Skipped')
    expect(second).toHaveTextContent('The incident is not critical')
    expect(third).toHaveTextContent('Timed out')
    expect(third).toHaveTextContent('No answer in 30 seconds')
    expect(fourth).toHaveTextContent('Nothing to change')
  })

  it('says why a run was blocked, in the list and in the drawer', async () => {
    const reason = 'ceo@example.test is a protected account'
    serve({
      runs: [
        makeRun(1, {
          status: 'blocked',
          started_by_rule: true,
          requested_by: null,
          blocked_reasons: [reason],
        }),
      ],
    })
    const user = userEvent.setup()
    enter('/response')
    const row = (await screen.findByRole('link', { name: 'RUN-0001' })).closest('tr')!
    expect(row).toHaveTextContent('blocked')
    expect(row).toHaveTextContent(reason)
    expect(row).toHaveTextContent('TRUSTGRID, by itself')
    await user.click(screen.getByRole('link', { name: 'RUN-0001' }))
    const drawer = await openRun()
    expect(drawer).toHaveTextContent('The guardrails stopped it')
    expect(drawer).toHaveTextContent(reason)
    expect(within(drawer).queryByRole('button', { name: 'Approve' })).toBeNull()
  })

  it('shows an approver what the guardrails found, and that a protected account stays so', async () => {
    serve({ runs: [makeRun(1, { blocked_reasons: ['More than 5 targets'] })] })
    enter(`/response?run=${uid(1)}`)
    const drawer = await openRun()
    expect(drawer).toHaveTextContent('More than 5 targets')
    expect(drawer).toHaveTextContent('Approving does not lift the protection')
  })

  it('a 409 on approval says that the run changed, loads it again and asks once more', async () => {
    const backend = serve({ runs: [makeRun(1)] })
    server.use(
      http.post(`${API}/runs/:id/approve`, () => {
        backend.change(
          makeRun(1, { actions: [makeAction(1, { target: 'someone.else@example.test' })] }),
        )
        return error(409, 'conflict', 'The targets changed since the run was asked for')
      }),
    )
    const user = userEvent.setup()
    enter(`/response?run=${uid(1)}`)
    const drawer = await openRun()
    await user.click(within(drawer).getByRole('button', { name: 'Approve' }))
    await user.click(within(drawer).getByRole('button', { name: 'Approve and start' }))
    const alert = await within(drawer).findByRole('alert')
    expect(alert).toHaveTextContent('The targets changed since the run was asked for')
    expect(alert).toHaveTextContent('loaded again')
    expect(within(drawer).getByRole('list', { name: 'Steps' })).toHaveTextContent('someone.else')
    // The old confirmation is gone: the new plan has to be looked at first.
    expect(within(drawer).queryByRole('button', { name: 'Approve and start' })).toBeNull()
    expect(within(drawer).getByRole('button', { name: 'Approve' })).toBeInTheDocument()
  })

  it('leaves the decision to those who may approve', async () => {
    serve({ runs: [makeRun(1), makeRun(2, { status: 'done', can_roll_back: true })] })
    const { unmount } = enter(`/response?run=${uid(1)}`, 'analyst')
    const drawer = await openRun()
    expect(within(drawer).queryByRole('button', { name: 'Approve' })).toBeNull()
    expect(drawer).toHaveTextContent('Someone who may approve has to decide')
    unmount()
    enter(`/response?run=${uid(2)}`, 'analyst')
    expect(within(await openRun()).queryByRole('button', { name: 'Undo this run' })).toBeNull()
  })

  it('filters by status and by incident, in the address and at the server', async () => {
    const { lists } = serve({
      runs: [makeRun(1), makeRun(2, { status: 'done' }), makeRun(3, { incident_id: uid(9) })],
    })
    const user = userEvent.setup()
    enter(`/response?incident=${uid(1)}`)
    await screen.findByRole('link', { name: 'RUN-0002' })
    expect(screen.queryByRole('link', { name: 'RUN-0003' })).toBeNull()
    expect(lists.at(-1)!.get('incident_id')).toBe(uid(1))
    await user.selectOptions(screen.getByLabelText('Status'), 'Done')
    await waitFor(() => expect(screen.queryByRole('link', { name: 'RUN-0001' })).toBeNull())
    expect(lists.at(-1)!.get('status')).toBe('done')
    await user.selectOptions(screen.getByLabelText('Status'), 'Rejected')
    expect(await screen.findByText('No runs match')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Show all runs' }))
    expect(await screen.findByRole('link', { name: 'RUN-0003' })).toBeInTheDocument()
  })

  it('works by keyboard: focus goes into the drawer and back to the row', async () => {
    serve({ runs: [makeRun(1)] })
    const user = userEvent.setup()
    enter('/response')
    const link = await screen.findByRole('link', { name: 'RUN-0001' })
    link.focus()
    await user.keyboard('{Enter}')
    await openRun()
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.getByRole('link', { name: 'RUN-0001' })).toHaveFocus())
  })

  it('shows hostile and long text as text', async () => {
    serve({
      runs: [
        makeRun(1, {
          playbook_name: HOSTILE,
          actions: [
            makeAction(1, { status: 'failed', target: LONG, reason: HOSTILE, before: { a: LONG } }),
          ],
        }),
      ],
    })
    enter(`/response?run=${uid(1)}`)
    const drawer = await openRun()
    expect(within(drawer).getByText(HOSTILE, { selector: 'p' })).toHaveClass('wrap-anywhere')
    expect(document.querySelector('img[src="x"]')).toBeNull()
  })

  it('a link to no run says so', async () => {
    serve()
    enter('/response?run=nonsense')
    const drawer = await screen.findByRole('dialog')
    expect(await within(drawer).findByText('Not found')).toBeInTheDocument()
  })
})

describe('playbooks', () => {
  it('always says that only simulated systems are reached, and which mode is on', async () => {
    serve({ playbooks: makePlaybooks({ action_mode: 'dry_run' }) })
    enter('/response?tab=playbooks')
    const about = await screen.findByRole('note')
    expect(about).toHaveTextContent('simulated systems only')
    await waitFor(() => expect(about).toHaveTextContent('Dry runs only'))
    for (const tab of ['Runs', 'Simulated systems']) {
      await userEvent.click(screen.getByRole('tab', { name: tab }))
      expect(screen.getByRole('note')).toHaveTextContent('simulated systems only')
    }
  })

  it('still says so when the playbooks cannot be read, without inventing a mode', async () => {
    serve()
    server.use(http.get(`${API}/playbooks`, () => error(500, 'internal', 'broken')))
    enter('/response')
    const about = await screen.findByRole('note')
    await waitFor(() => expect(about).toHaveTextContent('Which mode is on could not be read'))
    expect(about).toHaveTextContent('simulated systems only')
  })

  it('does not claim that systems are simulated when the server says they are not', async () => {
    serve({ playbooks: makePlaybooks({ simulated: false }) })
    enter('/response')
    await waitFor(() => expect(screen.getByRole('note')).toHaveTextContent('real systems'))
    expect(screen.getByRole('note')).not.toHaveTextContent('simulated systems only')
  })

  it('shows what each does step by step, when, and which steps cannot be undone', async () => {
    serve({ playbooks: makePlaybooks({ items: [makePlaybook(1, { mode: 'auto' })] }) })
    enter('/response?tab=playbooks')
    const card = await screen.findByRole('region', { name: /Playbook 1/ })
    expect(card).toHaveTextContent('High or critical incidents on identity')
    expect(card).toHaveTextContent('automatic')
    const steps = within(within(card).getByRole('list', { name: 'Steps' })).getAllByRole('listitem')
    expect(steps[0]).toHaveTextContent('Cannot be undone')
    expect(steps[0]).toHaveTextContent('${incident.actor}')
    expect(steps[1]).toHaveTextContent('Can be undone')
    expect(steps[1]).toHaveTextContent("Only when ${incident.severity} == 'critical'")
    expect(steps[1]).toHaveTextContent('goes on')
  })

  it('shows a file that could not be read with its problem, and does not offer to run it', async () => {
    serve({
      playbooks: makePlaybooks({
        items: [
          makePlaybook(1),
          makePlaybook(2, { source: 'yours', steps: [], problem: 'Line 7: unknown action' }),
        ],
      }),
    })
    const user = userEvent.setup()
    enter('/response?tab=playbooks')
    const card = await screen.findByRole('region', { name: /Playbook 2/ })
    expect(card).toHaveTextContent('Line 7: unknown action')
    expect(within(card).queryByRole('button')).toBeNull()
    await user.click(screen.getByRole('button', { name: 'Use Playbook 1' }))
    const choice = within(await screen.findByRole('dialog')).getByLabelText('Playbook')
    expect(within(choice).queryByRole('option', { name: /Playbook 2/ })).toBeNull()
    expect(choice).toHaveValue('PB-001')
  })

  it('offers no start to a viewer', async () => {
    serve()
    enter('/response?tab=playbooks', 'viewer')
    await screen.findByRole('region', { name: /Contain a compromised identity/ })
    expect(screen.queryByRole('button', { name: /^(Use|Respond)/ })).not.toBeInTheDocument()
  })
})

describe('starting a run', () => {
  it('from an incident: dry run first, then the plan with its targets', async () => {
    const { calls } = serve()
    const user = userEvent.setup()
    enter(`/response?incident=${uid(1)}&start=yes`)
    const dialog = await screen.findByRole('dialog')
    expect(await within(dialog).findByText(/INC-0001/)).toHaveTextContent('Case 1')
    await user.selectOptions(
      await within(dialog).findByLabelText('Playbook'),
      'Contain a compromised identity',
    )
    expect(within(dialog).getByRole('radio', { name: /Dry run/ })).toBeChecked()
    await user.click(within(dialog).getByRole('button', { name: 'Start the dry run' }))
    const drawer = await openRun()
    expect(calls).toEqual([
      {
        path: '/playbooks/PB-001/run',
        body: { incident_id: uid(1), dry_run: true },
        organization: 'org-a',
      },
    ])
    expect(drawer).toHaveTextContent('Dry run: nothing was changed')
    expect(within(drawer).getAllByText('Would run')).toHaveLength(3)
    expect(drawer).toHaveTextContent('ann@example.test')
    // From the plan to the real thing: asked for on purpose, and it still waits.
    await user.click(within(drawer).getByRole('button', { name: 'Ask for the full run' }))
    expect(await within(drawer).findByText('waiting for approval')).toBeInTheDocument()
    expect(calls.at(-1)!.body).toEqual({ incident_id: uid(1), dry_run: false })
  })

  it('from the page: an incident has to be chosen', async () => {
    const { calls } = serve()
    const user = userEvent.setup()
    enter('/response')
    await user.click(await screen.findByRole('button', { name: 'Respond to an incident' }))
    const dialog = await screen.findByRole('dialog')
    await within(dialog).findByRole('option', { name: /INC-0002/ })
    await user.click(within(dialog).getByRole('button', { name: 'Start the dry run' }))
    expect(within(dialog).getByText('Choose an incident and a playbook.')).toBeInTheDocument()
    expect(calls).toHaveLength(0)
    await user.selectOptions(within(dialog).getByLabelText('Incident'), uid(2))
    await user.selectOptions(within(dialog).getByLabelText('Playbook'), 'PB-001')
    await user.click(within(dialog).getByRole('radio', { name: /Full run/ }))
    expect(dialog).toHaveTextContent('waits until someone approves it')
    await user.click(within(dialog).getByRole('button', { name: 'Ask for the full run' }))
    await waitFor(() =>
      expect(calls.map((c) => c.body)).toEqual([{ incident_id: uid(2), dry_run: false }]),
    )
  })

  it('in dry-run mode no full run is offered, with the reason', async () => {
    serve({
      playbooks: makePlaybooks({ action_mode: 'dry_run' }),
      runs: [makeRun(1, { status: 'done', dry_run: true }), makeRun(2)],
    })
    const user = userEvent.setup()
    enter(`/response?incident=${uid(1)}&start=yes`)
    const dialog = await screen.findByRole('dialog')
    expect(await within(dialog).findByText(/A full run is not offered/)).toHaveTextContent(
      'dry-run mode',
    )
    expect(within(dialog).queryByRole('radio', { name: /Full run/ })).toBeNull()
    await user.keyboard('{Escape}')
    await user.click(await screen.findByRole('link', { name: 'RUN-0001' }))
    let drawer = await openRun()
    expect(within(drawer).queryByRole('button', { name: 'Ask for the full run' })).toBeNull()
    await user.keyboard('{Escape}')
    // One that was waiting when the mode changed can still be turned down.
    await user.click(await screen.findByRole('link', { name: 'RUN-0002' }))
    drawer = await openRun()
    expect(within(drawer).queryByRole('button', { name: 'Approve' })).toBeNull()
    expect(drawer).toHaveTextContent('dry-run mode')
    expect(within(drawer).getByRole('button', { name: 'Reject' })).toBeInTheDocument()
  })

  it('shows a refusal and keeps the choices', async () => {
    serve()
    server.use(
      http.post(`${API}/playbooks/:id/run`, () => error(409, 'conflict', 'The incident is closed')),
    )
    const user = userEvent.setup()
    enter(`/response?incident=${uid(1)}&start=yes&playbook=PB-001`)
    const dialog = await screen.findByRole('dialog')
    await user.click(await within(dialog).findByRole('button', { name: 'Start the dry run' }))
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('The incident is closed')
    expect(within(dialog).getByLabelText('Playbook')).toHaveValue('PB-001')
  })

  it('asks staff for an organization first, and offers to switch to that of the incident', async () => {
    const { calls } = serve()
    const user = userEvent.setup()
    enter(`/response?incident=${uid(1)}&start=yes&playbook=PB-001`, 'admin')
    let dialog = await screen.findByRole('dialog')
    const offer = await within(dialog).findByRole('button', { name: 'Switch to Northwind Traders' })
    expect(dialog).toHaveTextContent('INC-0001')
    expect(dialog).toHaveTextContent('belongs to Northwind Traders')
    expect(within(dialog).queryByRole('button', { name: 'Start the dry run' })).toBeNull()
    await user.click(offer)
    const start = await screen.findByRole('button', { name: 'Start the dry run' })
    dialog = screen.getByRole('dialog')
    expect(within(dialog).getByLabelText('Playbook')).toHaveValue('PB-001')
    await user.click(start)
    await openRun()
    expect(calls.map((c) => c.organization)).toEqual(['org-a'])
  }, 15_000)

  it('without an incident, staff choose an organization at the top before anything starts', async () => {
    serve()
    const user = userEvent.setup()
    enter('/response?tab=playbooks', 'analyst')
    const use = await screen.findByRole('button', { name: /^Use / })
    expect(use).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Respond to an incident' })).toBeDisabled()
    expect(
      screen.getByText('Choose an organization at the top to respond to one of its incidents.'),
    ).toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Organization'), 'org-a')
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Respond to an incident' })).toBeEnabled(),
    )
    expect(screen.queryByText(/^Choose an organization at the top/)).toBeNull()
  })

  it('a dry run seen by staff over all organizations offers the switch, not the full run', async () => {
    serve({ runs: [makeRun(1, { status: 'done', dry_run: true, organization_id: 'org-b' })] })
    const user = userEvent.setup()
    enter(`/response?run=${uid(1)}`, 'admin')
    const drawer = await openRun()
    expect(within(drawer).queryByRole('button', { name: 'Ask for the full run' })).toBeNull()
    await user.click(
      await within(drawer).findByRole('button', { name: 'Switch to Contoso Health' }),
    )
    expect(await screen.findByRole('button', { name: 'Ask for the full run' })).toBeInTheDocument()
  })

  it('approving, rejecting and undoing need no organization to be chosen', async () => {
    const { calls } = serve({ runs: [makeRun(1, { organization_id: 'org-b' })] })
    const user = userEvent.setup()
    enter(`/response?run=${uid(1)}`, 'admin')
    const drawer = await openRun()
    await user.click(await within(drawer).findByRole('button', { name: 'Approve' }))
    await user.click(within(drawer).getByRole('button', { name: 'Approve and start' }))
    await waitFor(() => expect(calls.map((c) => c.organization)).toEqual(['org-b']))
  })

  it('a link that names no incident says so', async () => {
    serve()
    enter(`/response?incident=${uid(77)}&start=yes`)
    expect(
      await within(await screen.findByRole('dialog')).findByText('Not found'),
    ).toBeInTheDocument()
  })
})

describe('simulated systems', () => {
  it('shows the present state and the run that changed it last', async () => {
    const { lists } = serve({
      targets: [
        makeTarget('ann@example.test', { changed_by_run: 'RUN-0004' }),
        makeTarget('fw-1', { kind: 'host', state: { isolated: false } }),
      ],
    })
    const user = userEvent.setup()
    enter('/response?tab=systems')
    const row = await screen.findByRole('row', { name: /ann@example.test/ })
    expect(row).toHaveTextContent('sessions: 3')
    expect(row).toHaveTextContent('RUN-0004')
    expect(screen.getByRole('row', { name: /fw-1/ })).toHaveTextContent('No run yet')
    await user.selectOptions(screen.getByLabelText('Kind'), 'Host')
    await waitFor(() => expect(screen.queryByRole('row', { name: /ann@/ })).toBeNull())
    expect(lists.at(-1)!.get('kind')).toBe('host')
  })
})

describe('simulated systems of several organizations', () => {
  it('names the organization of each while staff look at all of them, and only then', async () => {
    serve({
      targets: [
        makeTarget('ann@example.test'),
        makeTarget('ann@example.test', { organization_id: 'org-b' }),
      ],
    })
    const user = userEvent.setup()
    enter('/response?tab=systems', 'analyst')
    const rows = await screen.findAllByRole('row', { name: /ann@example.test/ })
    expect(rows[0]).toHaveTextContent('Northwind Traders')
    expect(rows[1]).toHaveTextContent('Contoso Health')
    expect(screen.queryByText(/listed together/)).toBeNull()
    await user.selectOptions(screen.getByLabelText('Organization'), 'org-a')
    await waitFor(() =>
      expect(screen.queryByRole('columnheader', { name: 'Organization' })).toBeNull(),
    )
    expect(await screen.findByRole('table', { name: 'Simulated systems' })).toBeInTheDocument()
  })
})

describe('every tab', () => {
  it.each([
    ['runs', '/runs', 'No runs yet'],
    ['playbooks', '/playbooks', 'No playbooks yet'],
    ['systems', '/simulated-targets', 'No simulated systems yet'],
  ])(
    '%s: loading, empty, refused, and a failure that can be tried again',
    async (tab, path, none) => {
      serve({ playbooks: makePlaybooks({ items: [] }) })
      const first = enter(`/response?tab=${tab}`)
      expect(await screen.findByRole('status', { name: /^Loading/ })).toBeInTheDocument()
      expect(await screen.findByText(none)).toBeInTheDocument()
      first.unmount()

      let answer = () => error(500, 'internal', 'Something broke')
      server.use(http.get(`${API}${path}`, () => answer()))
      enter(`/response?tab=${tab}`)
      const retry = await screen.findByRole('button', { name: 'Try again' })
      answer = () => error(403, 'forbidden', 'Not allowed for your role')
      await userEvent.click(retry)
      expect(await screen.findByText('You do not have access to this')).toBeInTheDocument()
      expect(screen.queryByRole('button', { name: 'Try again' })).toBeNull()
    },
  )

  describe('accessibility', () => {
    afterEach(() => {
      delete document.documentElement.dataset.theme
    })
    it.each(['light', 'dark'])(
      'has no axe violations in the %s theme',
      async (theme) => {
        document.documentElement.dataset.theme = theme
        const statuses: RunStatus[] = ['running', 'blocked', 'failed', 'rejected', 'rolled_back']
        serve({
          runs: [
            makeRun(1),
            makeRun(2, { status: 'done', actions: finished(), can_roll_back: true }),
            ...statuses.map((status, i) => makeRun(i + 3, { status, blocked_reasons: ['Why'] })),
          ],
          targets: [makeTarget('ann@example.test')],
        })
        const user = userEvent.setup()
        const { container } = enter('/response')
        await screen.findByRole('link', { name: 'RUN-0001' })
        expect(await axe(container)).toHaveNoViolations()
        await user.click(screen.getByRole('link', { name: 'RUN-0002' }))
        const drawer = await openRun()
        await user.click(within(drawer).getByRole('button', { name: 'Undo this run' }))
        expect(await axe(drawer)).toHaveNoViolations()
        await user.keyboard('{Escape}')
        await user.click(await screen.findByRole('tab', { name: 'Playbooks' }))
        await screen.findByRole('region', { name: /Contain/ })
        expect(await axe(container)).toHaveNoViolations()
        await user.click(screen.getByRole('tab', { name: 'Simulated systems' }))
        await screen.findByRole('row', { name: /ann@/ })
        expect(await axe(container)).toHaveNoViolations()
        await user.click(screen.getByRole('button', { name: 'Respond to an incident' }))
        const dialog = await screen.findByRole('dialog')
        await within(dialog).findByLabelText('Playbook')
        expect(await axe(dialog)).toHaveNoViolations()
      },
      20_000,
    )
  })
})

describe('words', () => {
  it('writes a state so that it can be read', () => {
    expect(valueText(true)).toBe('yes')
    expect(valueText(false)).toBe('no')
    expect(valueText(null)).toBe('nothing')
    expect(valueText([])).toBe('none')
    expect(valueText(['a', 'b'])).toBe('a, b')
    expect(valueText({ a: 1 })).toBe('{"a":1}')
    expect(valueText(0)).toBe('0')
  })
  it('compares before with after, also when a part is new or gone', () => {
    expect(stateRows({ a: 1, b: [1] }, { b: [1], c: 2 })).toEqual([
      { name: 'a', before: '1', after: '—', changed: true },
      { name: 'b', before: '1', after: '1', changed: false },
      { name: 'c', before: '—', after: '2', changed: true },
    ])
    expect(stateRows(null, null)).toEqual([])
  })
})
