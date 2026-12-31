import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type { AlertPatch, DetectionRun, StoredAlert } from '@/api/incidents'
import { makeUser } from '@/test/fixtures'
import { makeAlert, makeDetail, makeMetrics, makePage, uid } from '@/test/incidents'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'
import { evidenceRows, timelineTarget } from './alerts/text'

const serve = (start: StoredAlert[]) => {
  const items = [...start]
  const lists: URLSearchParams[] = []
  const changes: { path: string; body: unknown; organization: string | null }[] = []
  const note = async (request: Request) => {
    const body: unknown = await request.json()
    changes.push({
      path: new URL(request.url).pathname.replace(API, ''),
      body,
      organization: request.headers.get('X-Organization'),
    })
    return body
  }
  server.use(
    http.get(`${API}/alerts`, ({ request }) => {
      const params = new URL(request.url).searchParams
      lists.push(params)
      const shown = items.filter((a) => !params.get('status') || a.status === params.get('status'))
      return HttpResponse.json(makePage(shown, params))
    }),
    http.get(`${API}/alerts/:id`, ({ params }) => {
      const found = items.find((a) => a.id === params.id)
      return found ? HttpResponse.json(found) : error(404, 'not_found', 'No such alert')
    }),
    http.patch(`${API}/alerts/:id`, async ({ request, params }) => {
      const patch = (await note(request)) as AlertPatch
      const at = items.findIndex((a) => a.id === params.id)
      items[at] = { ...items[at]!, status: patch.status, status_reason: patch.reason ?? null }
      return HttpResponse.json(items[at])
    }),
    http.post(`${API}/incidents`, async ({ request }) => {
      await note(request)
      return HttpResponse.json(makeDetail(7), { status: 201 })
    }),
    http.get(`${API}/incidents`, () =>
      HttpResponse.json({
        items: [makeDetail(7)],
        total: 1,
        page: 1,
        page_size: 25,
        by_status: {},
        by_severity: {},
      }),
    ),
    http.get(`${API}/incidents/metrics`, () => HttpResponse.json(makeMetrics())),
    http.get(`${API}/incidents/:id/assignees`, () => HttpResponse.json([])),
    http.get(`${API}/incidents/:id`, () => HttpResponse.json(makeDetail(7))),
    ...overviewHandlers(),
  )
  return { lists, changes }
}

const drawerOf = async () => {
  const drawer = await screen.findByRole('dialog')
  await within(drawer).findByRole('region', { name: 'Priority' })
  return drawer
}

describe('UI-07 alerts', () => {
  it('names the tactic next to the technique, when it is known', async () => {
    signedInAs(makeUser('analyst'))
    serve([makeAlert(1, { tactic: 'credential-access' }), makeAlert(2)])
    const { unmount } = renderApp(`/alerts?alert=${uid(1)}`)
    expect(await drawerOf()).toHaveTextContent('Tacticcredential access')
    unmount()
    renderApp(`/alerts?alert=${uid(2)}`)
    expect(await drawerOf()).not.toHaveTextContent('Tactic')
  })

  it('UI-07-T01 an alert that is acknowledged stays so after a reload', async () => {
    signedInAs(makeUser('analyst'))
    const { changes } = serve([makeAlert(1)])
    const first = renderApp('/alerts')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('link', { name: 'Rule 1' }))
    await user.click(within(await drawerOf()).getByRole('button', { name: 'Acknowledge' }))
    expect(await within(screen.getByRole('dialog')).findByText('acknowledged')).toBeInTheDocument()
    expect(changes).toEqual([
      { path: `/alerts/${uid(1)}`, body: { status: 'acknowledged' }, organization: 'org-a' },
    ])
    // It is no longer waiting, so the list lets go of it.
    expect(await screen.findByText('No open alerts')).toBeInTheDocument()
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.getByRole('region', { name: 'Alert list' })).toHaveFocus())
    first.unmount()

    signedInAs(makeUser('analyst'))
    renderApp(`/alerts?alert=${uid(1)}`)
    const drawer = await drawerOf()
    expect(within(drawer).getByText('acknowledged')).toBeInTheDocument()
    expect(within(drawer).queryByRole('button', { name: 'Acknowledge' })).not.toBeInTheDocument()
  })

  it('dismissing needs a reason, and a dismissed alert can be reopened', async () => {
    signedInAs(makeUser('enterprise'))
    const { changes } = serve([makeAlert(1)])
    renderApp(`/alerts?alert=${uid(1)}`)
    const user = userEvent.setup()
    const drawer = await drawerOf()
    await user.click(within(drawer).getByRole('button', { name: 'Dismiss' }))
    await user.click(within(drawer).getByRole('button', { name: 'Dismiss alert' }))
    expect(within(drawer).getByRole('alert')).toHaveTextContent('Give a reason')
    expect(changes).toHaveLength(0)
    await user.type(within(drawer).getByLabelText('Why is it dismissed?'), 'Planned change')
    await user.click(within(drawer).getByRole('button', { name: 'Dismiss alert' }))
    expect(await within(drawer).findByText('Planned change')).toBeInTheDocument()
    await user.click(await within(drawer).findByRole('button', { name: 'Reopen' }))
    expect(await within(drawer).findByRole('button', { name: 'Acknowledge' })).toBeInTheDocument()
    expect(changes.map((c) => c.body)).toEqual([
      { status: 'dismissed', reason: 'Planned change' },
      { status: 'open' },
    ])
  })

  it('explains its priority and evidence and links to the timeline and the incident', async () => {
    signedInAs(makeUser('viewer'))
    serve([
      makeAlert(1, {
        identity_id: uid(50),
        incident_id: uid(7),
        incident_reference: 'INC-0007',
        occurrences: 4,
      }),
    ])
    const { container } = renderApp('/alerts')
    const table = await screen.findByRole('table', { name: 'Alerts' })
    expect(within(table).getByRole('link', { name: 'INC-0007' })).toBeInTheDocument()
    expect(within(table).getByText(/seen 4 times/)).toBeInTheDocument()
    expect(await within(table).findByText('Northwind Traders')).toBeInTheDocument()
    expect(await axe(container)).toHaveNoViolations()

    await userEvent.setup().click(within(table).getByRole('link', { name: 'Rule 1' }))
    const drawer = await drawerOf()
    const reasons = within(drawer).getByRole('list', { name: 'Why this priority' })
    expect(reasons).toHaveTextContent('The identity is privileged+20 points')
    expect(within(drawer).getByText('threshold').nextSibling).toHaveTextContent('3')
    expect(within(drawer).queryByText('distinct')).not.toBeInTheDocument()
    expect(within(drawer).getByRole('link', { name: 'Part of incident INC-0007' })).toHaveAttribute(
      'href',
      `/incidents?incident=${uid(7)}`,
    )
    const timeline = new URL(
      within(drawer)
        .getByRole('link', { name: /timeline/ })
        .getAttribute('href')!,
      'http://x',
    )
    expect(Object.fromEntries(timeline.searchParams)).toEqual({
      entity: uid(50),
      type: 'identity',
      from: '2026-11-10T09:00:00.000Z',
      to: '2026-11-10T12:00:00.000Z',
      event: uid(900),
      org: 'org-a',
    })
    expect(within(drawer).queryByRole('region', { name: 'Actions' })).not.toBeInTheDocument()
    expect(await axe(drawer)).toHaveNoViolations()
  })

  it('a rule about everyone at once has no timeline to link to', async () => {
    signedInAs(makeUser('viewer'))
    serve([makeAlert(1, { entity: '*' })])
    renderApp(`/alerts?alert=${uid(1)}`)
    const drawer = await drawerOf()
    expect(within(drawer).getByText('Everyone together')).toBeInTheDocument()
    expect(within(drawer).queryByRole('link', { name: /timeline/ })).not.toBeInTheDocument()
  })

  it('opens an incident from several alerts of one organization', async () => {
    signedInAs(makeUser('analyst'))
    const { changes } = serve([
      makeAlert(1),
      makeAlert(2),
      makeAlert(3, { organization_id: 'org-b' }),
      makeAlert(4, { incident_id: uid(7), incident_reference: 'INC-0007' }),
    ])
    renderApp('/alerts')
    const user = userEvent.setup()
    const box = (n: number) => screen.getByRole('checkbox', { name: new RegExp(`Rule ${n},`) })
    await screen.findByRole('table', { name: 'Alerts' })
    // One of an incident can be ticked, to be acknowledged, but opens no second incident.
    await user.click(box(4))
    expect(screen.getByText(/part of an incident already/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Open an incident from 1 alert' })).toBeDisabled()
    await user.click(box(4))
    await user.click(box(1))
    await user.click(box(3))
    expect(screen.getByText(/belong to different organizations/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Open an incident from 2 alerts' })).toBeDisabled()
    await user.click(box(3))
    await user.click(box(2))
    await user.type(screen.getByLabelText('Title (optional)'), 'Policy change')
    await user.click(screen.getByRole('button', { name: 'Open an incident from 2 alerts' }))
    expect(await screen.findByRole('dialog', { name: 'Case 7' })).toBeInTheDocument()
    expect(changes).toEqual([
      {
        path: '/incidents',
        body: { alert_ids: [uid(1), uid(2)], title: 'Policy change' },
        organization: 'org-a',
      },
    ])
  })

  it('opens an incident from one alert, and shows the message of a 409', async () => {
    signedInAs(makeUser('enterprise'))
    serve([makeAlert(1)])
    server.use(
      http.post(
        `${API}/incidents`,
        () => error(409, 'conflict', 'This alert is already in INC-0003'),
        { once: true },
      ),
    )
    renderApp(`/alerts?alert=${uid(1)}`)
    const user = userEvent.setup()
    const drawer = await drawerOf()
    await user.click(within(drawer).getByRole('button', { name: 'Open an incident' }))
    expect(await within(drawer).findByRole('alert')).toHaveTextContent('already in INC-0003')
    const again = within(drawer).getByRole('button', { name: 'Open an incident' })
    await waitFor(() => expect(again).toBeEnabled())
    await user.click(again)
    expect(await screen.findByRole('dialog', { name: 'Case 7' })).toBeInTheDocument()
  })

  it('runs detection and says in plain words what it found', async () => {
    signedInAs(makeUser('analyst'))
    const { lists } = serve([makeAlert(1)])
    const result: DetectionRun = {
      since: '2026-11-03T00:00:00Z',
      until: '2026-11-10T00:00:00Z',
      scanned_events: 1240,
      truncated: true,
      new_alerts: 2,
      updated_alerts: 1,
      new_incidents: 1,
      updated_incidents: 0,
    }
    let answer: () => Response = () => HttpResponse.json(result)
    server.use(http.post(`${API}/alerts/detect`, () => answer()))
    renderApp('/alerts')
    const user = userEvent.setup()
    await screen.findByRole('table', { name: 'Alerts' })
    const before = lists.length
    const run = screen.getByRole('button', { name: 'Run detection now' })
    await user.click(run)
    const said = await screen.findByText(/Looked at/)
    expect(said).toHaveTextContent('1,240 events')
    expect(said).toHaveTextContent('2 new alerts, 1 updated; 1 new incident, 0 updated.')
    expect(said).toHaveTextContent('the oldest were left out')
    expect(lists.length).toBeGreaterThan(before)

    answer = () =>
      HttpResponse.json({
        ...result,
        truncated: false,
        new_alerts: 0,
        updated_alerts: 0,
        new_incidents: 0,
      })
    await user.click(await screen.findByRole('button', { name: 'Run detection now' }))
    expect(await screen.findByText(/Nothing new was found/)).toBeInTheDocument()

    answer = () => error(409, 'conflict', 'Detection is already running')
    await user.click(await screen.findByRole('button', { name: 'Run detection now' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('already running')
    expect(screen.queryByText(/Looked at/)).not.toBeInTheDocument()
  })

  it('sends the filters of a link, and offers nothing a reader may not do', async () => {
    signedInAs(makeUser('auditor'))
    const { lists } = serve([makeAlert(1, { status: 'dismissed' })])
    renderApp('/alerts?status=dismissed&severity=high&entity=ann&rule=DR-009&sort=newest')
    await screen.findByRole('table', { name: 'Alerts' })
    expect(Object.fromEntries(lists.at(-1)!)).toEqual({
      page: '1',
      page_size: '25',
      status: 'dismissed',
      severity: 'high',
      entity: 'ann',
      rule_id: 'DR-009',
      sort: 'newest',
    })
    expect(screen.queryByRole('checkbox')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Run detection now' })).not.toBeInTheDocument()
  })

  it('has loading, failed and refused states', async () => {
    signedInAs(makeUser('viewer'))
    serve([])
    server.use(http.get(`${API}/alerts`, () => error(500, 'internal_error', 'It broke')))
    const first = renderApp('/alerts')
    expect(await screen.findByRole('status', { name: 'Loading alerts' })).toBeInTheDocument()
    expect(await screen.findByText('It broke')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument()
    first.unmount()

    signedInAs(makeUser('customer'))
    renderApp('/alerts')
    expect(await screen.findByRole('heading', { name: /do not have access/i })).toBeInTheDocument()
  })

  it('an alert about a session links to the login, device or address behind it', async () => {
    const target = (evidence: Record<string, unknown>, extra: Partial<StoredAlert> = {}) =>
      timelineTarget(makeAlert(1, { rule_id: 'DR-003', entity: 'sess-1', evidence, ...extra }))
    const lists = { devices: ['ws-1'], addresses: ['203.0.113.7', '198.51.100.4'] }
    expect(target({ who: 'ann', ...lists })).toEqual({ entity: 'ann' })
    // Several people used it, so the server names nobody: the session is all there is.
    expect(target({ who: 'sess-1', ...lists })).toEqual({ entity: 'ws-1', type: 'device' })
    expect(target({ who: 'sess-1', addresses: lists.addresses })).toEqual({
      entity: '203.0.113.7',
      type: 'ip',
    })
    expect(target({ who: 'sess-1' })).toEqual({ entity: 'sess-1' })
    expect(target({ who: 7, devices: 'ws-1', addresses: [null] })).toEqual({ entity: 'sess-1' })
    expect(target(lists, { identity_id: uid(50) })).toEqual({ entity: uid(50), type: 'identity' })
    // A login of another rule stays itself, whatever its evidence lists.
    expect(target(lists, { rule_id: 'DR-009', entity: 'bob' })).toEqual({ entity: 'bob' })
    expect(target(lists, { entity: '*' })).toBeNull()

    signedInAs(makeUser('viewer'))
    serve([
      makeAlert(1, { rule_id: 'DR-003', entity: 'sess-1', evidence: { who: 'sess-1', ...lists } }),
    ])
    renderApp(`/alerts?alert=${uid(1)}`)
    const link = within(await drawerOf()).getByRole('link', { name: /timeline of ws-1/ })
    expect(link.getAttribute('href')).toMatch(/entity=ws-1&type=device/)
  })

  it('goes to the last page there is when its only alert is dealt with', async () => {
    signedInAs(makeUser('enterprise'))
    const { lists } = serve(Array.from({ length: 26 }, (_, n) => makeAlert(n + 1)))
    renderApp('/alerts?page=2')
    const user = userEvent.setup()
    expect(await screen.findByText('26–26 of 26')).toBeInTheDocument()
    await user.click(screen.getByRole('link', { name: 'Rule 26' }))
    await user.click(within(await drawerOf()).getByRole('button', { name: 'Acknowledge' }))
    expect(await screen.findByText('1–25 of 25')).toBeInTheDocument()
    expect(screen.queryByText('No open alerts')).not.toBeInTheDocument()
    expect(lists.at(-1)!.get('page')).toBe('1')
    expect(screen.getByRole('dialog')).toBeInTheDocument() // the drawer stays open
  })

  it('a dismissed alert cannot open an incident until it is reopened', async () => {
    signedInAs(makeUser('enterprise'))
    serve([makeAlert(1, { status: 'dismissed', status_reason: 'Planned' }), makeAlert(2)])
    const { container } = renderApp('/alerts?status=all')
    const user = userEvent.setup()
    const box = await screen.findByRole('checkbox', { name: /Rule 1,/ })
    expect(box).toBeDisabled()
    expect(box).toHaveAccessibleDescription(/reopen it first/)
    expect(await axe(container)).toHaveNoViolations()

    await user.click(screen.getByRole('link', { name: 'Rule 1' }))
    let drawer = await drawerOf()
    const open = within(drawer).getByRole('button', { name: 'Open an incident' })
    expect(open).toBeDisabled()
    expect(open).toHaveAccessibleDescription(/reopen it first/)
    await user.click(within(drawer).getByRole('button', { name: 'Reopen' }))
    await waitFor(() =>
      expect(within(drawer).getByRole('button', { name: 'Open an incident' })).toBeEnabled(),
    )
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())

    // One that was ticked and is then dismissed is no longer part of the choice.
    await user.click(screen.getByRole('checkbox', { name: /Rule 1,/ }))
    await user.click(screen.getByRole('checkbox', { name: /Rule 2,/ }))
    await user.click(screen.getByRole('link', { name: 'Rule 2' }))
    drawer = await drawerOf()
    await user.click(within(drawer).getByRole('button', { name: 'Dismiss' }))
    await user.type(within(drawer).getByLabelText('Why is it dismissed?'), 'Planned')
    await user.click(within(drawer).getByRole('button', { name: 'Dismiss alert' }))
    await within(drawer).findByRole('button', { name: 'Reopen' })
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.getByText('1 alert selected')).toBeInTheDocument())
  })

  it('an alert that says it relates to an earlier incident reads well', async () => {
    signedInAs(makeUser('viewer'))
    serve([
      makeAlert(1, {
        message: 'ann: 3 failed logins in 2 minutes. Relates to INC-0003, which is closed.',
        evidence: { who: 'ann', related_incident: 'INC-0003' },
      }),
    ])
    renderApp(`/alerts?alert=${uid(1)}`)
    const drawer = await drawerOf()
    expect(within(drawer).getByText(/Relates to INC-0003, which is closed\.$/)).toBeInTheDocument()
    expect(within(drawer).getByText('related incident').nextSibling).toHaveTextContent('INC-0003')
  })

  it('keeps the focus on the list when a button removes itself', async () => {
    signedInAs(makeUser('enterprise'))
    serve([makeAlert(1)])
    renderApp('/alerts')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('checkbox', { name: /Rule 1,/ }))
    await user.click(screen.getByRole('button', { name: 'Clear the selection' }))
    expect(screen.getByRole('region', { name: 'Alert list' })).toHaveFocus()
    await user.selectOptions(screen.getByLabelText('Status'), 'Dismissed')
    await user.click(await screen.findByRole('button', { name: 'Clear the filters' }))
    expect(screen.getByRole('region', { name: 'Alert list' })).toHaveFocus()
  })

  it('evidence of any shape becomes text', () => {
    expect(
      evidenceRows({ usual_rate: 1.5, none: null, places: ['Oslo', 'Lima'], more: { a: '<b>' } }),
    ).toEqual([
      ['usual rate', '1.5'],
      ['places', 'Oslo, Lima'],
      ['more', '{\n "a": "<b>"\n}'],
    ])
  })
})
