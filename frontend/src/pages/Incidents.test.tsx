import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type { IncidentDetail, IncidentMetrics, IncidentPatch } from '@/api/incidents'
import { makeUser } from '@/test/fixtures'
import {
  makeAlert,
  makeDetail,
  makeEvent,
  makeMetrics,
  makePage,
  makeTimeline,
  uid,
} from '@/test/incidents'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'
import { bonusLevels, durationText, moveText } from './incidents/text'

/** A small backend that remembers changes, so "after a reload" means something. */
const serve = (start: IncidentDetail[], metrics: Partial<IncidentMetrics> = {}) => {
  const items = [...start]
  const lists: URLSearchParams[] = []
  const changes: { method: string; path: string; body: unknown; organization: string | null }[] = []
  const find = (id: unknown) => items.findIndex((i) => i.id === id)
  const note = async (request: Request) => {
    const body = await request.json()
    changes.push({
      method: request.method,
      path: new URL(request.url).pathname.replace(API, ''),
      body,
      organization: request.headers.get('X-Organization'),
    })
    return body
  }
  server.use(
    http.get(`${API}/incidents`, ({ request }) => {
      const params = new URL(request.url).searchParams
      lists.push(params)
      const shown = items.filter(
        (i) =>
          (params.get('active') !== 'true' || i.status !== 'closed') &&
          (!params.get('status') || i.status === params.get('status')) &&
          (!params.get('severity') || i.severity === params.get('severity')),
      )
      return HttpResponse.json(makePage(shown, params))
    }),
    http.get(`${API}/incidents/metrics`, () => HttpResponse.json(makeMetrics(metrics))),
    http.get(`${API}/incidents/:id`, ({ params }) => {
      const found = items[find(params.id)]
      return found ? HttpResponse.json(found) : error(404, 'not_found', 'No such incident')
    }),
    http.get(`${API}/incidents/:id/assignees`, () =>
      HttpResponse.json([
        { id: 'user-analyst', email: 'analyst@demo.test' },
        { id: 'user-2', email: 'second@demo.test' },
      ]),
    ),
    http.patch(`${API}/incidents/:id`, async ({ request, params }) => {
      const patch = (await note(request)) as IncidentPatch
      const at = find(params.id)
      const next = { ...items[at]! }
      if (patch.status) next.status = patch.status
      if (patch.resolution) next.resolution = patch.resolution
      if (patch.title) next.title = patch.title
      if (patch.assignee_id !== undefined) {
        next.assignee_id = patch.assignee_id || null
        next.assignee_email = patch.assignee_id ? 'analyst@demo.test' : null
      }
      items[at] = next
      return HttpResponse.json(next)
    }),
    http.post(`${API}/incidents/:id/notes`, async ({ request, params }) => {
      const { text } = (await note(request)) as { text: string }
      const at = find(params.id)
      const activity = [
        ...items[at]!.activity,
        {
          id: uid(777),
          at: '2026-11-10T12:00:00Z',
          kind: 'note' as const,
          text,
          author_email: 'analyst@demo.test',
        },
      ]
      items[at] = { ...items[at]!, activity }
      return HttpResponse.json(items[at], { status: 201 })
    }),
    http.post(`${API}/incidents/:id/evidence`, async ({ request, params }) => {
      const sent = (await note(request)) as { event_ids: string[]; note?: string }
      const at = find(params.id)
      const kept = sent.event_ids.map((event_id) => ({
        ...makeDetail(1).evidence[0]!,
        id: uid(888),
        event_id,
        note: sent.note ?? null,
      }))
      items[at] = { ...items[at]!, evidence: [...items[at]!.evidence, ...kept] }
      return HttpResponse.json(items[at], { status: 201 })
    }),
    ...overviewHandlers(),
  )
  return { lists, changes }
}

const openDrawer = async () => {
  const drawer = await screen.findByRole('dialog')
  await within(drawer).findByRole('tablist')
  return drawer
}

describe('UI-07 incidents', () => {
  it('UI-07-T02 a multi-surface incident shows its surface chips and why it was raised', async () => {
    signedInAs(makeUser('analyst'))
    serve([makeDetail(1)])
    const { container } = renderApp('/incidents')
    const table = await screen.findByRole('table', { name: 'Incidents' })
    expect(
      within(within(table).getByRole('list', { name: 'Surfaces' }))
        .getAllByRole('listitem')
        .map((li) => li.textContent),
    ).toEqual(['identity', 'cloud', 'SaaS'])
    expect(await axe(container)).toHaveNoViolations()

    await userEvent.setup().click(within(table).getByRole('link', { name: 'Case 1' }))
    const drawer = await openDrawer()
    const chips = within(drawer).getAllByRole('list', { name: 'Surfaces' })[0]!
    expect(within(chips).getAllByRole('listitem')).toHaveLength(3)
    expect(drawer).toHaveTextContent('Base high, +1 level for 3 surfaces')
    expect(drawer).toHaveTextContent('Ann signed in from a new place')
    expect(await axe(drawer)).toHaveNoViolations()
  })

  it('numbers that are not known say so and are never zero', async () => {
    signedInAs(makeUser('viewer'))
    serve([makeDetail(1)], { mttd_minutes: null, mttr_minutes: null, unassigned: 0 })
    renderApp('/incidents')
    const numbers = await screen.findByRole('region', { name: 'Incident numbers' })
    const tile = async (label: string) =>
      (await within(numbers).findByText(label)).closest('div') as HTMLElement
    expect(await tile('Time to detect')).toHaveTextContent('No data yet')
    expect(await tile('Time to contain')).toHaveTextContent('No data yet')
    expect(await tile('Unassigned')).toHaveTextContent('0')
  })

  it('keeps every filter in the address and asks the server for it', async () => {
    signedInAs(makeUser('analyst'))
    const { lists } = serve([makeDetail(1)])
    renderApp('/incidents')
    const user = userEvent.setup()
    await screen.findByRole('table', { name: 'Incidents' })
    expect(Object.fromEntries(lists.at(-1)!)).toEqual({
      page: '1',
      page_size: '25',
      active: 'true',
      sort: 'priority',
    })
    await user.selectOptions(screen.getByLabelText('Assigned to'), 'Me')
    await user.selectOptions(screen.getByLabelText('Severity'), 'Critical')
    await user.selectOptions(screen.getByLabelText('Status'), 'Investigating')
    await user.type(screen.getByLabelText('Search'), 'ann')
    await waitFor(() =>
      expect(Object.fromEntries(lists.at(-1)!)).toMatchObject({
        assignee: 'user-analyst',
        severity: 'critical',
        status: 'investigating',
        q: 'ann',
      }),
    )
    expect(lists.at(-1)!.has('active')).toBe(false)
    expect(await screen.findByText('No incidents match')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Clear the filters' }))
    expect(await screen.findByRole('link', { name: 'Case 1' })).toBeInTheDocument()
    expect(screen.getByLabelText('Search')).toHaveValue('')
  })

  it('reads the filters from a link', async () => {
    signedInAs(makeUser('viewer'))
    const { lists } = serve([makeDetail(1)])
    renderApp('/incidents?status=all&assignee=none&q=ann&severity=bogus')
    await screen.findByRole('table', { name: 'Incidents' })
    expect(screen.getByLabelText('Search')).toHaveValue('ann')
    expect(Object.fromEntries(lists.at(-1)!)).toMatchObject({ assignee: 'none', q: 'ann' })
    for (const name of ['status', 'active', 'severity']) expect(lists.at(-1)!.has(name)).toBe(false)
  })

  it('moves, assigns and annotates, and the change is there after a reload', async () => {
    signedInAs(makeUser('analyst')) // staff looking at every organization
    const { changes } = serve([makeDetail(1)])
    const first = renderApp(`/incidents?incident=${uid(1)}`)
    const user = userEvent.setup()
    let drawer = await openDrawer()
    expect(await within(drawer).findByText(/INC-0001 · Northwind Traders/)).toBeInTheDocument()
    await user.click(within(drawer).getByRole('button', { name: 'Start investigating' }))
    const assign = await within(drawer).findByRole('button', { name: 'Assign to me' })
    await waitFor(() => expect(assign).toBeEnabled())
    await user.click(assign)
    await waitFor(() =>
      expect(within(drawer).queryByRole('button', { name: 'Assign to me' })).toBeNull(),
    )
    await user.click(within(drawer).getByRole('tab', { name: /Activity/ }))
    await user.type(within(drawer).getByLabelText('Add a note'), 'Called Ann.')
    await user.click(within(drawer).getByRole('button', { name: 'Add note' }))
    expect(
      await within(within(drawer).getByRole('list', { name: 'Activity' })).findByText(
        'Called Ann.',
      ),
    ).toBeInTheDocument()
    await waitFor(() => expect(within(drawer).getByLabelText('Add a note')).toHaveValue(''))
    const seen = makeDetail(1).updated_at
    expect(changes).toEqual([
      {
        method: 'PATCH',
        path: `/incidents/${uid(1)}`,
        body: { status: 'investigating', seen_updated_at: seen },
        organization: 'org-a',
      },
      {
        method: 'PATCH',
        path: `/incidents/${uid(1)}`,
        body: { assignee_id: 'user-analyst', seen_updated_at: seen },
        organization: 'org-a',
      },
      {
        method: 'POST',
        path: `/incidents/${uid(1)}/notes`,
        body: { text: 'Called Ann.' },
        organization: 'org-a',
      },
    ])
    first.unmount()

    signedInAs(makeUser('analyst'))
    renderApp(`/incidents?incident=${uid(1)}`)
    drawer = await openDrawer()
    expect(within(drawer).getByRole('heading', { name: 'Status' }).parentElement).toHaveTextContent(
      'investigating',
    )
    expect(within(drawer).getByRole('tab', { name: /Activity/ })).toHaveTextContent('2')
  })

  it('closing needs a resolution', async () => {
    signedInAs(makeUser('enterprise'))
    const { changes } = serve([makeDetail(1)])
    renderApp(`/incidents?incident=${uid(1)}`)
    const user = userEvent.setup()
    const drawer = await openDrawer()
    await user.click(within(drawer).getByRole('button', { name: 'Close incident' }))
    const box = within(drawer).getByLabelText('How was it resolved?')
    expect(box).toHaveFocus()
    await user.type(box, '   ')
    await user.click(within(drawer).getByRole('button', { name: 'Close incident' }))
    expect(within(drawer).getByRole('alert')).toHaveTextContent('Say how it was resolved')
    expect(box).toHaveFocus()
    expect(await axe(drawer)).toHaveNoViolations()
    expect(changes).toHaveLength(0)
    await user.type(box, 'Key rotated')
    await user.click(within(drawer).getByRole('button', { name: 'Close incident' }))
    expect(await within(drawer).findByRole('heading', { name: 'Resolution' })).toBeInTheDocument()
    expect(changes[0]!.body).toEqual({
      status: 'closed',
      resolution: 'Key rotated',
      seen_updated_at: makeDetail(1).updated_at,
    })
    // It has left the list of work, and the numbers were asked for again.
    expect(await screen.findByText('No incidents to work on')).toBeInTheDocument()
  })

  it('shows the message of a 409 and refreshes what was out of date', async () => {
    signedInAs(makeUser('enterprise'))
    serve([makeDetail(1)])
    let moved = false
    server.use(
      http.patch(`${API}/incidents/:id`, () => {
        moved = true
        return error(409, 'conflict', 'This incident is already contained')
      }),
      http.get(`${API}/incidents/:id`, ({ params }) =>
        params.id === 'metrics'
          ? undefined
          : HttpResponse.json(
              makeDetail(1, moved ? { status: 'contained', next_statuses: ['closed'] } : {}),
            ),
      ),
    )
    renderApp(`/incidents?incident=${uid(1)}`)
    const drawer = await openDrawer()
    await userEvent
      .setup()
      .click(within(drawer).getByRole('button', { name: 'Start investigating' }))
    expect(await within(drawer).findByRole('alert')).toHaveTextContent('already contained')
    await waitFor(() =>
      expect(
        within(drawer).getByRole('heading', { name: 'Status' }).parentElement,
      ).toHaveTextContent('contained'),
    )
  })

  it('evidence and entities link to the timeline at the right time and organization', async () => {
    signedInAs(makeUser('viewer'))
    serve([makeDetail(1)])
    renderApp(`/incidents?incident=${uid(1)}`)
    const user = userEvent.setup()
    const drawer = await openDrawer()
    const target = (name: RegExp) =>
      Object.fromEntries(
        new URL(within(drawer).getByRole('link', { name }).getAttribute('href')!, 'http://x')
          .searchParams,
      )
    expect(target(/^Timeline of ann/)).toEqual({
      entity: 'ann@example.test',
      from: '2026-11-10T09:00:00.000Z',
      to: '2026-11-10T12:00:00.000Z',
      org: 'org-a',
      incident: uid(1),
    })
    await user.click(within(drawer).getByRole('tab', { name: /Evidence/ }))
    // Somebody who speaks to the page says what they see, so the name begins with it.
    expect(within(drawer).getByRole('link', { name: /in the timeline/ })).toHaveAccessibleName(
      /^See it in the timeline: .+ by ann@example\.test$/,
    )
    expect(target(/^See it in the timeline/)).toEqual({
      entity: 'ann@example.test',
      from: '2026-11-10T09:00:00.000Z',
      to: '2026-11-10T11:00:00.000Z',
      event: uid(900),
      org: 'org-a',
      incident: uid(1),
    })
    await user.click(within(drawer).getByRole('tab', { name: /Alerts/ }))
    expect(within(drawer).getByRole('link', { name: 'Rule 101' })).toHaveAttribute(
      'href',
      `/alerts?alert=${uid(101)}`,
    )
  })

  it('says that contained incidents count as open', async () => {
    signedInAs(makeUser('viewer'))
    serve([makeDetail(1)])
    renderApp('/incidents')
    const numbers = await screen.findByRole('region', { name: 'Incident numbers' })
    expect(await within(numbers).findByText(/Not closed yet, contained ones too/)).toBeVisible()
  })

  it('does not claim that a time written in UTC is local', async () => {
    signedInAs(makeUser('viewer'))
    serve([makeDetail(1, { summary: '4 alerts on ann, 10 Nov 09:00 UTC.' })])
    renderApp(`/incidents?incident=${uid(1)}`)
    const drawer = await openDrawer()
    expect(within(drawer).getByText(/Times are in your time zone/)).toHaveTextContent(
      /, unless “UTC” stands next to them\.$/,
    )
  })

  it('keeps an event of its alerts as evidence, with a note', async () => {
    signedInAs(makeUser('analyst')) // staff looking at every organization
    const alert = makeAlert(101, { event_ids: [uid(900), uid(901), uid(902)], event_count: 40 })
    const { changes } = serve([makeDetail(1, { alerts: [alert] })])
    const asked: { params: URLSearchParams; organization: string | null }[] = []
    server.use(
      http.get(`${API}/timeline`, ({ request }) => {
        asked.push({
          params: new URL(request.url).searchParams,
          organization: request.headers.get('X-Organization'),
        })
        const items = [
          makeEvent(0),
          makeEvent(1, { action: 'role_assign' }),
          makeEvent(9, { action: 'not_of_this_alert' }),
        ]
        return HttpResponse.json(makeTimeline({ items }))
      }),
    )
    renderApp(`/incidents?incident=${uid(1)}`)
    const user = userEvent.setup()
    const drawer = await openDrawer()
    await user.click(within(drawer).getByRole('tab', { name: /Alerts/ }))
    await user.click(within(drawer).getByRole('button', { name: 'Show the events of Rule 101' }))
    const events = await within(drawer).findByRole('list', { name: 'Events of Rule 101' })
    const [first, second, third] = within(events).getAllByRole('listitem')
    expect(within(events).getAllByRole('listitem')).toHaveLength(3)
    expect(asked[0]!.organization).toBe('org-a')
    expect(asked[0]!.params.get('from')).toBe(alert.first_seen)
    expect(asked[0]!.params.get('to')).toBe(alert.last_seen)
    expect(drawer).toHaveTextContent('3 of its 40 events are listed')

    // Already kept: said, not offered again.
    expect(first).toHaveTextContent('kept as evidence')
    expect(within(first!).queryByRole('button')).not.toBeInTheDocument()
    // One the timeline does not have can still be kept.
    expect(third).toHaveTextContent('Its details could not be found')
    expect(within(third!).getByRole('button', { name: /^Keep as evidence/ })).toBeInTheDocument()

    await user.click(
      within(second!).getByRole('button', { name: /^Keep as evidence.*role assign/ }),
    )
    const note = within(second!).getByLabelText('Note (optional)')
    expect(note).toHaveFocus()
    await user.type(note, 'Gave herself admin')
    expect(await axe(drawer)).toHaveNoViolations()
    await user.click(within(second!).getByRole('button', { name: 'Keep in INC-0001' }))
    await waitFor(() => expect(second).toHaveTextContent('kept as evidence'))
    expect(within(second!).getByText('kept as evidence').parentElement).toHaveFocus()
    expect(changes).toEqual([
      {
        method: 'POST',
        path: `/incidents/${uid(1)}/evidence`,
        body: { event_ids: [uid(901)], note: 'Gave herself admin' },
        organization: 'org-a',
      },
    ])
    await user.click(within(drawer).getByRole('tab', { name: 'Evidence2' }))
    expect(within(drawer).getByText('Gave herself admin')).toBeInTheDocument()
  })

  it('shows why an event could not be kept, and offers it only to those who may', async () => {
    signedInAs(makeUser('enterprise'))
    const alert = makeAlert(101, { event_ids: [uid(901)] })
    serve([makeDetail(1, { alerts: [alert] })])
    server.use(
      http.get(`${API}/timeline`, () => HttpResponse.json(makeTimeline({ items: [makeEvent(1)] }))),
      http.post(`${API}/incidents/:id/evidence`, () => error(404, 'not_found', 'Event not found')),
    )
    const show = async () => {
      const user = userEvent.setup()
      const drawer = await openDrawer()
      await user.click(within(drawer).getByRole('tab', { name: /Alerts/ }))
      await user.click(within(drawer).getByRole('button', { name: /^Show the events/ }))
      await within(drawer).findByRole('list', { name: /^Events of/ })
      return { user, drawer }
    }
    const first = renderApp(`/incidents?incident=${uid(1)}`)
    const { user, drawer } = await show()
    await user.click(within(drawer).getByRole('button', { name: /^Keep as evidence/ }))
    await user.click(within(drawer).getByRole('button', { name: 'Keep in INC-0001' }))
    expect(await within(drawer).findByRole('alert')).toHaveTextContent('Event not found')
    first.unmount()

    signedInAs(makeUser('viewer'))
    renderApp(`/incidents?incident=${uid(1)}`)
    const reader = await show()
    expect(
      within(reader.drawer).queryByRole('button', { name: /^Keep as evidence/ }),
    ).not.toBeInTheDocument()
  })

  it('renames an incident, and shows the message when it cannot', async () => {
    signedInAs(makeUser('analyst'))
    const { changes } = serve([makeDetail(1)])
    renderApp(`/incidents?incident=${uid(1)}`)
    const user = userEvent.setup()
    const drawer = await openDrawer()
    await user.click(within(drawer).getByRole('button', { name: 'Rename' }))
    const title = within(drawer).getByLabelText('Title')
    expect(title).toHaveValue('Case 1')
    expect(title).toHaveFocus()
    await user.clear(title)
    await user.click(within(drawer).getByRole('button', { name: 'Save title' }))
    expect(within(drawer).getByRole('alert')).toHaveTextContent('Give it a title')
    expect(changes).toHaveLength(0)
    await user.type(title, 'Stolen session of Ann')
    await user.click(within(drawer).getByRole('button', { name: 'Save title' }))
    expect(await screen.findByRole('dialog', { name: 'Stolen session of Ann' })).toBeInTheDocument()
    expect(within(drawer).queryByLabelText('Title')).not.toBeInTheDocument()
    expect(changes).toEqual([
      {
        method: 'PATCH',
        path: `/incidents/${uid(1)}`,
        body: { title: 'Stolen session of Ann', seen_updated_at: makeDetail(1).updated_at },
        organization: 'org-a',
      },
    ])
    // The list behind it says the same.
    expect(
      await screen.findByRole('link', { name: 'Stolen session of Ann', hidden: true }),
    ).toBeInTheDocument()

    server.use(http.patch(`${API}/incidents/:id`, () => error(409, 'conflict', 'It is locked')))
    await user.click(within(drawer).getByRole('button', { name: 'Rename' }))
    await user.type(within(drawer).getByLabelText('Title'), '!')
    await user.click(within(drawer).getByRole('button', { name: 'Save title' }))
    expect(await within(drawer).findByRole('alert')).toHaveTextContent('It is locked')
    expect(within(drawer).getByLabelText('Title')).toHaveValue('Stolen session of Ann!')
  })

  it('an entity links to what the timeline can look up, or is plain text', async () => {
    signedInAs(makeUser('enterprise'))
    serve([
      makeDetail(1, {
        entities: ['ann@example.test', 'the whole organization'],
        alerts: [
          makeAlert(101, { entity: 'sess-1', evidence: { who: 'ann@example.test' } }),
          makeAlert(102, { entity: '*', evidence: { who: 'the whole organization' } }),
        ],
      }),
    ])
    renderApp(`/incidents?incident=${uid(1)}`)
    const drawer = await openDrawer()
    expect(within(drawer).getAllByRole('link', { name: /^Timeline of/ })).toHaveLength(1)
    expect(within(drawer).getByText('the whole organization')).toBeInTheDocument()
  })

  it('goes to the last page there is when its only incident is closed', async () => {
    signedInAs(makeUser('enterprise'))
    const { lists } = serve(Array.from({ length: 26 }, (_, n) => makeDetail(n + 1)))
    renderApp('/incidents?page=2')
    const user = userEvent.setup()
    expect(await screen.findByText('26–26 of 26')).toBeInTheDocument()
    await user.click(screen.getByRole('link', { name: 'Case 26' }))
    const drawer = await openDrawer()
    await user.click(within(drawer).getByRole('button', { name: 'Close incident' }))
    await user.type(within(drawer).getByLabelText('How was it resolved?'), 'Done')
    await user.click(within(drawer).getByRole('button', { name: 'Close incident' }))
    expect(await screen.findByText('1–25 of 25')).toBeInTheDocument()
    expect(screen.queryByText('No incidents to work on')).not.toBeInTheDocument()
    expect(lists.at(-1)!.get('page')).toBe('1')
  })

  it('says when only the most urgent of its alerts are listed, and where the rest are', async () => {
    signedInAs(makeUser('viewer'))
    serve([makeDetail(1, { alert_count: 340 }), makeDetail(2)])
    const first = renderApp(`/incidents?incident=${uid(1)}`)
    const user = userEvent.setup()
    let drawer = await openDrawer()
    await user.click(within(drawer).getByRole('tab', { name: 'Alerts340' }))
    expect(within(drawer).getByText(/^Only the 1 most urgent of its 340 alerts/)).toHaveTextContent(
      'INC-0001',
    )
    expect(within(drawer).getByRole('link', { name: 'Alerts page' })).toHaveAttribute(
      'href',
      '/alerts?status=all&entity=ann%40example.test',
    )
    first.unmount()

    signedInAs(makeUser('viewer'))
    renderApp(`/incidents?incident=${uid(2)}`)
    drawer = await openDrawer()
    await user.click(within(drawer).getByRole('tab', { name: 'Alerts1' }))
    expect(within(drawer).queryByText(/most urgent of its/)).not.toBeInTheDocument()
  })

  it('names the platform team where it does not name a person', async () => {
    signedInAs(makeUser('enterprise'))
    const team = 'Platform team'
    const base = makeDetail(1)
    serve([
      makeDetail(1, {
        created_by: team,
        assignee_id: null,
        assignee_email: team,
        activity: [{ ...base.activity[0]!, kind: 'note', author_email: team }],
        evidence: [{ ...base.evidence[0]!, added_by: team }],
      }),
    ])
    renderApp('/incidents')
    const user = userEvent.setup()
    const table = await screen.findByRole('table', { name: 'Incidents' })
    expect(within(table).getByText(team)).toBeInTheDocument()
    await user.click(within(table).getByRole('link', { name: 'Case 1' }))
    const drawer = await openDrawer()
    // Somebody has it, though not who: the box must not say "Nobody".
    expect(await within(drawer).findByLabelText('Assigned to')).toHaveDisplayValue(team)
    expect(drawer).toHaveTextContent(/by Platform team/)
    await user.click(within(drawer).getByRole('tab', { name: /Activity/ }))
    expect(within(drawer).getByRole('list', { name: 'Activity' })).toHaveTextContent(
      'Platform team · note',
    )
    await user.click(within(drawer).getByRole('tab', { name: /Evidence/ }))
    expect(within(drawer).getByRole('list', { name: 'Evidence' })).toHaveTextContent(
      'Kept by Platform team',
    )
    expect(drawer.querySelector('a[href^="mailto:"]')).toBeNull()
  })

  it('says why an incident moved by itself, next to its status', async () => {
    signedInAs(makeUser('enterprise'))
    const why = 'Not contained after all: a new alert joined it'
    const entry = { ...makeDetail(1).activity[0]!, kind: 'status' as const }
    const moves = [
      { ...entry, id: uid(210), text: 'Contained', author_email: 'analyst@demo.test' },
      { ...entry, id: uid(211), text: why, author_email: null },
    ]
    const more = { status: 'investigating' as const, next_statuses: ['contained' as const] }
    serve([
      makeDetail(1, { ...more, activity: moves }),
      makeDetail(2, { status: 'contained', activity: moves.slice(0, 1) }),
    ])
    const first = renderApp(`/incidents?incident=${uid(1)}`)
    let drawer = await openDrawer()
    const status = () =>
      within(drawer).getByRole('heading', { name: 'Status' }).parentElement as HTMLElement
    expect(status()).toHaveTextContent('investigating')
    expect(status()).toHaveTextContent(`Moved by TRUSTGRID: ${why}`)
    await userEvent.setup().click(within(drawer).getByRole('tab', { name: /Activity/ }))
    expect(within(drawer).getAllByRole('listitem').at(-1)).toHaveTextContent(`TRUSTGRID${why}`)
    first.unmount()

    signedInAs(makeUser('enterprise'))
    renderApp(`/incidents?incident=${uid(2)}`) // a person moved this one
    drawer = await openDrawer()
    expect(status()).not.toHaveTextContent('Moved by')
  })

  it('works by keyboard: focus goes into the drawer and back to the row', async () => {
    signedInAs(makeUser('viewer'))
    serve([makeDetail(1)])
    renderApp('/incidents')
    const user = userEvent.setup()
    const row = await screen.findByRole('link', { name: 'Case 1' })
    row.focus()
    await user.keyboard('{Enter}')
    const drawer = await openDrawer()
    expect(drawer).toContainElement(document.activeElement as HTMLElement)
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    await waitFor(() => expect(screen.getByRole('link', { name: 'Case 1' })).toHaveFocus())
  })

  it('offers changes only to those who may make them, and refuses the rest', async () => {
    signedInAs(makeUser('viewer'))
    serve([makeDetail(1)])
    const first = renderApp(`/incidents?incident=${uid(1)}`)
    const drawer = await openDrawer()
    expect(within(drawer).queryByRole('region', { name: 'Actions' })).not.toBeInTheDocument()
    await userEvent.setup().click(within(drawer).getByRole('tab', { name: /Activity/ }))
    expect(within(drawer).queryByLabelText('Add a note')).not.toBeInTheDocument()
    first.unmount()

    signedInAs(makeUser('customer'))
    renderApp('/incidents')
    expect(await screen.findByRole('heading', { name: /do not have access/i })).toBeInTheDocument()
  })

  it('says so when loading fails, is refused, or a link leads nowhere', async () => {
    signedInAs(makeUser('viewer'))
    serve([makeDetail(1)])
    let broken = true
    const asked: string[] = []
    server.use(
      http.get(`${API}/incidents`, () =>
        broken
          ? error(500, 'internal_error', 'The database is away')
          : HttpResponse.json({
              items: [makeDetail(1)],
              total: 1,
              page: 1,
              page_size: 25,
              by_status: {},
              by_severity: {},
            }),
      ),
      http.get(`${API}/incidents/metrics`, ({ request }) => {
        asked.push(request.url)
        return error(403, 'forbidden', 'Not allowed for your role')
      }),
    )
    // "metrics" is a real address of the API: it must not be read as an incident.
    renderApp('/incidents?incident=metrics')
    const drawer = await screen.findByRole('dialog')
    expect(await within(drawer).findByText('Not found')).toBeInTheDocument()
    expect(asked).toHaveLength(1)
    const user = userEvent.setup()
    await user.click(within(drawer).getByRole('button', { name: 'Close' }))
    expect(await screen.findByText('The database is away')).toBeInTheDocument()
    expect(screen.getByText('Not allowed for your role')).toBeInTheDocument()
    broken = false
    await user.click(screen.getByRole('button', { name: 'Try again' })) // the refused one has none
    expect(await screen.findByRole('link', { name: 'Case 1' })).toBeInTheDocument()
  })

  it('shows hostile text as text', async () => {
    signedInAs(makeUser('viewer'))
    const evil = '<img src=x onerror="window.hacked=1">'
    serve([makeDetail(1, { title: evil, summary: evil, entities: [evil, 'x'.repeat(300)] })])
    renderApp(`/incidents?incident=${uid(1)}`)
    const drawer = await openDrawer()
    expect(within(drawer).getByRole('heading', { name: evil })).toBeInTheDocument()
    expect(document.querySelector('img[src="x"]')).toBeNull()
  })
})

describe('what kind of attack it was', () => {
  const show = async (extra: Partial<IncidentDetail>) => {
    signedInAs(makeUser('analyst'))
    serve([makeDetail(1, extra)])
    renderApp(`/incidents?incident=${uid(1)}`)
    return openDrawer()
  }

  it('TEL-10-T03 shows its labels in words, in the list and in the drawer', async () => {
    const drawer = await show({ labels: ['data_extortion', 'ransomware', 'fast_exfiltration'] })
    const words = ['data extortion', 'ransomware', 'fast data theft']
    const inDrawer = within(drawer).getByRole('list', { name: 'Kind of attack' })
    expect(
      within(inDrawer)
        .getAllByRole('listitem')
        .map((li) => li.textContent),
    ).toEqual(words)
    // The page behind an open drawer is hidden from a screen reader until it closes.
    const row = screen.getByRole('table', { name: 'Incidents', hidden: true })
    for (const word of words) expect(row).toHaveTextContent(word)
  })

  it('TEL-08-T01 and T03 show the time to data theft, its start and end, and the benchmark', async () => {
    const drawer = await show({
      time_to_exfil_minutes: 58,
      faster_than_benchmark: true,
      compromised_at: '2026-11-10T10:00:00Z',
      exfiltrated_at: '2026-11-10T10:58:00Z',
    })
    const theft = within(drawer).getByRole('region', { name: 'Time to data theft' })
    expect(theft).toHaveTextContent('58 min')
    expect(theft).toHaveTextContent('Faster than the 72-minute benchmark')
    expect([...theft.querySelectorAll('time')].map((t) => t.dateTime)).toEqual([
      '2026-11-10T10:00:00Z',
      '2026-11-10T10:58:00Z',
    ])
    expect(await axe(drawer)).toHaveNoViolations()
  })

  it('a slower theft says so, in minutes that can be compared', async () => {
    const drawer = await show({ time_to_exfil_minutes: 200, faster_than_benchmark: false })
    const theft = within(drawer).getByRole('region', { name: 'Time to data theft' })
    expect(theft).toHaveTextContent('3 h 20 min (200 min)')
    expect(theft).toHaveTextContent('Not faster than the 72-minute benchmark')
  })

  it('TEL-08-T02 no data theft seen is never shown as zero', async () => {
    const drawer = await show({ time_to_exfil_minutes: null })
    const theft = within(drawer).getByRole('region', { name: 'Time to data theft' })
    expect(theft).toHaveTextContent('No data theft seen')
    expect(theft).not.toHaveTextContent(/0|72/)
  })

  it('a theft with nothing seen before it is a theft, of which nobody knows how long it took', async () => {
    const drawer = await show({
      time_to_exfil_minutes: null,
      faster_than_benchmark: false,
      compromised_at: '2026-11-10T10:58:00Z',
      exfiltrated_at: '2026-11-10T10:58:00Z',
    })
    const theft = within(drawer).getByRole('region', { name: 'Time to data theft' })
    expect(theft).not.toHaveTextContent('No data theft seen')
    expect(theft).toHaveTextContent('Data left, but nothing was seen before it')
    expect(theft.querySelector('time')).toHaveAttribute('datetime', '2026-11-10T10:58:00Z')
    expect(await axe(drawer)).toHaveNoViolations()
  })

  it('TEL-07 tells seen, nothing seen and no logs apart, and no logs is a blind spot', async () => {
    const drawer = await show({
      surface_coverage: [
        { surface: 'identity', label: 'Identity', seen: true, logs: true },
        { surface: 'endpoint', label: 'Endpoint', seen: false, logs: true },
        { surface: 'cloud', label: 'Cloud', seen: false, logs: false },
      ],
    })
    const list = within(drawer).getByRole('list', { name: 'Every surface' })
    const [identity, endpoint, cloud] = within(list).getAllByRole('listitem')
    expect(identity).toHaveTextContent('Seen in this incident')
    expect(endpoint).toHaveTextContent('Logs, nothing seen')
    expect(cloud).toHaveTextContent('No logs: a blind spot')
    const shapes = [identity, endpoint, cloud].map((li) => li!.querySelector('svg')!.outerHTML)
    expect(new Set(shapes).size).toBe(3)
    expect(drawer).toHaveTextContent('nobody can say that nothing happened there')
    // Nor can anybody say then that no data left.
    expect(within(drawer).getByRole('region', { name: 'Time to data theft' })).toHaveTextContent(
      'logs of 1 surface are missing',
    )
  })

  it('offers a response to those who may run one, and its runs to those who may see them', async () => {
    const drawer = await show({})
    expect(within(drawer).getByRole('link', { name: 'Respond' })).toHaveAttribute(
      'href',
      `/response?incident=${uid(1)}&start=yes`,
    )
    expect(within(drawer).getByRole('link', { name: 'Playbook runs' })).toHaveAttribute(
      'href',
      `/response?incident=${uid(1)}`,
    )
  })

  it('offers no response to a viewer', async () => {
    signedInAs(makeUser('viewer'))
    serve([makeDetail(1)])
    renderApp(`/incidents?incident=${uid(1)}`)
    const drawer = await openDrawer()
    expect(within(drawer).queryByRole('link', { name: 'Respond' })).not.toBeInTheDocument()
    expect(within(drawer).getByRole('link', { name: 'Playbook runs' })).toBeInTheDocument()
  })
})

describe('incident words', () => {
  it('durations read as time, and unknown is not zero', () => {
    expect(durationText(null)).toBe('No data yet')
    expect(durationText(undefined)).toBe('No data yet')
    expect(durationText(0)).toBe('Under a minute')
    expect(durationText(42.4)).toBe('42 min')
    expect(durationText(60)).toBe('1 h')
    expect(durationText(200)).toBe('3 h 20 min')
    expect(durationText(1440)).toBe('1 d')
    expect(durationText(1439.7)).toBe('1 d')
    expect(durationText(3000)).toBe('2 d 2 h')
  })

  it('counts the levels a bonus added', () => {
    expect(bonusLevels('medium', 'critical')).toBe(2)
    expect(bonusLevels('high', 'high')).toBe(0)
    expect(bonusLevels('high', 'low')).toBe(0)
  })

  it('names every move', () => {
    expect(moveText('open', 'investigating')).toBe('Start investigating')
    expect(moveText('contained', 'investigating')).toBe('Back to investigating')
    expect(moveText('investigating', 'contained')).toBe('Mark as contained')
    expect(moveText('investigating', 'open')).toBe('Back to open')
    expect(moveText('closed', 'open')).toBe('Reopen')
    expect(moveText('closed', 'investigating')).toBe('Reopen and investigate')
    expect(moveText('closed', 'contained')).toBe('Reopen as contained')
    expect(moveText('contained', 'closed')).toBe('Close incident')
  })
})
