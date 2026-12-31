import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type { Timeline, TimelineEntry } from '@/api/incidents'
import { makeUser } from '@/test/fixtures'
import { makeDetail, makeEvent, makePage, makeTimeline, uid } from '@/test/incidents'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'
import { timelineLink } from './timeline/link'
import { byDay, cleanTime, fromLocalInput, toLocalInput } from './timeline/time'

// Local times, so the days are the same wherever the tests run.
const at = (day: number, hour: number) => new Date(2026, 10, day, hour, 15).toISOString()
const EVENTS = [
  makeEvent(1, { ts: at(9, 9), action: 'login', src_ip: '203.0.113.7' }),
  makeEvent(2, { ts: at(10, 9), action: 'file_download', source_type: 'proxy', device_id: 'ws-1' }),
  makeEvent(3, { ts: at(10, 11), action: 'mfa_reset', outcome: 'failure', target_id: 'bob' }),
]

/** Filters as the real endpoint does: counts by source come before the source filter. */
const serve = (events: TimelineEntry[] = EVENTS, extra: Partial<Timeline> = {}) => {
  const asked: { params: URLSearchParams; organization: string | null }[] = []
  server.use(
    http.get(`${API}/timeline`, ({ request }) => {
      const params = new URL(request.url).searchParams
      asked.push({ params, organization: request.headers.get('X-Organization') })
      const [from, to] = [params.get('from'), params.get('to')]
      const inRange = events.filter((e) => (!from || e.ts >= from) && (!to || e.ts <= to))
      const sources = params.getAll('sources')
      const items = inRange.filter((e) => !sources.length || sources.includes(e.source_type))
      const by_source: Record<string, number> = {}
      for (const e of inRange) by_source[e.source_type] = (by_source[e.source_type] ?? 0) + 1
      if (params.get('order') === 'desc') items.reverse()
      // With a total of its own the test plays a page of a longer timeline.
      const { items: shown, total } = extra.total
        ? { items, total: extra.total }
        : makePage(items, params)
      return HttpResponse.json(makeTimeline({ items: shown, by_source, ...extra, total }))
    }),
    ...overviewHandlers(),
  )
  return asked
}

const actions = () =>
  screen
    .getAllByRole('list', { name: /^Events on / })
    .flatMap((day) => within(day).getAllByRole('listitem'))
    .map((li) => li.querySelector('strong')!.textContent)

const ANN = '/timeline?entity=ann%40example.test'

describe('UI-06 timeline', () => {
  it('searches, then shows the events grouped by day with the zone', async () => {
    signedInAs(makeUser('viewer'))
    const asked = serve()
    const { container } = renderApp('/timeline')
    expect(await screen.findByText('Search for someone or something')).toBeInTheDocument()
    expect(asked).toHaveLength(0)
    const user = userEvent.setup()
    await user.type(screen.getByLabelText('Who or what'), 'ann@example.test{Enter}')
    expect(
      await screen.findByRole('list', { name: /Monday,? 9 November 2026/ }),
    ).toBeInTheDocument()
    const tuesday = screen.getByRole('list', { name: /Tuesday,? 10 November 2026/ })
    expect(within(tuesday).getAllByRole('listitem')).toHaveLength(2)
    expect(within(tuesday).getByText('failure')).toBeInTheDocument()
    expect(screen.getByText(/Times are in your time zone/)).toHaveTextContent(
      Intl.DateTimeFormat().resolvedOptions().timeZone,
    )
    expect(await axe(container)).toHaveNoViolations()
  })

  it('UI-06-T01 toggling a source filters the events', async () => {
    signedInAs(makeUser('viewer'))
    const asked = serve()
    renderApp(ANN)
    const user = userEvent.setup()
    const proxy = await screen.findByRole('checkbox', { name: 'Web proxy 1' })
    expect(actions()).toEqual(['login', 'file download', 'mfa reset'])
    await user.click(proxy)
    await waitFor(() => expect(actions()).toEqual(['file download']))
    // What is hidden still shows its count, and can be added.
    await user.click(screen.getByRole('checkbox', { name: 'Sign-in provider 2' }))
    await waitFor(() => expect(actions()).toHaveLength(3))
    expect(asked.at(-1)!.params.getAll('sources')).toEqual(['proxy', 'idp'])
    await user.click(screen.getByRole('checkbox', { name: /Web proxy/ }))
    await waitFor(() => expect(actions()).toEqual(['login', 'mfa reset']))
  })

  it('UI-06-T02 choosing a time range updates the events', async () => {
    signedInAs(makeUser('viewer'))
    const asked = serve()
    renderApp(ANN)
    const user = userEvent.setup()
    await screen.findByRole('checkbox', { name: 'Web proxy 1' })
    fireEvent.change(screen.getByLabelText('From'), { target: { value: '2026-11-10T09:00' } })
    fireEvent.change(screen.getByLabelText('To'), { target: { value: '2026-11-10T09:15' } })
    await user.click(screen.getByRole('button', { name: 'Apply range' }))
    await waitFor(() => expect(actions()).toEqual(['file download']))
    expect(asked.at(-1)!.params.get('from')).toBe(new Date(2026, 10, 10, 9, 0).toISOString())
    expect(screen.getByLabelText('From')).toHaveValue('2026-11-10T09:00')

    const count = asked.length
    fireEvent.change(screen.getByLabelText('To'), { target: { value: '2026-11-01T09:15' } })
    await user.click(screen.getByRole('button', { name: 'Apply range' }))
    expect(screen.getByRole('alert')).toHaveTextContent('The start must be before the end.')
    expect(asked).toHaveLength(count)

    await user.click(screen.getByRole('button', { name: 'All time' }))
    await waitFor(() => expect(actions()).toHaveLength(3))
    await user.click(screen.getByRole('button', { name: 'Last 7 days' }))
    await waitFor(() => expect(asked.at(-1)!.params.get('from')).toBeTruthy())
  })

  it('UI-06-T03 every control can be reached with the Tab key', async () => {
    signedInAs(makeUser('viewer'))
    serve(EVENTS, { total: 120, entity_type: 'identity' })
    renderApp(`${ANN}&page=2`)
    await screen.findByRole('checkbox', { name: 'Web proxy 1' })
    const user = userEvent.setup()
    const main = screen.getByRole('main')
    const controls = [
      ...main.querySelectorAll<HTMLElement>('input, select, button:not(:disabled), a[href]'),
    ]
    expect(controls.length).toBeGreaterThan(15)
    const reached: Element[] = []
    for (let n = 0; n < 100; n += 1) {
      await user.tab()
      if (document.activeElement === document.body) break
      if (main.contains(document.activeElement)) reached.push(document.activeElement!)
    }
    expect(reached).toEqual(controls) // all of them, in the order they are read
    // And they work from the keyboard.
    screen.getByRole('checkbox', { name: 'Web proxy 1' }).focus()
    await user.keyboard(' ')
    await waitFor(() => expect(actions()).toEqual(['file download']))
  })

  it('keeps everything in the address: a link shows the same view', async () => {
    signedInAs(makeUser('viewer'))
    const asked = serve(EVENTS, { total: 120 })
    const from = at(9, 0)
    renderApp(
      `${ANN}&type=user&from=${from}&to=rubbish&sources=proxy,idp&order=desc&page=2&event=${uid(902)}`,
    )
    const marked = await screen.findByText('the event you came from')
    expect(marked.closest('li')).toHaveTextContent('file download')
    const { params } = asked.at(-1)!
    expect(params.toString()).toBe(
      new URLSearchParams([
        ['entity', 'ann@example.test'],
        ['order', 'desc'],
        ['entity_type', 'user'],
        ['from', from],
        ['sources', 'proxy'],
        ['sources', 'idp'],
        ['page', '2'],
        ['page_size', '50'],
      ]).toString(),
    )
    expect(actions()[0]).toBe('mfa reset')
    const user = userEvent.setup()
    await user.click(screen.getByRole('button', { name: 'Next page' }))
    await waitFor(() => expect(asked.at(-1)!.params.get('page')).toBe('3'))
    await user.selectOptions(screen.getByLabelText('Order'), 'Oldest first')
    await waitFor(() => expect(asked.at(-1)!.params.get('order')).toBe('asc'))
    expect(asked.at(-1)!.params.get('page')).toBe('1')
  })

  it('explains linked and left-out logins, and can leave the linked ones out', async () => {
    signedInAs(makeUser('viewer'))
    const asked = serve(EVENTS, {
      entity_type: 'identity',
      label: 'Ann Example',
      aliases: [
        {
          identity_id: uid(50),
          source: 'idp',
          login: 'ann@example.test',
          name: 'Ann',
          via: 'self',
        },
        { identity_id: uid(51), source: 'cloud', login: 'ann-adm', name: 'Ann', via: 'link' },
      ],
      logins: ['ann-adm', 'ann@example.test'],
      excluded_logins: ['admin'],
    })
    renderApp(ANN)
    const linked = await screen.findByRole('list', { name: 'Linked accounts' })
    expect(within(linked).getAllByRole('listitem')).toHaveLength(1)
    expect(linked).toHaveTextContent('ann-adm in cloud')
    expect(screen.getByText(/Someone else uses this login too/)).toHaveTextContent('admin')
    await userEvent.setup().click(screen.getByRole('checkbox', { name: /linked logins/ }))
    await waitFor(() => expect(asked.at(-1)!.params.get('aliases')).toBe('false'))
  })

  it('a link can name the organization, and it can be let go', async () => {
    signedInAs(makeUser('analyst'))
    const asked = serve()
    const org = uid(60)
    renderApp(`${ANN}&org=${org}`)
    await screen.findByRole('checkbox', { name: 'Web proxy 1' })
    expect(asked.at(-1)!.organization).toBe(org)
    await userEvent.setup().click(screen.getByRole('button', { name: 'Look in all organizations' }))
    await waitFor(() => expect(asked.at(-1)!.organization).toBeNull())
  })

  it('a device or address in an event leads to its own timeline', async () => {
    signedInAs(makeUser('viewer'))
    const asked = serve()
    renderApp(ANN)
    await userEvent
      .setup()
      .click(await screen.findByRole('link', { name: 'Timeline of 203.0.113.7' }))
    await waitFor(() => expect(asked.at(-1)!.params.get('entity')).toBe('203.0.113.7'))
    expect(asked.at(-1)!.params.get('entity_type')).toBe('ip')
    expect(screen.getByLabelText('Who or what')).toHaveValue('203.0.113.7')
  })

  it('opened from an incident, keeps an event in it and says which one', async () => {
    signedInAs(makeUser('analyst'))
    const asked = serve()
    let incident = makeDetail(7, {
      evidence: [{ ...makeDetail(7).evidence[0]!, event_id: uid(901) }],
    })
    let answer: 'refuse' | 'keep' = 'refuse'
    const sent: { body: unknown; organization: string | null }[] = []
    const org = uid(60)
    incident = { ...incident, organization_id: org }
    server.use(
      http.get(`${API}/incidents/:id`, ({ request }) =>
        request.headers.get('X-Organization') === org
          ? HttpResponse.json(incident)
          : error(404, 'not_found', 'Incident not found'),
      ),
      http.post(`${API}/incidents/:id/evidence`, async ({ request }) => {
        sent.push({
          body: await request.json(),
          organization: request.headers.get('X-Organization'),
        })
        if (answer === 'refuse') return error(400, 'invalid_request', 'Not in this incident')
        const more = { ...incident.evidence[0]!, id: uid(889), event_id: uid(902) }
        incident = { ...incident, evidence: [...incident.evidence, more] }
        return HttpResponse.json(incident, { status: 201 })
      }),
    )
    const { container } = renderApp(`${ANN}&org=${org}&incident=${uid(7)}`)
    const user = userEvent.setup()
    const banner = await screen.findByRole('region', { name: 'Incident' })
    await within(banner).findByText(/INC-0007/)
    expect(banner).toHaveTextContent('Events you keep go to INC-0007, Case 7.')
    expect(within(banner).getByRole('link', { name: 'Back to the incident' })).toHaveAttribute(
      'href',
      `/incidents?incident=${uid(7)}`,
    )
    const row = async (action: string) =>
      (await screen.findByText(action)).closest('li') as HTMLElement
    expect(await row('login')).toHaveTextContent('kept as evidence')
    expect(
      within(await row('login')).queryByRole('button', { name: /^Keep/ }),
    ).not.toBeInTheDocument()

    const item = await row('file download')
    await user.click(within(item).getByRole('button', { name: /^Keep as evidence/ }))
    expect(await axe(container)).toHaveNoViolations()
    await user.click(within(item).getByRole('button', { name: 'Keep in INC-0007' }))
    expect(await within(item).findByRole('alert')).toHaveTextContent('Not in this incident')
    answer = 'keep'
    const again = within(item).getByRole('button', { name: 'Keep in INC-0007' })
    await waitFor(() => expect(again).toBeEnabled())
    await user.click(again)
    await waitFor(() => expect(item).toHaveTextContent('kept as evidence'))
    expect(sent.at(-1)).toEqual({ body: { event_ids: [uid(902)] }, organization: org })

    // It stays with you to the timeline of an address, until you leave it.
    await user.click(screen.getByRole('link', { name: 'Timeline of 203.0.113.7' }))
    await waitFor(() => expect(asked.at(-1)!.params.get('entity')).toBe('203.0.113.7'))
    expect(await screen.findByRole('region', { name: 'Incident' })).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Stop keeping events in it' }))
    expect(screen.queryByRole('region', { name: 'Incident' })).not.toBeInTheDocument()
    await screen.findByRole('checkbox', { name: 'Web proxy 1' })
    expect(screen.queryByRole('button', { name: /^Keep/ })).not.toBeInTheDocument()
  })

  it('offers no evidence to a reader, or for an incident that is not there', async () => {
    signedInAs(makeUser('viewer'))
    serve()
    server.use(http.get(`${API}/incidents/:id`, () => HttpResponse.json(makeDetail(7))))
    const first = renderApp(`${ANN}&incident=${uid(7)}`)
    const banner = await screen.findByRole('region', { name: 'Incident' })
    await waitFor(() => expect(banner).toHaveTextContent('Opened from INC-0007, Case 7.'))
    await screen.findByRole('checkbox', { name: 'Web proxy 1' })
    expect(screen.queryByRole('button', { name: /^Keep/ })).not.toBeInTheDocument()
    first.unmount()

    signedInAs(makeUser('enterprise'))
    server.use(
      http.get(`${API}/incidents/:id`, () => error(404, 'not_found', 'Incident not found')),
    )
    renderApp(`${ANN}&incident=${uid(7)}`)
    expect(
      await screen.findByText(
        /The incident this was opened from cannot be read: Incident not found/,
      ),
    ).toBeInTheDocument()
    await screen.findByRole('checkbox', { name: 'Web proxy 1' })
    expect(screen.queryByRole('button', { name: /^Keep/ })).not.toBeInTheDocument()
  })

  it('goes to the last page there is when a link names one past it', async () => {
    signedInAs(makeUser('viewer'))
    serve(Array.from({ length: 51 }, (_, n) => makeEvent(n, { id: uid(1000 + n) })))
    renderApp(`${ANN}&page=9`)
    expect(await screen.findByText('51–51 of 51')).toBeInTheDocument()
    expect(screen.queryByText(/^No events/)).not.toBeInTheDocument()
  })

  it('keeps the focus where it was when the range or the entity changes', async () => {
    signedInAs(makeUser('viewer'))
    const asked = serve()
    renderApp(ANN)
    const user = userEvent.setup()
    await screen.findByRole('checkbox', { name: 'Web proxy 1' })
    const settled = async (check: (params: URLSearchParams) => boolean) =>
      waitFor(() => expect(check(asked.at(-1)!.params)).toBe(true))

    screen.getByRole('button', { name: 'Last 7 days' }).focus()
    await user.keyboard('{Enter}')
    await settled((p) => p.has('from'))
    expect(screen.getByRole('button', { name: 'Last 7 days' })).toHaveFocus()
    expect(screen.getByLabelText('From')).not.toHaveValue('')

    fireEvent.change(screen.getByLabelText('From'), { target: { value: '2026-11-09T09:00' } })
    screen.getByRole('button', { name: 'Apply range' }).focus()
    await user.keyboard('{Enter}')
    await settled((p) => p.get('from') === new Date(2026, 10, 9, 9, 0).toISOString())
    expect(screen.getByRole('button', { name: 'Apply range' })).toHaveFocus()

    await user.click(screen.getByRole('button', { name: 'All time' }))
    await settled((p) => !p.has('from'))
    expect(screen.getByLabelText('From')).toHaveValue('')
    // Pressed again, it also empties a date that was typed and never applied.
    fireEvent.change(screen.getByLabelText('To'), { target: { value: '2026-11-01T09:00' } })
    await user.click(screen.getByRole('button', { name: 'All time' }))
    expect(screen.getByLabelText('To')).toHaveValue('')

    const box = screen.getByLabelText('Who or what')
    await user.clear(box)
    await user.type(box, 'bob{Enter}')
    await settled((p) => p.get('entity') === 'bob')
    expect(screen.getByLabelText('Who or what')).toHaveFocus()
    expect(screen.getByLabelText('Who or what')).toHaveValue('bob')

    // A link inside the events goes away with them, so the focus moves to the new ones.
    await user.click(await screen.findByRole('link', { name: 'Timeline of 203.0.113.7' }))
    await settled((p) => p.get('entity') === '203.0.113.7')
    expect(screen.getByRole('region', { name: 'Events' })).toHaveFocus()
    expect(screen.getByLabelText('Who or what')).toHaveValue('203.0.113.7')
    expect(screen.getByLabelText('It is')).toHaveValue('ip')
  })

  it('says what it cannot find, retries what failed and refuses who may not look', async () => {
    signedInAs(makeUser('viewer'))
    serve([])
    const first = renderApp(`${ANN}&sources=proxy`)
    const user = userEvent.setup()
    expect(await screen.findByText('No events match')).toBeInTheDocument()
    expect(screen.getByRole('checkbox', { name: 'Web proxy 0' })).toBeChecked()
    await user.click(screen.getByRole('button', { name: 'Show every time and source' }))
    expect(await screen.findByText('No events for this login')).toBeInTheDocument()
    first.unmount()

    let answer = () => error(404, 'not_found', 'Nothing is known about this entity')
    server.use(http.get(`${API}/timeline`, () => answer()))
    signedInAs(makeUser('viewer'))
    const second = renderApp(ANN)
    expect(await screen.findByRole('alert')).toHaveTextContent('Nothing is known about “ann@')
    second.unmount()

    answer = () => error(500, 'internal_error', 'It broke')
    signedInAs(makeUser('viewer'))
    const third = renderApp(ANN)
    expect(await screen.findByText('It broke')).toBeInTheDocument()
    serve()
    await user.click(screen.getByRole('button', { name: 'Try again' }))
    expect(await screen.findByRole('checkbox', { name: 'Web proxy 1' })).toBeInTheDocument()
    third.unmount()

    signedInAs(makeUser('customer'))
    renderApp(ANN)
    expect(await screen.findByRole('heading', { name: /do not have access/i })).toBeInTheDocument()
  })

  it('shows hostile text as text', async () => {
    signedInAs(makeUser('viewer'))
    const evil = '<img src=x onerror="window.hacked=1">'
    serve([makeEvent(1, { actor_name: evil, action: evil, device_id: evil, target_id: evil })])
    renderApp(ANN)
    expect((await screen.findAllByText(new RegExp('<img src=x'))).length).toBeGreaterThan(0)
    expect(document.querySelector('img[src="x"]')).toBeNull()
  })
})

describe('timeline times', () => {
  it('local input and UTC go both ways, and the end takes in its minute', () => {
    const iso = new Date(2026, 0, 5, 7, 3).toISOString()
    expect(toLocalInput(iso)).toBe('2026-01-05T07:03')
    expect(fromLocalInput('2026-01-05T07:03')).toBe(iso)
    expect(fromLocalInput('2026-01-05T07:03', true)).toBe(
      new Date(2026, 0, 5, 7, 3, 59, 999).toISOString(),
    )
    for (const bad of ['', 'rubbish']) {
      expect(toLocalInput(bad)).toBe('')
      expect(fromLocalInput(bad)).toBe('')
      expect(cleanTime(bad)).toBe('')
    }
  })

  it('days follow the order given', () => {
    expect(byDay([...EVENTS].reverse()).map((g) => g.items.length)).toEqual([2, 1])
    expect(byDay([])).toEqual([])
  })

  it('a link covers an hour on each side', () => {
    expect(timelineLink({ entity: 'a&b', first: '2026-11-10T10:00:00Z' })).toBe(
      '/timeline?entity=a%26b&from=2026-11-10T09%3A00%3A00.000Z&to=2026-11-10T11%3A00%3A00.000Z',
    )
    expect(timelineLink({ entity: 'ann', type: 'user' })).toBe('/timeline?entity=ann&type=user')
  })
})
