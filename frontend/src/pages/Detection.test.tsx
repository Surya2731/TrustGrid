import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type {
  ReferenceEntry,
  ReferenceEntryCreate,
  ReferenceList,
  ReplayResult,
  ScenarioPlay,
} from '@/api/detection'
import {
  attackExample,
  blind,
  makeAttack,
  makeEntry,
  makeReplay,
  makeReplayAlert,
  makeSurface,
  makeSurfaces,
  makeTechnique,
  sixLists,
  twelveScenarios,
} from '@/test/detection'
import { makeUser } from '@/test/fixtures'
import { uid } from '@/test/incidents'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'
import { entryState, scaleFor, shareText } from './detection/text'

const LONG = 'x'.repeat(240)
const HOSTILE = '<img src=x onerror=alert(1)>'

const enter = (
  route: string,
  role: 'analyst' | 'viewer' | 'enterprise' | 'admin' = 'enterprise',
) => {
  signedInAs(makeUser(role))
  server.use(...overviewHandlers())
  return renderApp(route)
}
const get = (path: string, body: object) =>
  server.use(http.get(`${API}${path}`, () => HttpResponse.json(body)))
const attack = (coverage = attackExample()) => get('/coverage/attack', coverage)
const packs = () =>
  get('/collector-packs', {
    items: [
      { id: 'aws-cloudtrail', name: 'AWS CloudTrail', source_type: 'cloud_audit', collectors: 0 },
      { id: 'okta', name: 'Okta System Log', source_type: 'idp', collectors: 1 },
    ],
    outbound_calls: false,
  })
const scenarios = () => get('/scenarios', { items: twelveScenarios() })

describe('the page', () => {
  it('keeps the tab in the address and moves between tabs with the keyboard', async () => {
    attack()
    get('/coverage/surfaces', makeSurfaces([makeSurface('identity')]))
    packs()
    scenarios()
    const user = userEvent.setup()
    enter('/detection?tab=surfaces')
    const tab = await screen.findByRole('tab', { name: 'Attack surfaces' })
    expect(tab).toHaveAttribute('aria-selected', 'true')
    tab.focus()
    await user.keyboard('{ArrowRight}')
    await waitFor(() =>
      expect(screen.getByRole('tab', { name: 'Scenarios' })).toHaveAttribute(
        'aria-selected',
        'true',
      ),
    )
    expect(await screen.findByRole('heading', { name: /Benign baseline/ })).toBeInTheDocument()
  })

  it('opens on ATT&CK coverage, also when the address names no such tab', async () => {
    attack()
    enter('/detection?tab=nonsense')
    expect(await screen.findByRole('tab', { name: 'ATT&CK coverage' })).toHaveAttribute(
      'aria-selected',
      'true',
    )
  })

  it.each([
    ['attack', '/coverage/attack'],
    ['surfaces', '/coverage/surfaces'],
    ['scenarios', '/scenarios'],
    ['lists', '/reference-lists'],
  ])('tab %s: loading, refused, and a failure that can be tried again', async (tab, path) => {
    packs()
    let answer = () => error(403, 'forbidden', 'Not allowed for your role')
    server.use(http.get(`${API}${path}`, () => answer()))
    const user = userEvent.setup()
    const { unmount } = enter(`/detection?tab=${tab}`)
    expect(await screen.findByRole('status', { name: /^Loading/ })).toBeInTheDocument()
    expect(await screen.findByText('You do not have access to this')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Try again' })).not.toBeInTheDocument()
    // The other tabs stay within reach.
    expect(screen.getAllByRole('tab')).toHaveLength(4)
    unmount()

    answer = () => error(500, 'internal', 'Something broke')
    enter(`/detection?tab=${tab}`)
    const retry = await screen.findByRole('button', { name: 'Try again' })
    answer = () => error(403, 'forbidden', 'Not allowed for your role')
    await user.click(retry)
    expect(await screen.findByText('You do not have access to this')).toBeInTheDocument()
  })

  it.each([
    ['attack', '/coverage/attack', makeAttack([]), 'No techniques yet'],
    ['surfaces', '/coverage/surfaces', makeSurfaces([]), 'No attack surfaces yet'],
    ['scenarios', '/scenarios', { items: [] }, 'No scenarios yet'],
    ['lists', '/reference-lists', { items: [] }, 'No lists yet'],
  ])('tab %s: says when there is nothing', async (tab, path, body, text) => {
    packs()
    get(path, body)
    enter(`/detection?tab=${tab}`)
    expect(await screen.findByText(text)).toBeInTheDocument()
  })
})

describe('ATT&CK coverage', () => {
  const cell = async (name: string) =>
    (await screen.findByRole('link', { name })).closest('li') as HTMLElement

  it("TEL-06-T02 shows the techniques covered against the report's top techniques", async () => {
    attack()
    enter('/detection')
    expect(
      await screen.findByRole('group', { name: 'Top techniques from the report' }),
    ).toHaveTextContent('1 of 4 covered')
    expect(screen.getByRole('group', { name: 'All techniques' })).toHaveTextContent(
      '1 of 5 covered',
    )
    // The ones to work on are named, the covered one is not among them.
    const open = screen.getByRole('list', { name: 'Top techniques not covered' })
    expect(within(open).getAllByRole('listitem')).toHaveLength(3)
    expect(open).not.toHaveTextContent('T1078')
  })

  it('never says covered for no logs, switched off or no rule, and says each in words', async () => {
    attack()
    enter('/detection')
    const covered = await cell('T1078 Valid Accounts')
    expect(covered).toHaveTextContent('Covered')
    expect(covered).toHaveTextContent('DR-001')
    expect(covered).toHaveTextContent('DR-008 (off)')
    const shapes = [covered.querySelector('svg')!.outerHTML]
    for (const [name, word] of [
      ['T1562 Impair Defenses', 'No logs'],
      ['T1621 MFA Request Generation', 'Switched off'],
      ['T1490 Inhibit System Recovery', 'No rule'],
    ] as const) {
      const item = await cell(name)
      expect(item).toHaveTextContent(word)
      expect(item).not.toHaveTextContent(/covered/i)
      shapes.push(item.querySelector('svg')!.outerHTML)
    }
    // Four statuses, four shapes: not told apart by colour alone.
    expect(new Set(shapes).size).toBe(4)
    expect(await cell('T1562 Impair Defenses')).toHaveTextContent('Missing: Cloud audit, Endpoint')
  })

  it("groups by tactic in the order of an attack, the report's techniques first", async () => {
    attack()
    enter('/detection')
    const matrix = await screen.findByRole('region', { name: 'Techniques by tactic' })
    expect(
      within(matrix)
        .getAllByRole('heading')
        .map((h) => h.textContent),
    ).toEqual(['Initial Access', 'Defense Evasion', 'Credential Access', 'Impact'])
    const first = within(matrix).getByRole('list', { name: 'Initial Access' })
    expect(
      within(first)
        .getAllByRole('link')
        .map((l) => l.textContent),
    ).toEqual(['T1078 Valid Accounts', 'T1189 Drive-by Compromise'])
    expect((await cell('T1078 Valid Accounts')).textContent).toContain('In the report')
  })

  it('filters by status and by the report, and keeps both in the address', async () => {
    attack()
    const user = userEvent.setup()
    enter('/detection')
    const gap = await screen.findByRole('button', { name: /^No rule 2/ })
    await user.click(gap)
    expect(gap).toHaveAttribute('aria-pressed', 'true')
    const matrix = screen.getByRole('region', { name: 'Techniques by tactic' })
    expect(within(matrix).getAllByRole('link')).toHaveLength(2)
    await user.click(screen.getByRole('checkbox', { name: /Only the report/ }))
    expect(within(matrix).getAllByRole('link')).toHaveLength(1)
    await user.click(gap)
    expect(gap).toHaveAttribute('aria-pressed', 'false')
    expect(within(matrix).getAllByRole('link')).toHaveLength(4)
  })

  it('tells staff when the figures take every organization together', async () => {
    attack()
    const user = userEvent.setup()
    enter('/detection', 'analyst')
    expect(await screen.findByText(/all organizations together/)).toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Organization'), 'org-a')
    expect(await screen.findByRole('group', { name: 'All techniques' })).toBeInTheDocument()
    expect(screen.queryByText(/all organizations together/)).not.toBeInTheDocument()
  })

  it('says so when a filter leaves nothing', async () => {
    attack(makeAttack([makeTechnique('T1078')]))
    enter('/detection?status=gap')
    expect(await screen.findByText('No techniques match')).toBeInTheDocument()
  })

  it('opens a technique: its rules, the missing logs and where to connect them', async () => {
    attack()
    const user = userEvent.setup()
    enter('/detection')
    const link = await screen.findByRole('link', { name: 'T1562 Impair Defenses' })
    link.focus()
    await user.keyboard('{Enter}')
    const drawer = await screen.findByRole('dialog', { name: 'T1562 Impair Defenses' })
    expect(drawer).toHaveTextContent('none of the logs they read has arrived in the last 30 days')
    const rules = within(drawer).getByRole('table', { name: 'Rules' })
    expect(rules).toHaveTextContent('DR-016')
    expect(rules).toHaveTextContent('Logging disabled')
    expect(rules).toHaveTextContent('on')
    expect(within(drawer).getByRole('list', { name: 'Missing logs' })).toHaveTextContent(
      'Cloud audit',
    )
    expect(within(drawer).getByRole('link', { name: 'Open Collectors' })).toHaveAttribute(
      'href',
      '/collectors',
    )
    await user.keyboard('{Escape}')
    await waitFor(() => expect(link).toHaveFocus())
  })

  it('names your own rules that count for no technique', async () => {
    attack({ ...attackExample(), rules_without_technique: ['ORG-001', LONG] })
    enter('/detection')
    expect(await screen.findByText(/2 of your own rules name no technique/)).toHaveTextContent(
      'ORG-001',
    )
  })

  it('shows text from rules as text', async () => {
    attack(makeAttack([makeTechnique('T1', { name: HOSTILE, tactic: LONG })]))
    const { container } = enter('/detection')
    expect(await screen.findByRole('link', { name: `T1 ${HOSTILE}` })).toBeInTheDocument()
    expect(container.querySelector('img[src="x"]')).toBeNull()
  })
})

describe('attack surfaces', () => {
  it('TEL-07-T02 flags cloud as a blind spot when no cloud logs came in', async () => {
    get(
      '/coverage/surfaces',
      makeSurfaces([
        makeSurface('identity'),
        blind('cloud', { rules: 4 }),
        blind('email', { rules: 0 }),
      ]),
    )
    packs()
    enter('/detection?tab=surfaces')
    const blindSpots = await screen.findByRole('region', { name: 'Blind spots' })
    const cloud = within(blindSpots).getByRole('listitem', { name: 'Cloud' })
    expect(cloud).toHaveTextContent('4 rules are waiting for these logs')
    await waitFor(() => expect(cloud).toHaveTextContent('AWS CloudTrail'))
    expect(within(cloud).getByRole('link', { name: /Collectors/ })).toHaveAttribute(
      'href',
      '/collectors',
    )
    expect(within(blindSpots).queryByRole('listitem', { name: 'Identity' })).toBeNull()

    expect(screen.getByRole('meter', { name: 'Coverage score' })).toHaveAttribute(
      'aria-valuenow',
      '33',
    )
    expect(screen.getByText('1 of 3 surfaces send logs')).toBeInTheDocument()
    const row = within(screen.getByRole('table', { name: 'Attack surfaces' })).getByRole('row', {
      name: /^Cloud/,
    })
    expect(row).toHaveTextContent('Blind spot')
    // There is no pack that brings mail logs in, so none is promised.
    expect(within(blindSpots).getByRole('listitem', { name: 'Email' })).toHaveTextContent(
      'No pack brings these logs in yet',
    )
  })

  it('says when something is connected but silent', async () => {
    get(
      '/coverage/surfaces',
      makeSurfaces([blind('identity', { last_event_at: '2026-01-01T00:00:00Z' })]),
    )
    packs()
    enter('/detection?tab=surfaces')
    const item = await screen.findByRole('listitem', { name: 'Identity' })
    await waitFor(() => expect(item).toHaveTextContent('Okta System Log is connected but silent'))
  })

  it('does not claim there is no pack when the packs could not be read', async () => {
    get('/coverage/surfaces', makeSurfaces([blind('cloud')]))
    server.use(http.get(`${API}/collector-packs`, () => error(500, 'internal', 'broken')))
    enter('/detection?tab=surfaces')
    const item = await screen.findByRole('listitem', { name: 'Cloud' })
    expect(item).toHaveTextContent('Cloud audit')
    expect(item).not.toHaveTextContent('No pack')
  })

  it('says when there is no blind spot', async () => {
    get('/coverage/surfaces', makeSurfaces([makeSurface('identity')]))
    packs()
    enter('/detection?tab=surfaces')
    expect(await screen.findByText('No blind spots: every surface sends logs.')).toBeInTheDocument()
  })
})

describe('scenarios', () => {
  const replays = (body: ReplayResult) => {
    const calls: (string | null)[] = []
    server.use(
      http.post(`${API}/scenarios/:id/replay`, ({ request }) => {
        calls.push(request.headers.get('X-Organization'))
        return HttpResponse.json(body)
      }),
    )
    return calls
  }
  const card = async (id: string) => screen.findByRole('region', { name: new RegExp(`^${id}`) })
  const open = async (id: string, role?: 'analyst' | 'viewer' | 'enterprise') => {
    scenarios()
    enter('/detection?tab=scenarios', role)
    return card(id)
  }

  it('lists the twelve with what they expect', async () => {
    const first = await open('SC-01')
    expect(screen.getAllByRole('button', { name: /^Replay SC-/ })).toHaveLength(12)
    expect(first).toHaveTextContent('OAuth integration token abuse')
    expect(first).toHaveTextContent('DR-030')
    expect(await card('SC-12')).toHaveTextContent('It passes when nothing high or critical fires')
  })

  it('PLT-04-T01 replays SC-01: the expected rules, and their alerts by minute', async () => {
    replays(makeReplay())
    const user = userEvent.setup()
    const box = await open('SC-01')
    const button = within(box).getByRole('button', { name: 'Replay SC-01' })
    await user.click(button)
    expect(await within(box).findByText('Passed')).toBeInTheDocument()
    expect(button).toHaveFocus()
    const rules = within(box).getByRole('list', { name: 'Rules' })
    expect(within(rules).getAllByText('Fired')).toHaveLength(4)
    const chart = within(box).getByRole('img', { name: /^Alerts by minute/ })
    expect(chart).toHaveAccessibleName(/4 alerts from 4 rules.*first at 0 min.*last at 45 min/i)
    await user.click(within(box).getByText('Show as a table'))
    const rows = within(within(box).getByRole('table', { name: 'Alerts by minute' })).getAllByRole(
      'row',
    )
    expect(rows).toHaveLength(5)
    expect(rows[2]).toHaveTextContent('12.5')
    expect(rows[4]).toHaveTextContent('DR-013 saw something')
  })

  it('shows what is under the pointer', async () => {
    replays(makeReplay())
    const user = userEvent.setup()
    const box = await open('SC-01')
    await user.click(within(box).getByRole('button', { name: 'Replay SC-01' }))
    const marks = await waitFor(() => {
      const found = box.querySelectorAll('[data-mark]')
      expect(found).toHaveLength(4)
      return found
    })
    expect(box.querySelector('[data-tooltip]')).toBeNull()
    await user.hover(marks[1]!)
    expect(box.querySelector('[data-tooltip]')).toHaveTextContent(/12.5 min.*Rule DR-030/)
    await user.unhover(marks[1]!)
    expect(box.querySelector('[data-tooltip]')).toBeNull()
  })

  it('PLT-04-T03 shows a missed and an unexpected rule, and the score', async () => {
    replays(
      makeReplay({
        passed: false,
        fired_rules: ['DR-004', 'DR-001'],
        missed_rules: ['DR-005', 'DR-013', 'DR-030'],
        unexpected_rules: ['DR-001'],
        true_positives: 1,
        false_positives: 1,
        false_negatives: 3,
        precision: 0.5,
        recall: 0.25,
        alerts: [
          makeReplayAlert('DR-004', 0),
          makeReplayAlert('DR-001', 90, { expected: false, rule_name: 'Impossible travel login' }),
        ],
      }),
    )
    const user = userEvent.setup()
    const box = await open('SC-01')
    await user.click(within(box).getByRole('button', { name: 'Replay SC-01' }))
    expect(await within(box).findByText('Failed')).toBeInTheDocument()
    expect(within(box).getByRole('group', { name: 'Precision' })).toHaveTextContent('50%')
    expect(within(box).getByRole('group', { name: 'Recall' })).toHaveTextContent('25%')
    const rules = within(box).getByRole('list', { name: 'Rules' })
    expect(within(rules).getAllByText('Missed')).toHaveLength(3)
    expect(within(rules).getByText('Not expected').closest('li')).toHaveTextContent('DR-001')
  })

  it('a variant that fires counts for the rule it belongs to, and is not shown as quiet', async () => {
    replays(
      makeReplay({
        expected_rules: ['DR-013', 'DR-016', 'DR-017'],
        fired_rules: ['DR-013', 'DR-016'],
        missed_rules: ['DR-013', 'DR-017'],
        passed: false,
        // Alerts are counted here, and several can come from one rule.
        true_positives: 5,
        false_positives: 1,
        false_negatives: 2,
        precision: 5 / 6,
        recall: 1 / 3,
        alerts: [
          makeReplayAlert('DR-016B', 5, { rule_name: 'Logging switched off in the cloud' }),
          // Fired, but not on the attack: still missed, and its row is there only once.
          makeReplayAlert('DR-013', 9, { expected: false }),
        ],
      }),
    )
    const user = userEvent.setup()
    const box = await open('SC-01')
    await user.click(within(box).getByRole('button', { name: 'Replay SC-01' }))
    const chart = await within(box).findByRole('img', { name: /^Alerts by minute/ })
    const rows = [...chart.querySelectorAll('[data-row]')].map((row) => row.textContent)
    expect(rows).toEqual(['DR-016B', 'DR-013', 'DR-017missed'])
    const rules = within(within(box).getByRole('list', { name: 'Rules' })).getAllByRole('listitem')
    expect(rules.map((li) => li.textContent)).toEqual([
      'MissedDR-013 Rule DR-013',
      'FiredDR-016 as DR-016B, Logging switched off in the cloud',
      'MissedDR-017 ',
    ])
    expect(within(box).getByRole('group', { name: 'Recall' })).toHaveTextContent(
      '1 of 3 expected rules saw the attack',
    )
    expect(within(box).getByRole('group', { name: 'Precision' })).toHaveTextContent(
      '5 of 6 alerts were about the attack',
    )
  })

  it('PLT-04-T02 SC-12 passes when nothing high fires, and nothing is not zero', async () => {
    replays(
      makeReplay({
        scenario_id: 'SC-12',
        expected_rules: [],
        fired_rules: [],
        true_positives: 0,
        precision: null,
        recall: null,
        alerts: [],
      }),
    )
    const user = userEvent.setup()
    const box = await open('SC-12')
    await user.click(within(box).getByRole('button', { name: 'Replay SC-12' }))
    expect(await within(box).findByText('Passed')).toBeInTheDocument()
    expect(box).toHaveTextContent('Nothing high or critical fired on ordinary work')
    expect(within(box).getByRole('group', { name: 'Precision' })).toHaveTextContent('Nothing fired')
    expect(within(box).getByRole('group', { name: 'Recall' })).toHaveTextContent(
      'Nothing was expected',
    )
    expect(box).not.toHaveTextContent('0%')
    expect(box).not.toHaveTextContent('0 of 0')
    expect(within(box).queryByRole('img', { name: /^Alerts by minute/ })).toBeNull()
  })

  it('says why a replay was refused and lets you try again', async () => {
    server.use(
      http.post(`${API}/scenarios/:id/replay`, () => error(404, 'not_found', 'No such scenario')),
    )
    const user = userEvent.setup()
    const box = await open('SC-01')
    await user.click(within(box).getByRole('button', { name: 'Replay SC-01' }))
    expect(await within(box).findByRole('alert')).toHaveTextContent('No such scenario')
    replays(makeReplay())
    await user.click(within(box).getByRole('button', { name: 'Replay SC-01' }))
    expect(await within(box).findByText('Passed')).toBeInTheDocument()
  })

  const PLAY = 'Play into this organization: SC-01'
  const played = (body: Partial<ScenarioPlay> = {}) => {
    const calls: (string | null)[] = []
    server.use(
      http.post(`${API}/scenarios/:id/play`, ({ request }) => {
        calls.push(request.headers.get('X-Organization'))
        return HttpResponse.json({
          scenario_id: 'SC-01',
          events: 240,
          new_alerts: 4,
          incident_ids: [uid(1), uid(2)],
          ...body,
        })
      }),
    )
    return calls
  }

  it('plays only after a confirmation, then links to the incidents', async () => {
    const calls = played()
    const user = userEvent.setup()
    const box = await open('SC-01')
    await user.click(within(box).getByRole('button', { name: PLAY }))
    const dialog = await screen.findByRole('dialog')
    expect(dialog).toHaveTextContent('made-up events')
    expect(dialog).toHaveTextContent('Northwind Traders')
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    expect(calls).toHaveLength(0)
    await user.click(within(box).getByRole('button', { name: PLAY }))
    await user.click(
      within(await screen.findByRole('dialog')).getByRole('button', { name: 'Add the events' }),
    )
    expect(
      await within(box).findByText(/Added 240 events, which raised 4 new alerts/),
    ).toBeVisible()
    expect(calls).toHaveLength(1)
    const links = within(within(box).getByRole('list', { name: 'Incidents' })).getAllByRole('link')
    expect(links.map((l) => l.getAttribute('href'))).toEqual([
      `/incidents?incident=${uid(1)}`,
      `/incidents?incident=${uid(2)}`,
    ])
    await waitFor(() => expect(within(box).getByRole('button', { name: PLAY })).toHaveFocus())
  })

  it('says when playing opened no incident', async () => {
    played({ new_alerts: 0, incident_ids: [] })
    const user = userEvent.setup()
    const box = await open('SC-01')
    await user.click(within(box).getByRole('button', { name: PLAY }))
    await user.click(await screen.findByRole('button', { name: 'Add the events' }))
    expect(await within(box).findByText(/No incident was opened or extended/)).toBeInTheDocument()
  })

  it('shows a refusal, such as real-data mode, in the dialog', async () => {
    server.use(
      http.post(`${API}/scenarios/:id/play`, () => error(409, 'conflict', 'Real-data mode is on')),
    )
    const user = userEvent.setup()
    const box = await open('SC-01')
    await user.click(within(box).getByRole('button', { name: PLAY }))
    const dialog = await screen.findByRole('dialog')
    await user.click(within(dialog).getByRole('button', { name: 'Add the events' }))
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('Real-data mode is on')
  })

  it('needs one organization for staff, and names it in the request', async () => {
    const calls = played()
    const replayed = replays(makeReplay())
    const user = userEvent.setup()
    const box = await open('SC-01', 'analyst')
    expect(within(box).getByRole('button', { name: PLAY })).toBeDisabled()
    expect(
      screen.getByText('Choose an organization at the top to play a scenario into it.'),
    ).toBeInTheDocument()
    await user.click(within(box).getByRole('button', { name: 'Replay SC-01' }))
    expect(await within(box).findByText('Passed')).toBeInTheDocument()
    expect(replayed).toEqual([null])

    await user.selectOptions(screen.getByLabelText('Organization'), 'org-b')
    const again = await card('SC-01')
    await user.click(within(again).getByRole('button', { name: PLAY }))
    expect(await screen.findByRole('dialog')).toHaveTextContent('Contoso Health')
    await user.click(screen.getByRole('button', { name: 'Add the events' }))
    await waitFor(() => expect(calls).toEqual(['org-b']))
  })

  it('has no play button without the right to write events', async () => {
    const box = await open('SC-01', 'viewer')
    expect(within(box).getByRole('button', { name: 'Replay SC-01' })).toBeEnabled()
    expect(screen.queryByRole('button', { name: /^Play/ })).not.toBeInTheDocument()
  })
})

describe('lists', () => {
  const serve = (start: ReferenceEntry[] = []) => {
    let entries = [...start]
    const calls: { method: string; organization: string | null; body?: ReferenceEntryCreate }[] = []
    server.use(
      http.get(`${API}/reference-lists`, () => HttpResponse.json({ items: sixLists(entries) })),
      http.post(`${API}/reference-lists/:name/entries`, async ({ request, params }) => {
        const body = (await request.json()) as ReferenceEntryCreate
        calls.push({ method: 'POST', organization: request.headers.get('X-Organization'), body })
        if (entries.some((e) => e.value === body.value))
          return error(409, 'conflict', 'Already on the list')
        const entry = makeEntry(entries.length + 50, {
          ...body,
          list_name: params.name as ReferenceList['name'],
        })
        entries.push(entry)
        return HttpResponse.json(entry, { status: 201 })
      }),
      http.delete(`${API}/reference-lists/:name/entries/:id`, ({ request, params }) => {
        calls.push({ method: 'DELETE', organization: request.headers.get('X-Organization') })
        entries = entries.filter((e) => e.id !== params.id)
        return new HttpResponse(null, { status: 204 })
      }),
    )
    return calls
  }
  const list = (name: string) => screen.findByRole('region', { name })

  it('shows what each list is for, and built-in values apart from your own', async () => {
    serve([makeEntry(1, { list_name: 'trusted_domains', value: 'partner.example' })])
    enter('/detection?tab=lists')
    const domains = await list('Trusted domains')
    expect(domains).toHaveTextContent('What goes in trusted_domains.')
    expect(within(domains).getByRole('list', { name: 'Built in' })).toHaveTextContent('github.com')
    const own = within(domains).getByRole('table', { name: 'Your own: Trusted domains' })
    expect(own).toHaveTextContent('partner.example')
    expect(own).not.toHaveTextContent('github.com')
    // A built-in value cannot be removed, so there is no button for it.
    expect(within(domains).getAllByRole('button', { name: /^Remove/ })).toHaveLength(1)
    expect(await list('Breached accounts')).toHaveTextContent('Nothing of your own yet')
  })

  it('marks what has expired and what has not started, with times in your zone', async () => {
    const entry = { list_name: 'approved_changes' } as const
    serve([
      makeEntry(1, { ...entry, value: 'old', ends_at: '2020-01-02T10:00:00Z' }),
      makeEntry(2, { ...entry, value: 'later', starts_at: '2999-01-01T10:00:00Z' }),
      makeEntry(3, { ...entry, value: 'current', scope: 'host-9' }),
    ])
    enter('/detection?tab=lists')
    const changes = await list('Approved changes')
    const row = (name: string) => within(changes).getByRole('row', { name: new RegExp(`^${name}`) })
    expect(row('old')).toHaveTextContent('Expired')
    expect(row('later')).toHaveTextContent('Not started')
    expect(row('current')).toHaveTextContent('In use')
    expect(row('current')).toHaveTextContent('No time limit')
    expect(row('current')).toHaveTextContent('host-9')
    expect(row('old')).toHaveTextContent('Everywhere')
    expect(screen.getByText(/Times are in your time zone/)).toBeInTheDocument()
  })

  it('adds an entry with a device and a time limit, sent as UTC', async () => {
    const calls = serve()
    const user = userEvent.setup()
    enter('/detection?tab=lists')
    const windows = await list('Maintenance windows')
    const add = within(windows).getByRole('button', { name: 'Add to Maintenance windows' })
    await user.click(add)
    const dialog = await screen.findByRole('dialog')
    await user.click(within(dialog).getByRole('button', { name: 'Add' }))
    expect(within(dialog).getByLabelText('Account or device')).toHaveFocus()
    expect(calls).toHaveLength(0)
    await user.type(within(dialog).getByLabelText('Account or device'), ' backup-* ')
    await user.type(within(dialog).getByLabelText('Only on this device (optional)'), 'host-1')
    const from = within(dialog).getByLabelText('From (optional)')
    const until = within(dialog).getByLabelText('Until (optional)')
    await user.type(from, '2026-12-01T10:00')
    await user.type(until, '2026-11-01T10:00')
    await user.click(within(dialog).getByRole('button', { name: 'Add' }))
    expect(within(dialog).getByText('The end is before the start.')).toBeInTheDocument()
    expect(calls).toHaveLength(0)
    await user.clear(until)
    await user.type(until, '2026-12-02T10:00')
    await user.click(within(dialog).getByRole('button', { name: 'Add' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(calls[0]!.body).toEqual({
      value: 'backup-*',
      scope: 'host-1',
      starts_at: new Date('2026-12-01T10:00').toISOString(),
      ends_at: new Date(new Date('2026-12-02T10:01').getTime() - 1).toISOString(),
    })
    expect(within(windows).getByRole('row', { name: /^backup-\*/ })).toBeInTheDocument()
    expect(within(windows).getByRole('status')).toHaveTextContent('Added backup-*')
    await waitFor(() => expect(add).toHaveFocus())
  }, 15_000)

  it('keeps what was typed when the value is already on the list', async () => {
    serve([makeEntry(1, { value: 'anydesk' })])
    const user = userEvent.setup()
    enter('/detection?tab=lists')
    await user.click(await screen.findByRole('button', { name: 'Add to Approved remote tools' }))
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('Tool name'), 'anydesk{Enter}')
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('Already on the list')
    expect(within(dialog).getByLabelText('Tool name')).toHaveValue('anydesk')
  })

  it('says how values are matched: a * for most lists, hosts below it for domains', async () => {
    serve()
    const user = userEvent.setup()
    enter('/detection?tab=lists')
    await user.click(await screen.findByRole('button', { name: 'Add to Breached accounts' }))
    const account = screen.getByLabelText('Account')
    expect(account).toHaveAccessibleDescription(/\* at the end matches any ending/)
    await user.type(account, '*')
    expect(account).toHaveAccessibleDescription(/matches every value/)
    await user.keyboard('{Escape}')
    await user.click(screen.getByRole('button', { name: 'Add to Trusted domains' }))
    // The server takes no * for a domain, so none may be suggested.
    const domain = screen.getByLabelText('Domain')
    expect(domain).toHaveAccessibleDescription(/Hosts below it are covered too/)
    expect(domain).not.toHaveAccessibleDescription(/any ending/)
  })

  it('removes an entry after a confirmation, and keeps the keyboard in place', async () => {
    const calls = serve([makeEntry(1, { value: 'anydesk' })])
    const user = userEvent.setup()
    enter('/detection?tab=lists')
    await user.click(await screen.findByRole('button', { name: 'Remove anydesk' }))
    const dialog = await screen.findByRole('dialog')
    expect(calls).toHaveLength(0)
    await user.click(within(dialog).getByRole('button', { name: 'Remove' }))
    await waitFor(() =>
      expect(screen.queryByRole('button', { name: 'Remove anydesk' })).not.toBeInTheDocument(),
    )
    expect(calls).toEqual([{ method: 'DELETE', organization: 'org-a' }])
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Add to Approved remote tools' })).toHaveFocus(),
    )
  })

  it('asks staff to choose an organization before adding or removing', async () => {
    const calls = serve([makeEntry(1, { value: 'anydesk', organization_id: 'org-b' })])
    const user = userEvent.setup()
    enter('/detection?tab=lists', 'analyst')
    expect(await screen.findByRole('row', { name: /^anydesk/ })).toHaveTextContent('Contoso Health')
    expect(screen.getByRole('button', { name: 'Add to Trusted domains' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Remove anydesk' })).toBeDisabled()
    expect(
      screen.getByText(
        'Choose an organization at the top to add to its lists or remove from them.',
      ),
    ).toBeInTheDocument()

    await user.selectOptions(screen.getByLabelText('Organization'), 'org-b')
    await waitFor(() =>
      expect(screen.getByRole('button', { name: 'Remove anydesk' })).toBeEnabled(),
    )
    await user.click(screen.getByRole('button', { name: 'Remove anydesk' }))
    await user.click(
      within(await screen.findByRole('dialog')).getByRole('button', { name: 'Remove' }),
    )
    await waitFor(() => expect(calls).toEqual([{ method: 'DELETE', organization: 'org-b' }]))
  })

  it('is read-only without lists.manage', async () => {
    serve([makeEntry(1, { value: 'anydesk' })])
    enter('/detection?tab=lists', 'viewer')
    expect(await screen.findByRole('row', { name: /^anydesk/ })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^(Add to|Remove)/ })).not.toBeInTheDocument()
  })

  it('shows long and hostile values as text', async () => {
    serve([makeEntry(1, { value: HOSTILE, note: LONG })])
    const { container } = enter('/detection?tab=lists')
    expect(await screen.findByText(HOSTILE)).toHaveClass('wrap-anywhere')
    expect(screen.getByText(LONG)).toHaveClass('wrap-anywhere')
    expect(container.querySelector('img[src="x"]')).toBeNull()
  })
})

describe('accessibility', () => {
  afterEach(() => {
    delete document.documentElement.dataset.theme
  })

  it.each(['light', 'dark'])(
    'has no axe violations on any tab in the %s theme',
    async (theme) => {
      document.documentElement.dataset.theme = theme
      attack()
      get('/coverage/surfaces', makeSurfaces([makeSurface('identity'), blind('cloud')]))
      packs()
      scenarios()
      get('/reference-lists', {
        items: sixLists([makeEntry(1), makeEntry(2, { ends_at: '2020-01-01T00:00:00Z' })]),
      })
      server.use(http.post(`${API}/scenarios/:id/replay`, () => HttpResponse.json(makeReplay())))
      const user = userEvent.setup()
      const { container } = enter('/detection')
      await screen.findByRole('region', { name: 'Techniques by tactic' })
      expect(await axe(container)).toHaveNoViolations()
      await user.click(screen.getByRole('tab', { name: 'Attack surfaces' }))
      await screen.findByRole('region', { name: 'Blind spots' })
      expect(await axe(container)).toHaveNoViolations()
      await user.click(screen.getByRole('tab', { name: 'Scenarios' }))
      await user.click(await screen.findByRole('button', { name: 'Replay SC-01' }))
      await screen.findByText('Passed')
      expect(await axe(container)).toHaveNoViolations()
      await user.click(screen.getByRole('tab', { name: 'Lists' }))
      await user.click(await screen.findByRole('button', { name: 'Add to Trusted domains' }))
      expect(await axe(await screen.findByRole('dialog'))).toHaveNoViolations()
      await user.keyboard('{Escape}')
      expect(await axe(container)).toHaveNoViolations()
    },
    20_000,
  )
})

describe('text', () => {
  it('never rounds a share up to all, and nothing is not zero', () => {
    expect(shareText(1, 'none')).toBe('100%')
    expect(shareText(0.9996, 'none')).toBe('99.9%')
    expect(shareText(0.29, 'none')).toBe('29%')
    expect(shareText(2 / 3, 'none')).toBe('66.6%')
    expect(shareText(0, 'none')).toBe('0%')
    expect(shareText(null, 'none')).toBe('none')
  })

  it('makes an axis with round steps that holds every alert', () => {
    expect(scaleFor([0, 45])).toEqual({ min: 0, max: 45, ticks: [0, 15, 30, 45] })
    expect(scaleFor([0])).toEqual({ min: 0, max: 1, ticks: [0, 1] })
    expect(scaleFor([-20, 30]).min).toBeLessThanOrEqual(-20)
    const months = scaleFor([0, 130_000])
    expect(months.max).toBeGreaterThanOrEqual(130_000)
    expect(months.ticks.length).toBeLessThanOrEqual(5)
  })

  it('knows when an entry applies', () => {
    const now = Date.parse('2026-06-01T12:00:00Z')
    const at = (starts_at: string | null, ends_at: string | null) =>
      entryState({ starts_at, ends_at }, now)
    expect(at(null, null)).toBe('active')
    expect(at(null, '2026-06-01T11:59:59Z')).toBe('expired')
    expect(at('2026-06-02T00:00:00Z', null)).toBe('waiting')
    expect(at('2026-06-01T00:00:00Z', '2026-06-02T00:00:00Z')).toBe('active')
  })
})
