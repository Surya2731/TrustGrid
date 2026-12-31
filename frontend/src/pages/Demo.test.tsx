import { act, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { delay, http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type { DemoRun, DemoState } from '@/api/platform'
import { makeReplay, makeReplayAlert, twelveScenarios } from '@/test/detection'
import { makeUser } from '@/test/fixtures'
import { makeDetail, makePage, uid } from '@/test/incidents'
import { DEMO_ORG, makeDemoRun, makeDemoState } from '@/test/platform'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'

const STEP = 4000 // how long one step takes at normal speed

/** `slow` answers later than the rest once the demo was reset. A real server never answers all at
 *  once, and which answer comes first decides what is still on the screen for the others. */
const serve = ({
  state = makeDemoState(),
  run = makeDemoRun(),
  slow = '',
  after = {},
}: { state?: DemoState; run?: DemoRun; slow?: string; after?: Partial<DemoState> } = {}) => {
  let emptied = false
  let now: DemoState = state
  const calls: { path: string; body: unknown; organization: string | null }[] = []
  const incidentsReadIn: (string | null)[] = []
  const note = async (request: Request) => {
    const text = await request.text()
    calls.push({
      path: new URL(request.url).pathname.replace(API, ''),
      body: text ? JSON.parse(text) : null,
      organization: request.headers.get('X-Organization'),
    })
  }
  server.use(
    http.get(`${API}/organizations`, () =>
      HttpResponse.json({
        items: [
          { id: 'org-a', name: 'Northwind Traders', active: true, identities: 1, created_at: null },
          ...(now.organization_id
            ? [
                {
                  id: DEMO_ORG,
                  name: 'Guided demo',
                  active: true,
                  identities: 1,
                  created_at: null,
                },
              ]
            : []),
        ],
        total: 2,
      }),
    ),
    ...overviewHandlers(),
    http.get(`${API}/scenarios`, async () => {
      if (emptied && slow === 'scenarios') await delay(400)
      return HttpResponse.json({ items: twelveScenarios() })
    }),
    http.get(`${API}/demo`, async () => {
      if (emptied && slow === 'demo') await delay(400)
      return HttpResponse.json(now)
    }),
    http.post(`${API}/demo/start`, async ({ request }) => {
      await note(request)
      now = run.state
      return HttpResponse.json(run)
    }),
    http.post(`${API}/demo/reset`, async ({ request }) => {
      await note(request)
      now = makeDemoState(after)
      emptied = true
      return HttpResponse.json(now)
    }),
    http.get(`${API}/incidents`, () => HttpResponse.json(makePage([], new URLSearchParams()))),
    http.get(`${API}/incidents/:id/assignees`, () => HttpResponse.json([])),
    http.get(`${API}/incidents/:id`, ({ request, params }) => {
      incidentsReadIn.push(request.headers.get('X-Organization'))
      return HttpResponse.json(makeDetail(1, { id: String(params.id) }))
    }),
  )
  return { calls, incidentsReadIn }
}

const open = async (data: Parameters<typeof serve>[0] = {}) => {
  signedInAs(makeUser('analyst'))
  const backend = serve(data)
  const app = renderApp('/demo')
  await screen.findByLabelText('Scenario')
  return { ...app, ...backend }
}
const start = async (data: Parameters<typeof serve>[0] = {}) => {
  const app = await open(data)
  await userEvent.click(screen.getByRole('button', { name: 'Start' }))
  await player()
  return app
}
const player = () => screen.findByRole('region', { name: /^Walkthrough/ })
const pass = (ms: number) => act(() => vi.advanceTimersByTime(ms))
const press = (name: string | RegExp) => userEvent.click(screen.getByRole('button', { name }))
const clock = () => screen.getByTestId('clock').textContent
const steps = () =>
  within(screen.getByRole('list', { name: 'What happened, newest first' }))
    .getAllByRole('listitem')
    .map((item) => item.textContent)
const spoken = () => screen.getByTestId('announcer').textContent

const reducedMotion = () =>
  vi.spyOn(window, 'matchMedia').mockImplementation(
    (query) =>
      ({
        matches: query.includes('reduce'),
        media: query,
        addEventListener: () => {},
        removeEventListener: () => {},
      }) as unknown as MediaQueryList,
  )

beforeEach(() => {
  // Only the clock of the walkthrough: everything else goes on by itself.
  vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] })
})
afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('guided demo', () => {
  it('UI-14-T01 plays SC-01, and each alert appears at its minute', async () => {
    const { calls } = await start()
    expect(calls).toEqual([
      { path: '/demo/start', body: { scenario_id: 'SC-01' }, organization: null },
    ])
    expect(await player()).toHaveAccessibleName('Walkthrough: OAuth integration token abuse')
    expect(clock()).toBe('Minute 0')
    expect(steps()).toHaveLength(1)
    expect(steps()[0]).toContain('The attack begins')
    pass(STEP)
    expect(steps()).toHaveLength(2)
    expect(steps()[0]).toContain('Illicit OAuth consent grant')
    expect(screen.queryByText(/DR-030/)).not.toBeInTheDocument()
    pass(STEP / 2)
    expect(clock()).toBe('Minute 6')
    expect(steps()).toHaveLength(2)
    pass(STEP / 2)
    expect(clock()).toBe('Minute 12.5')
    expect(steps()).toHaveLength(3)
    expect(steps()[0]).toContain('DR-030')
    pass(STEP - 100)
    expect(steps()).toHaveLength(3)
    pass(100)
    expect(clock()).toBe('Minute 30')
    expect(steps()[0]).toContain('DR-005')
    pass(STEP)
    expect(clock()).toBe('Minute 45')
    expect(steps()).toHaveLength(5)
    expect(steps()[0]).toContain('DR-013')
    expect(await screen.findByRole('heading', { name: 'How it ended' })).toBeVisible()
  })

  it('says at each step what happens and what TRUSTGRID does', async () => {
    await start()
    pass(STEP)
    const [now] = steps()
    expect(now).toContain('What happens')
    expect(now).toContain('Somebody gives an app access')
    expect(now).toContain('What TRUSTGRID does')
    expect(now).toContain('raises a high alert about crm-connector')
  })

  it('draws a mark for an alert only once its minute has come', async () => {
    await start()
    const marks = () => screen.getByRole('img', { name: /minute/i }).querySelectorAll('[data-mark]')
    expect(marks()).toHaveLength(0)
    pass(2 * STEP)
    expect(marks()).toHaveLength(2)
    expect(screen.getByRole('img', { name: /minute/i })).toHaveAccessibleName(
      'Minute 12.5 of 45, 2 of 4 alerts so far',
    )
  })

  it('pauses and goes on', async () => {
    await start()
    pass(STEP)
    await press('Pause')
    pass(10 * STEP)
    expect(steps()).toHaveLength(2)
    const play = screen.getByRole('button', { name: 'Play' })
    expect(play).toHaveFocus()
    await userEvent.click(play)
    pass(STEP)
    expect(steps()).toHaveLength(3)
  })

  it('goes faster and slower', async () => {
    await start()
    await userEvent.selectOptions(screen.getByLabelText('Speed'), '2')
    pass(STEP / 2)
    expect(steps()).toHaveLength(2)
    await userEvent.selectOptions(screen.getByLabelText('Speed'), '0.5')
    pass(STEP)
    expect(steps()).toHaveLength(2)
    pass(STEP)
    expect(steps()).toHaveLength(3)
  })

  it('goes one step at a time, and then waits', async () => {
    await start()
    await press('Next step')
    expect(steps()).toHaveLength(2)
    pass(10 * STEP)
    expect(steps()).toHaveLength(2)
    expect(screen.getByRole('button', { name: 'Play' })).toBeVisible()
  })

  it('skips to the end, announces it once, and can be watched again', async () => {
    await start()
    await press('Skip to the end')
    expect(steps()).toHaveLength(5)
    expect(spoken()).toBe('The end. 4 alerts, 1 incident.')
    expect(screen.getByRole('heading', { name: 'How it ended' })).toHaveFocus()
    await press('Watch again')
    expect(steps()).toHaveLength(1)
    expect(clock()).toBe('Minute 0')
    pass(STEP)
    expect(steps()).toHaveLength(2)
  })

  it('announces each alert politely', async () => {
    await start()
    expect(screen.getByTestId('announcer')).toHaveAttribute('aria-live', 'polite')
    expect(spoken()).toBe('Minute 0. The attack begins.')
    pass(STEP)
    expect(spoken()).toBe('Minute 0. High alert: Illicit OAuth consent grant, about crm-connector.')
    const said = spoken()
    pass(STEP / 2) // the clock moves, but that is nothing to read out
    expect(spoken()).toBe(said)
  })

  it('moves the keyboard to the walkthrough when it starts', async () => {
    await start()
    expect(screen.getByRole('heading', { name: /^Walkthrough/ })).toHaveFocus()
  })

  it('steps without movement for people who asked for less of it', async () => {
    reducedMotion()
    await start()
    pass(STEP)
    pass(STEP / 2)
    expect(clock()).toBe('Minute 0') // it does not run between two steps
    pass(STEP / 2)
    expect(clock()).toBe('Minute 12.5')
    expect(steps()).toHaveLength(3)
  })

  it('shows alerts of the same minute as one step', async () => {
    const at = (id: string) => makeReplayAlert(id, 13.9)
    await start({
      run: makeDemoRun({ replay: makeReplay({ alerts: ['DR-001', 'DR-002'].map(at) }) }),
    })
    pass(STEP)
    expect(steps()).toHaveLength(2)
    expect(steps()[0]).toContain('DR-001')
    expect(steps()[0]).toContain('DR-002')
  })

  it('tells a false alarm from the attack, also one from before it', async () => {
    const alerts = [
      makeReplayAlert('DR-023', -2435, { entity: 'sharp', expected: false }),
      makeReplayAlert('DR-024', 0),
    ]
    const replay = makeReplay({ alerts, expected_rules: ['DR-023', 'DR-024'], false_positives: 1 })
    await start({ run: makeDemoRun({ replay }) })
    expect(steps()[0]).toContain('False alarm')
    expect(clock()).toBe('1 d 16 h before the attack')
    pass(STEP)
    expect(steps()[0]).toContain('The attack begins')
    pass(STEP)
    expect(steps()[0]).toContain('DR-024')
  })

  // As in SC-09: the plan names other rules, and these saw the attack all the same.
  it('does not call an alert false because the plan did not name its rule', async () => {
    const alerts = [
      makeReplayAlert('DR-009', 7, { severity: 'critical', expected: false }),
      makeReplayAlert('DR-028', 21),
    ]
    const replay = makeReplay({ alerts, expected_rules: ['DR-028'], false_positives: 0 })
    await start({ run: makeDemoRun({ replay }) })
    await press('Skip to the end')
    expect(steps().join()).not.toContain('False alarm')
    expect(steps().join()).not.toContain('ordinary work')
  })

  it('says so when it cannot tell which of the alerts was false', async () => {
    const alerts = ['DR-009', 'DR-011'].map((id, i) =>
      makeReplayAlert(id, i + 1, { expected: false }),
    )
    const replay = makeReplay({ alerts, expected_rules: ['DR-028'], false_positives: 1 })
    await start({ run: makeDemoRun({ replay }) })
    await press('Skip to the end')
    expect(steps()[0]).toContain('Not expected')
    expect(steps().join()).not.toContain('False alarm')
  })

  it('calls every alert of an ordinary week a false alarm', async () => {
    const alerts = [makeReplayAlert('DR-003B', 5481, { severity: 'low', expected: false })]
    const replay = makeReplay({
      scenario_id: 'SC-12',
      alerts,
      expected_rules: [],
      false_positives: 0,
    })
    await start({ run: makeDemoRun({ replay, incident_ids: [] }) })
    expect(steps()[0]).toContain('An ordinary week begins')
    await press('Skip to the end')
    expect(steps()[0]).toContain('False alarm')
  })

  it('has words of its own for a week without an attack', async () => {
    const alerts = [makeReplayAlert('DR-003B', 5481, { severity: 'low', expected: false })]
    const replay = makeReplay({ scenario_id: 'SC-12', alerts, expected_rules: [], recall: null })
    await start({ run: makeDemoRun({ replay }) })
    await press('Skip to the end')
    const text = (await player()).textContent
    expect(text).not.toMatch(/trace/)
    expect(text).not.toMatch(/first attack event|no attack|attack begins/)
    expect(text).toContain('Minutes after the first event')
    expect(steps()[0]).toContain('It is ordinary work, so nothing has to be done.')
  })

  it('says where the revocation plan is, in the organization of the demo', async () => {
    await start()
    await press('Skip to the end')
    const link = screen.getByRole('link', { name: 'Open the revocation plan' })
    await userEvent.click(link)
    expect(await screen.findByRole('heading', { name: 'Are we affected?', level: 1 })).toBeVisible()
    expect(screen.getByLabelText('Vendor, package, CVE or advisory id')).toHaveValue('SalesEngage')
    expect(screen.getByLabelText('Organization')).toHaveDisplayValue('Guided demo')
  })

  it('names no plan for a scenario that makes none', async () => {
    const scenario_id = 'SC-02'
    await start({ run: makeDemoRun({ replay: makeReplay({ scenario_id }) }) })
    await press('Skip to the end')
    expect(screen.queryByRole('link', { name: /revocation plan/ })).not.toBeInTheDocument()
  })

  it('does not call made-up incidents real', async () => {
    await start()
    await press('Skip to the end')
    expect((await player()).textContent).not.toMatch(/is real/)
    expect(await player()).toHaveTextContent('The data is made up')
  })

  it('tells days as days', async () => {
    const alerts = [makeReplayAlert('DR-027', 1405), makeReplayAlert('DR-018', 3015)]
    await start({ run: makeDemoRun({ replay: makeReplay({ alerts }) }) })
    await press('Skip to the end')
    expect(clock()).toBe('Minute 3,015 (2 d 2 h)')
  })

  it('has a story also when nothing fires', async () => {
    const replay = makeReplay({
      scenario_id: 'SC-12',
      alerts: [],
      expected_rules: [],
      recall: null,
    })
    await start({ run: makeDemoRun({ replay, incident_ids: [] }) })
    expect(steps()).toHaveLength(1)
    expect(await screen.findByText('No alerts, and no incident.')).toBeVisible()
  })

  it('names the rules that should have fired and did not', async () => {
    const replay = makeReplay({ passed: false, missed_rules: ['DR-013'] })
    await start({ run: makeDemoRun({ replay }) })
    await press('Skip to the end')
    expect(screen.getByText(/stayed quiet/)).toHaveTextContent('DR-013')
  })

  it("links to the real incidents, in the demo's own organization", async () => {
    const { incidentsReadIn } = await start({
      run: makeDemoRun({ incident_ids: [uid(1), uid(2)] }),
    })
    await press('Skip to the end')
    const links = within(screen.getByRole('list', { name: 'Incidents' })).getAllByRole('link')
    expect(links.map((l) => l.textContent)).toEqual([
      'Open incident 1 of 2',
      'Open incident 2 of 2',
    ])
    await userEvent.click(links[0]!)
    expect(await screen.findByRole('dialog')).toBeVisible()
    await waitFor(() => expect(incidentsReadIn.at(-1)).toBe(DEMO_ORG))
    expect(screen.getByLabelText('Organization')).toHaveDisplayValue('Guided demo')
  })

  it('leads back from an incident, to the organization that was chosen before', async () => {
    localStorage.setItem('tg.org', 'org-a')
    await start({ run: makeDemoRun({ incident_ids: [uid(1)] }) })
    await press('Skip to the end')
    await userEvent.click(screen.getByRole('link', { name: 'Open incident 1 of 1' }))
    const back = await screen.findByRole('link', { name: 'Back to the guided demo' })
    expect(screen.getByLabelText('Organization')).toHaveDisplayValue('Guided demo')
    await userEvent.click(back)
    expect(await screen.findByLabelText('Scenario')).toBeVisible()
    expect(screen.getByLabelText('Organization')).toHaveDisplayValue('Northwind Traders')
  })

  it('leads back only from an incident that was opened from the demo', async () => {
    signedInAs(makeUser('analyst'))
    serve({ state: makeDemoState({ organization_id: DEMO_ORG }) })
    renderApp(`/incidents?incident=${uid(1)}`)
    await waitFor(() =>
      expect(
        within(screen.getByRole('dialog')).getByRole('tab', { name: 'Summary' }),
      ).toBeVisible(),
    )
    expect(screen.queryByRole('link', { name: 'Back to the guided demo' })).not.toBeInTheDocument()
  })

  it('shows why a start was refused', async () => {
    await open()
    server.use(http.post(`${API}/demo/start`, () => error(409, 'conflict', 'Real-data mode is on')))
    await press('Start')
    expect(await screen.findByRole('alert')).toHaveTextContent('Real-data mode is on')
    expect(screen.queryByRole('region', { name: /^Walkthrough/ })).not.toBeInTheDocument()
  })

  it('offers nothing to press when the demo cannot run, and says why', async () => {
    signedInAs(makeUser('analyst'))
    serve({ state: makeDemoState({ available: false, reason: 'Real-data mode is on.' }) })
    renderApp('/demo')
    expect(await screen.findByText(/Real-data mode is on\./)).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Start' })).not.toBeInTheDocument()
  })
})

describe('reset', () => {
  const played = makeDemoState({ organization_id: DEMO_ORG, played: ['SC-01', 'SC-03'] })

  it('UI-14-T02 says exactly what is removed, and leaves a clean state', async () => {
    const { calls } = await start({ state: played, run: makeDemoRun({ state: played }) })
    await press('Reset the demo')
    const dialog = await screen.findByRole('dialog', { name: 'Reset the guided demo?' })
    expect(dialog).toHaveTextContent('SC-01')
    expect(dialog).toHaveTextContent('SC-03')
    for (const word of ['events', 'alerts', 'incidents', 'notes', 'runs', 'simulated', 'itself'])
      expect(dialog).toHaveTextContent(word)
    expect(dialog).toHaveTextContent('Guided demo')
    expect(dialog).toHaveTextContent('Nothing of any other organization is touched')
    expect(calls).toHaveLength(1)
    await userEvent.click(within(dialog).getByRole('button', { name: 'Remove it all' }))
    expect(await screen.findByText('The demo is empty again.')).toBeVisible()
    expect(calls.at(-1)).toMatchObject({ path: '/demo/reset', organization: null })
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(screen.queryByRole('region', { name: /^Walkthrough/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Reset the demo' })).not.toBeInTheDocument()
    expect(screen.queryByText(/Played so far/)).not.toBeInTheDocument()
    expect(screen.getByLabelText('Scenario')).toHaveFocus()
  })

  // The way back from an incident: the demo's organization is still chosen, and goes away.
  it.each(['', 'demo', 'scenarios'])(
    'UI-14-T02 is as clean when the organization that goes away is the one being looked at (slow: %s)',
    async (slow) => {
      localStorage.setItem('tg.org', DEMO_ORG)
      await open({ state: played, slow })
      expect(screen.getByLabelText('Organization')).toHaveDisplayValue('Guided demo')
      await press('Reset the demo')
      await userEvent.click(await screen.findByRole('button', { name: 'Remove it all' }))
      await waitFor(() =>
        expect(screen.getByLabelText('Organization')).toHaveDisplayValue('All organizations'),
      )
      expect(await screen.findByText('The demo is empty again.')).toBeVisible()
      await waitFor(() => expect(screen.getByLabelText('Scenario')).toHaveFocus())
      await press('Start')
      await player()
      expect(screen.queryByText('The demo is empty again.')).not.toBeInTheDocument()
    },
  )

  it.each(['demo', 'scenarios'])(
    'UI-14-T02 says that it worked, whichever answer comes last (%s)',
    async (slow) => {
      await open({ state: played, slow })
      await press('Reset the demo')
      await userEvent.click(await screen.findByRole('button', { name: 'Remove it all' }))
      expect(await screen.findByText('The demo is empty again.')).toBeVisible()
      await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
      await waitFor(() => expect(screen.getByLabelText('Scenario')).toHaveFocus())
      await waitFor(() =>
        expect(screen.queryByRole('button', { name: 'Reset the demo' })).not.toBeInTheDocument(),
      )
      expect(screen.getByText('The demo is empty again.')).toBeVisible()
    },
  )

  it('can clean up a start that failed half way', async () => {
    await open({ state: makeDemoState({ organization_id: DEMO_ORG }) })
    expect(screen.getByRole('button', { name: 'Reset the demo' })).toBeVisible()
  })

  it('can be called off', async () => {
    const { calls } = await open({ state: played })
    await press('Reset the demo')
    await userEvent.click(await screen.findByRole('button', { name: 'Keep it' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(calls).toEqual([])
    expect(screen.getByRole('button', { name: 'Reset the demo' })).toHaveFocus()
  })

  it('shows why it was refused, and keeps the walkthrough', async () => {
    await start({ state: played, run: makeDemoRun({ state: played }) })
    server.use(
      http.post(`${API}/demo/reset`, () =>
        error(409, 'conflict', 'Something there is not synthetic'),
      ),
    )
    await press('Reset the demo')
    await userEvent.click(await screen.findByRole('button', { name: 'Remove it all' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Something there is not synthetic')
    expect(screen.getByRole('button', { name: 'Remove it all' })).toBeEnabled()
    await press('Keep it')
    expect(await player()).toBeVisible()
  })

  it('is offered also when the demo can no longer run, and says that it worked', async () => {
    signedInAs(makeUser('analyst'))
    const { calls } = serve({
      state: { ...played, available: false, reason: 'Real-data mode is on.' },
      after: { available: false, reason: 'Real-data mode is on.' },
    })
    renderApp('/demo')
    expect(await screen.findByText(/Real-data mode is on\./)).toBeVisible()
    expect(screen.queryByRole('button', { name: 'Start' })).not.toBeInTheDocument()
    await press('Reset the demo')
    await userEvent.click(await screen.findByRole('button', { name: 'Remove it all' }))
    expect(await screen.findByText('The demo is empty again.')).toBeVisible()
    expect(calls.at(-1)).toMatchObject({ path: '/demo/reset' })
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(screen.queryByRole('button', { name: 'Reset the demo' })).not.toBeInTheDocument()
    expect(screen.getByText('The demo is empty again.')).toHaveFocus()
  })

  it('is not offered before anything was played', async () => {
    await open()
    expect(screen.queryByRole('button', { name: 'Reset the demo' })).not.toBeInTheDocument()
  })
})

describe('the page', () => {
  it('describes the scenario that is chosen', async () => {
    await open({ state: makeDemoState({ organization_id: DEMO_ORG, played: ['SC-12'] }) })
    await userEvent.selectOptions(screen.getByLabelText('Scenario'), 'SC-12')
    expect(screen.getByText('A normal week.')).toBeVisible()
    expect(screen.getByText('ordinary work, no attack')).toBeVisible()
    expect(screen.getByText(/Played so far/)).toHaveTextContent('SC-12')
  })

  it('shows failed loads and tries again', async () => {
    signedInAs(makeUser('analyst'))
    serve()
    server.use(
      http.get(`${API}/demo`, () => error(500, 'internal_error', 'Something broke'), {
        once: true,
      }),
    )
    renderApp('/demo')
    expect(await screen.findByRole('alert')).toHaveTextContent('Something broke')
    await press('Try again')
    expect(await screen.findByLabelText('Scenario')).toBeVisible()
  })

  it('has an empty state when there are no scenarios', async () => {
    signedInAs(makeUser('analyst'))
    serve()
    server.use(http.get(`${API}/scenarios`, () => HttpResponse.json({ items: [] })))
    renderApp('/demo')
    expect(await screen.findByText('No scenarios to play')).toBeVisible()
  })

  it.each(['light', 'dark'])(
    'has no accessibility problems in the %s theme',
    async (theme) => {
      if (theme === 'dark') document.documentElement.dataset.theme = 'dark'
      const { container } = await start()
      pass(2 * STEP)
      expect(await axe(container)).toHaveNoViolations()
      await press('Skip to the end')
      expect(await axe(container)).toHaveNoViolations()
      delete document.documentElement.dataset.theme
    },
    20_000,
  )
})
