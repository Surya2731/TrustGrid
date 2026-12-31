// Two people on one incident, and what is offered after its playbook run has finished.
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type { IncidentDetail } from '@/api/incidents'
import { makeUser } from '@/test/fixtures'
import { makeDetail, makeMetrics, makePage, uid } from '@/test/incidents'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { makeRun } from '@/test/response'
import { API, server } from '@/test/server'

const at = (minute: number) => `2026-11-10T12:0${minute}:00Z`
const first = makeDetail(1, { updated_at: at(1) })

/** A server that refuses a change of something that is not the latest. */
const serve = (theirs: Partial<IncidentDetail> = {}, runs = [] as ReturnType<typeof makeRun>[]) => {
  let now = first
  const sent: Record<string, unknown>[] = []
  server.use(
    http.get(`${API}/incidents`, ({ request }) =>
      HttpResponse.json(makePage([now], new URL(request.url).searchParams)),
    ),
    http.get(`${API}/incidents/metrics`, () => HttpResponse.json(makeMetrics())),
    http.get(`${API}/incidents/:id/assignees`, () =>
      HttpResponse.json([
        { id: 'user-2', email: 'second@demo.test' },
        { id: 'user-3', email: 'third@demo.test' },
      ]),
    ),
    http.get(`${API}/incidents/:id`, () => HttpResponse.json(now)),
    http.patch(`${API}/incidents/:id`, async ({ request }) => {
      const body = (await request.json()) as Record<string, unknown>
      sent.push(body)
      if (body.seen_updated_at !== now.updated_at)
        return HttpResponse.json(
          {
            code: 'incident_changed',
            message: 'This incident was changed after you opened it',
            details: {
              updated_at: now.updated_at,
              changes: [
                { field: 'status', at: at(3), text: 'Investigation started', author_email: null },
              ],
            },
            request_id: 'req-test',
          },
          { status: 409 },
        )
      const change = { ...body }
      delete change.seen_updated_at
      now = {
        ...now,
        ...change,
        ...(change.status === 'investigating' && { next_statuses: ['contained', 'closed'] }),
        ...(change.status === 'contained' && { next_statuses: ['closed', 'investigating'] }),
        updated_at: at(4 + sent.length),
      }
      return HttpResponse.json(now)
    }),
    http.get(`${API}/runs`, ({ request }) =>
      HttpResponse.json(makePage(runs, new URL(request.url).searchParams)),
    ),
    ...overviewHandlers(),
  )
  return {
    sent,
    somebodyElse: () => {
      now = { ...now, ...theirs, updated_at: at(3) }
    },
  }
}
const enter = async (role: 'enterprise' | 'viewer' = 'enterprise') => {
  signedInAs(makeUser(role))
  renderApp(`/incidents?incident=${uid(1)}`)
  const drawer = await screen.findByRole('dialog')
  await within(drawer).findByRole('tablist')
  return { drawer, user: userEvent.setup() }
}

describe('an incident that somebody else changed in between', () => {
  it('keeps the person that was picked, shows the new state, and can be sent again', async () => {
    const { sent, somebodyElse } = serve({
      assignee_id: 'user-2',
      assignee_email: 'second@demo.test',
      status: 'investigating',
      next_statuses: ['contained', 'closed'],
    })
    const { drawer, user } = await enter()
    const pick = await within(drawer).findByLabelText('Assigned to')
    await user.selectOptions(pick, 'third@demo.test')
    somebodyElse()
    await user.click(within(drawer).getByRole('button', { name: 'Assign' }))
    const alert = await within(drawer).findByRole('alert')
    expect(alert).toHaveTextContent('This incident was changed while you were looking at it')
    expect(alert).toHaveTextContent('Investigation started, by TRUSTGRID')
    expect(alert).toHaveTextContent('Nothing of yours was saved')
    expect(alert).toHaveTextContent('Status: open → investigating')
    expect(alert).toHaveTextContent('Assigned to: nobody → second@demo.test')
    expect(alert).toHaveFocus()
    expect(await axe(drawer)).toHaveNoViolations()
    expect(within(drawer).getByLabelText('Assigned to')).toHaveValue('user-3')
    await user.click(within(drawer).getByRole('button', { name: 'Assign' }))
    await waitFor(() => expect(within(drawer).queryByRole('alert')).toBeNull())
    expect(sent).toEqual([
      { assignee_id: 'user-3', seen_updated_at: at(1) },
      { assignee_id: 'user-3', seen_updated_at: at(3) },
    ])
  })

  it('keeps the title that was typed', async () => {
    const { sent, somebodyElse } = serve({ title: 'Their name' })
    const { drawer, user } = await enter()
    await user.click(within(drawer).getByRole('button', { name: 'Rename' }))
    const title = within(drawer).getByLabelText('Title')
    await user.clear(title)
    await user.type(title, 'My name')
    somebodyElse()
    await user.click(within(drawer).getByRole('button', { name: 'Save title' }))
    expect(await within(drawer).findByRole('alert')).toHaveTextContent('Title: Case 1 → Their name')
    expect(within(drawer).getByLabelText('Title')).toHaveValue('My name')
    await user.click(within(drawer).getByRole('button', { name: 'Save title' }))
    await waitFor(() => expect(within(drawer).queryByLabelText('Title')).toBeNull())
    expect(sent.at(-1)).toEqual({ title: 'My name', seen_updated_at: at(3) })
  })

  it('keeps the resolution, and says when there is nothing left to close', async () => {
    const { sent, somebodyElse } = serve({ status: 'closed', next_statuses: ['investigating'] })
    const { drawer, user } = await enter()
    await user.click(within(drawer).getByRole('button', { name: 'Close incident' }))
    await user.type(within(drawer).getByLabelText('How was it resolved?'), 'Key rotated')
    somebodyElse()
    await user.click(within(drawer).getByRole('button', { name: 'Close incident' }))
    expect(await within(drawer).findByText(/It is closed already/)).toBeInTheDocument()
    expect(within(drawer).getByLabelText('How was it resolved?')).toHaveValue('Key rotated')
    await user.click(within(drawer).getByRole('button', { name: 'Close incident' }))
    expect(sent).toHaveLength(1)
  })
})

describe('an incident whose run has finished', () => {
  const done = makeRun(3, {
    status: 'done',
    affected: 2,
    finished_at: '2026-11-10T12:00:00Z',
    incident_id: uid(1),
  })

  it('offers to mark it as contained, from "open" by way of "investigating"', async () => {
    const { sent } = serve({}, [done])
    const { drawer, user } = await enter()
    expect(await within(drawer).findByText(/RUN-0003 .*has finished/)).toBeInTheDocument()
    await user.click(within(drawer).getByRole('button', { name: 'Mark as contained' }))
    await waitFor(() =>
      expect(
        within(drawer).getByRole('heading', { name: 'Status' }).parentElement,
      ).toHaveTextContent('contained'),
    )
    expect(within(drawer).queryByRole('button', { name: 'Mark as contained' })).toBeNull()
    // The second change goes on from what the first one answered.
    expect(sent).toEqual([
      { status: 'investigating', seen_updated_at: at(1) },
      { status: 'contained', seen_updated_at: at(5) },
    ])
  })

  it.each([
    ['only a dry run', [{ ...done, dry_run: true }], 'enterprise'],
    ['it went on after the run', [{ ...done, finished_at: first.first_seen }], 'enterprise'],
    ['no permission', [done], 'viewer'],
  ] as const)('not when: %s', async (_, runs, role) => {
    serve({}, [...runs])
    const { drawer } = await enter(role)
    await new Promise((resolve) => setTimeout(resolve, 300))
    expect(within(drawer).queryByRole('button', { name: 'Mark as contained' })).toBeNull()
  })
})
