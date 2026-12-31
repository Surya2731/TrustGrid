// Several alerts at once: acknowledge or dismiss, and what was not changed.
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type { StoredAlert } from '@/api/incidents'
import { makeUser } from '@/test/fixtures'
import { makeAlert, makePage, uid } from '@/test/incidents'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'

interface Sent {
  ids: string[]
  status: StoredAlert['status']
  reason?: string
}
/** `refuse`: alerts that the server leaves as they are, with its reason. */
const serve = (start: StoredAlert[], refuse: Record<string, string> = {}) => {
  let items = start
  const calls: { body: Sent; organization: string | null }[] = []
  server.use(
    http.get(`${API}/alerts`, ({ request }) => {
      const params = new URL(request.url).searchParams
      const status = params.get('status')
      return HttpResponse.json(
        makePage(
          items.filter((a) => !status || a.status === status),
          params,
        ),
      )
    }),
    http.post(`${API}/alerts/bulk`, async ({ request }) => {
      const body = (await request.json()) as Sent
      calls.push({ body, organization: request.headers.get('X-Organization') })
      const changed = body.ids.filter((id) => !refuse[id])
      items = items.map((a) => (changed.includes(a.id) ? { ...a, status: body.status } : a))
      return HttpResponse.json({
        changed,
        unchanged: body.ids.filter((id) => refuse[id]).map((id) => ({ id, reason: refuse[id] })),
      })
    }),
    ...overviewHandlers(),
  )
  return calls
}
const enter = async (role: 'analyst' | 'enterprise' = 'enterprise', route = '/alerts') => {
  signedInAs(makeUser(role))
  const page = renderApp(route)
  await screen.findByRole('table', { name: 'Alerts' })
  return { ...page, user: userEvent.setup() }
}
const box = (n: number) => screen.getByRole('checkbox', { name: new RegExp(`Rule ${n},`) })

describe('bulk triage', () => {
  it('acknowledges several, those of an incident too, and names what was not changed', async () => {
    const calls = serve(
      [
        makeAlert(1),
        makeAlert(2, { incident_id: uid(7), incident_reference: 'INC-0007' }),
        makeAlert(3),
      ],
      { [uid(3)]: 'Somebody dismissed it already' },
    )
    const { user } = await enter()
    await user.click(screen.getByRole('checkbox', { name: 'Select every alert on this page' }))
    expect(screen.getByText('3 alerts selected')).toBeInTheDocument()
    // One of them has an incident, so a new one cannot be opened from this choice.
    expect(screen.getByRole('button', { name: /^Open an incident from/ })).toBeDisabled()
    expect(screen.getByText(/1 of these is part of an incident already/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Acknowledge 3 alerts' }))
    const result = await screen.findByRole('status', { name: 'Result' })
    expect(result).toHaveTextContent('2 alerts acknowledged.')
    const left = within(result).getByRole('list', { name: 'Not changed' })
    expect(within(left).getAllByRole('listitem')).toHaveLength(1)
    expect(left).toHaveTextContent('Rule 3, ann@example.test: Somebody dismissed it already')
    await waitFor(() => expect(result).toHaveFocus())
    expect(calls).toEqual([
      {
        body: { ids: [uid(1), uid(2), uid(3)], status: 'acknowledged' },
        organization: 'org-a',
      },
    ])
    expect(screen.queryByText(/selected$/)).toBeNull()
    expect(box(3)).not.toBeChecked()
  })

  it('dismissing asks for a reason and lists what will be dismissed first', async () => {
    const calls = serve([makeAlert(1), makeAlert(2)])
    const { user } = await enter()
    await user.click(box(1))
    await user.click(box(2))
    await user.click(screen.getByRole('button', { name: 'Dismiss 2 alerts' }))
    const dialog = await screen.findByRole('dialog', { name: 'Dismiss 2 alerts?' })
    expect(within(dialog).getByRole('list', { name: 'Will be dismissed' })).toHaveTextContent(
      'Rule 1, ann@example.test',
    )
    expect(await axe(dialog)).toHaveNoViolations()
    await user.click(within(dialog).getByRole('button', { name: 'Dismiss 2 alerts' }))
    expect(within(dialog).getByRole('alert')).toHaveTextContent('Give a reason')
    expect(calls).toHaveLength(0)
    await user.type(within(dialog).getByLabelText('Why are they dismissed?'), 'Planned change')
    await user.click(within(dialog).getByRole('button', { name: 'Dismiss 2 alerts' }))
    const result = await screen.findByRole('status', { name: 'Result' })
    expect(result).toHaveTextContent('2 alerts dismissed.')
    expect(within(result).queryByRole('list')).toBeNull()
    await waitFor(() => expect(result).toHaveFocus())
    expect(calls[0]!.body).toEqual({
      ids: [uid(1), uid(2)],
      status: 'dismissed',
      reason: 'Planned change',
    })
  })

  it('a refusal keeps the choice and what was typed', async () => {
    serve([makeAlert(1)])
    server.use(http.post(`${API}/alerts/bulk`, () => error(503, 'busy', 'Try again in a moment')))
    const { user } = await enter()
    await user.click(box(1))
    await user.click(screen.getByRole('button', { name: 'Dismiss 1 alert' }))
    const dialog = await screen.findByRole('dialog')
    const reason = within(dialog).getByLabelText('Why are they dismissed?')
    await user.type(reason, 'Planned')
    await user.click(within(dialog).getByRole('button', { name: 'Dismiss 1 alert' }))
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('Try again in a moment')
    expect(reason).toHaveValue('Planned')
    await user.keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    expect(screen.getByText('1 alert selected')).toBeInTheDocument()
  })

  it('one organization at a time', async () => {
    serve([makeAlert(1), makeAlert(2, { organization_id: 'org-b' })])
    const { user } = await enter('analyst')
    await user.click(box(1))
    await user.click(box(2))
    expect(screen.getByText(/belong to different organizations/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Acknowledge 2 alerts' })).toBeDisabled()
    expect(screen.getByRole('button', { name: 'Dismiss 2 alerts' })).toBeDisabled()
  })
})
