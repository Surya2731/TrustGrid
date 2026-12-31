import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type { Collector, CollectorDetail, CollectorRun, Pack } from '@/api/types'
import { makeUser } from '@/test/fixtures'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'

const pack = (extra: Partial<Pack> = {}): Pack => ({
  id: 'okta',
  version: '1.0.0',
  name: 'Okta',
  vendor: 'Okta',
  summary: 'Sign-ins and admin changes.',
  parser: 'okta',
  source_type: 'idp',
  transports: ['folder', 'api'],
  collects: ['Sign-ins'],
  how_to_export: ['Open the System Log', 'Download it'],
  file_types: ['.json'],
  interval_minutes: 15,
  silent_after_hours: 24,
  collectors: 0,
  api: {
    settings: [{ name: 'domain', label: 'Okta domain', example: 'example.okta.com', help: null }],
    credential_label: 'API token',
    credential_help: 'Make it as a read-only administrator.',
    scopes: ['okta.logs.read'],
    hosts: ['*.okta.com'],
    first_days: 7,
  },
  ...extra,
})

const collector = (extra: Partial<Collector> = {}): Collector => ({
  id: 'c1',
  organization_id: 'org-a',
  name: 'Okta sign-ins',
  pack_id: 'okta',
  pack_name: 'Okta',
  source_id: 'okta',
  transport: 'folder',
  enabled: true,
  interval_minutes: 15,
  time_zone: 'UTC',
  settings: {},
  has_credential: false,
  next_run_at: null,
  last_run_at: null,
  last_success_at: null,
  last_event_at: null,
  last_status: 'ok',
  last_error: null,
  failures: 0,
  synthetic: true,
  health: { status: 'ok', reason: 'Logs are arriving.', needs_attention: false },
  ...extra,
})

const run = (extra: Partial<CollectorRun> = {}): CollectorRun => ({
  id: 'r1',
  collector_id: 'c1',
  trigger: 'manual',
  status: 'ok',
  started_at: '2026-11-10T10:00:00Z',
  finished_at: null,
  batches: 1,
  failed_batches: 0,
  received: 5,
  accepted: 3,
  duplicates: 2,
  quarantined: 0,
  error_code: null,
  error: null,
  ...extra,
})

const silent = collector({
  id: 'c2',
  name: 'Branch proxy',
  source_id: 'proxy-branch',
  health: { status: 'silent', reason: 'Nothing for 3 days.', needs_attention: true },
})

const serve = (
  items: Collector[],
  { outbound = false, detail = {} as Partial<CollectorDetail> } = {},
) =>
  server.use(
    http.get(`${API}/collectors`, () => HttpResponse.json({ items, total: items.length })),
    http.get(`${API}/collectors/:id`, ({ params }) =>
      HttpResponse.json({
        ...items.find((c) => c.id === params.id),
        files_waiting: 0,
        files_failed: 0,
        runs: [run()],
        ...detail,
      }),
    ),
    http.get(`${API}/collector-packs`, () =>
      HttpResponse.json({
        items: [pack(), pack({ id: 'squid', name: 'Squid proxy', api: null })],
        outbound_calls: outbound,
      }),
    ),
    http.get(`${API}/collector-packs/:id`, () =>
      HttpResponse.json({
        ...pack(),
        sample_refused: 0,
        sample_events: [
          { ts: '2026-11-10T10:00:00Z', action: 'login', actor: 'ann@x.test', outcome: 'success' },
        ],
      }),
    ),
    http.get(`${API}/sources/health`, () =>
      HttpResponse.json({
        needs_attention: 1,
        items: items.map((c) => ({
          organization_id: c.organization_id,
          source_id: c.source_id,
          source_type: 'idp',
          events: 10,
          collector_id: c.id,
          collector_name: c.name,
          health: c.health,
        })),
        coverage: [
          { source_type: 'idp', label: 'Sign-ins', covered: true, sources: ['okta'], packs: [] },
          { source_type: 'dns', label: 'DNS', covered: false, sources: [], packs: [] },
        ],
      }),
    ),
    ...overviewHandlers(),
  )

describe('UI-18 collectors', () => {
  it('UI-18-T01 lists collectors, those needing attention first, with the reason', async () => {
    signedInAs(makeUser('enterprise'))
    serve([collector(), silent])
    const { container } = renderApp('/collectors')
    const table = await screen.findByRole('table', { name: 'Collectors' })
    const rows = within(table).getAllByRole('row')
    expect(rows[1]).toHaveTextContent('Branch proxy')
    expect(rows[1]).toHaveTextContent('silent')
    expect(rows[1]).toHaveTextContent('Nothing for 3 days.')
    expect(rows[2]).toHaveTextContent('healthy')
    expect(await axe(container)).toHaveNoViolations()
  })

  it('UI-18-T02 connects a pack that takes files', async () => {
    signedInAs(makeUser('enterprise'))
    serve([collector()])
    let sent: unknown
    server.use(
      http.post(`${API}/collectors`, async ({ request }) => {
        sent = await request.json()
        return HttpResponse.json(collector(), { status: 201 })
      }),
    )
    renderApp('/collectors')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('tab', { name: /Packs/ }))
    await user.click(await screen.findByRole('button', { name: 'Connect Squid proxy' }))
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByText('Open the System Log')).toBeInTheDocument()
    expect(within(dialog).queryByLabelText('How the logs arrive')).not.toBeInTheDocument()
    expect(await axe(dialog)).toHaveNoViolations()
    const source = within(dialog).getByLabelText('Source name')
    await user.clear(source)
    await user.type(source, 'Bad Name')
    expect(within(dialog).getByRole('button', { name: 'Connect' })).toBeDisabled()
    await user.clear(source)
    await user.type(source, 'proxy-hq')
    await user.click(within(dialog).getByRole('button', { name: 'Connect' }))
    expect(await screen.findByRole('table', { name: 'Latest runs' })).toBeInTheDocument()
    expect(sent).toEqual({
      pack_id: 'squid',
      name: 'Squid proxy',
      source_id: 'proxy-hq',
      transport: 'folder',
      interval_minutes: 15,
      time_zone: 'UTC',
    })
  })

  it('UI-18-T03 a live connection says what it needs, and forgets the credential after a refusal', async () => {
    signedInAs(makeUser('enterprise'))
    serve([collector()])
    let sent: unknown
    server.use(
      http.post(`${API}/collectors`, async ({ request }) => {
        sent = await request.json()
        return error(400, 'validation_error', 'This credential can also write')
      }),
    )
    renderApp('/collectors')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('tab', { name: /Packs/ }))
    await user.click(await screen.findByRole('button', { name: 'Connect Okta' }))
    const dialog = await screen.findByRole('dialog')
    await user.selectOptions(within(dialog).getByLabelText('How the logs arrive'), 'api')
    expect(within(dialog).getByRole('status')).toHaveTextContent('Outbound calls are switched off')
    expect(within(dialog).getByText(/okta.logs.read/)).toHaveTextContent('*.okta.com')
    const connect = within(dialog).getByRole('button', { name: 'Connect' })
    expect(connect).toBeDisabled()
    await user.type(within(dialog).getByLabelText('Okta domain'), 'acme.okta.com')
    const secret = within(dialog).getByLabelText('API token')
    expect(secret).toHaveAttribute('type', 'password')
    await user.type(secret, 'top-secret-1')
    await user.click(connect)
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('can also write')
    expect(secret).toHaveValue('')
    expect(sent).toMatchObject({
      transport: 'api',
      settings: { domain: 'acme.okta.com' },
      credential: 'top-secret-1',
    })
  })

  it('UI-18-T04 runs, uploads to, pauses and removes a collector', async () => {
    signedInAs(makeUser('admin')) // staff looking at every organization
    serve([collector()])
    const calls: string[] = []
    const note = (request: Request) =>
      calls.push(
        `${request.method} ${new URL(request.url).pathname.replace(API, '')}${new URL(request.url).search} ${request.headers.get('X-Organization')}`,
      )
    server.use(
      http.post(`${API}/collectors/c1/run`, ({ request }) => {
        note(request)
        return HttpResponse.json(run())
      }),
      http.post(`${API}/collectors/c1/files`, ({ request }) => {
        note(request)
        return HttpResponse.json(run({ status: 'failed', received: 0, error: 'Not a JSON file' }))
      }),
      http.patch(`${API}/collectors/c1`, ({ request }) => {
        note(request)
        return HttpResponse.json(collector({ enabled: false }))
      }),
      http.delete(`${API}/collectors/c1`, ({ request }) => {
        note(request)
        return new HttpResponse(null, { status: 204 })
      }),
    )
    renderApp('/collectors')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Okta sign-ins' }))
    const drawer = await screen.findByRole('dialog')
    await user.click(await within(drawer).findByRole('button', { name: 'Run now' }))
    expect(await within(drawer).findByRole('status')).toHaveTextContent(
      'ok: 3 new events, 2 already here',
    )
    fireEvent.change(within(drawer).getByLabelText('Log file'), {
      target: { files: [new File(['x'], 'a b.json')] },
    })
    await waitFor(() =>
      expect(within(drawer).getByRole('status')).toHaveTextContent('failed: Not a JSON file'),
    )
    await user.click(within(drawer).getByRole('button', { name: 'Pause' }))
    await waitFor(() => expect(calls).toHaveLength(3))
    const remove = within(drawer).getByRole('button', { name: 'Remove' })
    await waitFor(() => expect(remove).toBeEnabled())
    await user.click(remove)
    expect(within(drawer).getByText(/events it collected stay/)).toBeInTheDocument()
    expect(calls).toHaveLength(3) // nothing is removed before the second click
    await user.click(within(drawer).getByRole('button', { name: 'Remove this collector' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(calls).toEqual([
      'POST /collectors/c1/run org-a',
      'POST /collectors/c1/files?filename=a+b.json org-a',
      'PATCH /collectors/c1 org-a',
      'DELETE /collectors/c1 org-a',
    ])
  })

  it('UI-18-T05 source health names blind spots and quiet sources', async () => {
    signedInAs(makeUser('viewer'))
    serve([collector(), silent])
    const { container } = renderApp('/collectors')
    await userEvent.setup().click(await screen.findByRole('tab', { name: /Source health/ }))
    const coverage = await screen.findByRole('list', { name: 'Coverage' })
    expect(within(coverage).getByText('DNS').closest('li')).toHaveTextContent('blind spot')
    const table = screen.getByRole('table', { name: 'Log sources' })
    expect(within(table).getByText('Nothing for 3 days.')).toBeInTheDocument()
    expect(await within(table).findAllByText('Northwind Traders')).toHaveLength(2)
    expect(await axe(container)).toHaveNoViolations()
  })

  it('UI-18-T06 what you may not do is not offered', async () => {
    signedInAs(makeUser('analyst'))
    serve([collector()])
    const first = renderApp('/collectors')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Okta sign-ins' }))
    const drawer = await screen.findByRole('dialog')
    expect(await within(drawer).findByRole('button', { name: 'Run now' })).toBeInTheDocument()
    expect(within(drawer).queryByRole('button', { name: 'Remove' })).not.toBeInTheDocument()
    first.unmount()

    signedInAs(makeUser('viewer'))
    const second = renderApp('/collectors')
    await user.click(await screen.findByRole('button', { name: 'Okta sign-ins' }))
    await screen.findByRole('table', { name: 'Latest runs' })
    expect(screen.queryByRole('button', { name: 'Run now' })).not.toBeInTheDocument()
    second.unmount()

    signedInAs(makeUser('customer'))
    renderApp('/collectors')
    expect(await screen.findByRole('heading', { name: /do not have access/i })).toBeInTheDocument()
  })

  it('UI-18-T07 staff choose an organization before connecting a pack', async () => {
    signedInAs(makeUser('admin'))
    serve([])
    renderApp('/collectors')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'See the packs' }))
    expect(await screen.findByRole('button', { name: 'Connect Okta' })).toBeDisabled()
    await user.selectOptions(screen.getByLabelText('Organization'), 'Contoso Health')
    await waitFor(() => expect(screen.getByRole('button', { name: 'Connect Okta' })).toBeEnabled())
  })
})
