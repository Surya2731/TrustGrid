import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { delay, http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type {
  ExposureRanking,
  InfraAsset,
  InfraAssetList,
  ReferenceEntry,
  RemoteTool,
  RemoteToolList,
} from '@/api/exposure'
import { prefs } from '@/lib/prefs'
import { makeUser } from '@/test/fixtures'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'

const LONG = 'x'.repeat(240)

const tool = (extra: Partial<RemoteTool> = {}): RemoteTool => ({
  key: 'anydesk',
  tool: 'AnyDesk',
  vendor: 'AnyDesk Software',
  host: 'WS-014',
  organization_id: 'org-a',
  status: 'unapproved',
  reason: 'AnyDesk is not on the approved list',
  accounts: ['ana@example.test'],
  installed_at: '2026-12-20T09:00:00Z',
  first_seen: '2026-12-20T09:00:00Z',
  last_seen: '2026-12-24T09:00:00Z',
  events: 12,
  ...extra,
})
const APPROVED = tool({
  key: 'teamviewer',
  tool: 'TeamViewer',
  vendor: 'TeamViewer',
  host: 'SRV-2',
  status: 'approved',
  reason: 'On the approved list',
  accounts: [],
  installed_at: null,
  first_seen: '2026-12-10T09:00:00Z',
})
const entry = (extra: Partial<ReferenceEntry> = {}): ReferenceEntry => ({
  id: 'e1',
  organization_id: 'org-a',
  list_name: 'approved_remote_tools',
  value: 'teamviewer',
  scope: 'srv-2',
  starts_at: null,
  ends_at: null,
  note: null,
  created_by: 'admin@demo.test',
  created_at: '2026-12-01T10:00:00Z',
  synthetic: true,
  ...extra,
})
const asset = (extra: Partial<InfraAsset> = {}): InfraAsset => ({
  id: 'a1',
  organization_id: 'org-a',
  name: 'esx-01',
  kind: 'hypervisor',
  vendor: 'VMware',
  product: 'ESXi',
  version: '8.0',
  address: '10.0.0.5',
  owner: 'platform team',
  environment: 'production',
  internet_facing: false,
  log_source_id: 'esx-syslog',
  last_event_at: '2026-12-24T09:00:00Z',
  known_exploited: [],
  controls: [],
  findings: [],
  synthetic: true,
  updated_at: '2026-12-24T09:00:00Z',
  ...extra,
})
const VPN = asset({
  id: 'a2',
  name: 'vpn-edge',
  kind: 'vpn',
  owner: null,
  internet_facing: true,
  log_source_id: null,
  last_event_at: null,
  known_exploited: ['CVE-2024-0001'],
  controls: ['waf', 'virtual_patch'],
  findings: [
    { code: 'known_exploited', severity: 'critical', text: 'A known hole is used in attacks' },
    { code: 'no_owner', severity: 'medium', text: 'Nobody is recorded as its owner' },
  ],
})

function handlers({
  tools = {},
  entries = [entry()],
  assets = [VPN, asset()],
}: {
  tools?: Partial<RemoteToolList>
  entries?: ReferenceEntry[]
  assets?: InfraAsset[]
} = {}) {
  const seen: { method: string; url: URL; body: unknown; organization: string | null }[] = []
  let list = entries
  let items = tools.items ?? [tool(), APPROVED]
  const note = (request: Request, body: unknown = null) =>
    seen.push({
      method: request.method,
      url: new URL(request.url),
      body,
      organization: request.headers.get('x-organization'),
    })
  server.use(
    http.get(`${API}/remote-tools`, ({ request }) => {
      note(request)
      return HttpResponse.json({
        hosts_seen: 9,
        truncated: false,
        ...tools,
        items,
        approved: items.filter((t) => t.status === 'approved').length,
        unapproved: items.filter((t) => t.status === 'unapproved').length,
      } satisfies RemoteToolList)
    }),
    http.get(`${API}/reference-lists`, () =>
      HttpResponse.json({
        items: [
          {
            name: 'approved_remote_tools',
            label: 'Approved remote tools',
            description: '',
            built_in: [],
            entries: list,
          },
        ],
      }),
    ),
    http.post(`${API}/reference-lists/approved_remote_tools/entries`, async ({ request }) => {
      const body = (await request.json()) as { value: string; scope?: string; note?: string }
      note(request, body)
      const made = entry({
        id: 'e2',
        value: body.value.toLowerCase(),
        scope: body.scope?.toLowerCase() ?? null,
        note: body.note ?? null,
      })
      list = [...list, made]
      items = items.map((t) => (t.key === body.value ? { ...t, status: 'approved' as const } : t))
      return HttpResponse.json(made, { status: 201 })
    }),
    http.delete(
      `${API}/reference-lists/approved_remote_tools/entries/:id`,
      ({ request, params }) => {
        note(request)
        const gone = list.find((e) => e.id === params.id)
        list = list.filter((e) => e.id !== params.id)
        items = items.map((t) =>
          t.key === gone?.value ? { ...t, status: 'unapproved' as const } : t,
        )
        return new HttpResponse(null, { status: 204 })
      },
    ),
    http.get(`${API}/infrastructure`, () =>
      HttpResponse.json({
        items: assets,
        by_kind: {},
        without_owner: assets.filter((a) => !a.owner).length,
        without_logs: assets.filter((a) => !a.log_source_id).length,
      } satisfies InfraAssetList),
    ),
    ...overviewHandlers(),
  )
  return seen
}
const toolRows = async () =>
  within(await screen.findByRole('table', { name: 'Remote access tools' }))
    .getAllByRole('row')
    .slice(1)

describe('TRM-11 remote access tools', () => {
  beforeEach(() => {
    prefs.setOrganization('org-a')
    signedInAs(makeUser('analyst'))
  })

  it('asks platform staff to choose an organization before approving anything', async () => {
    prefs.setOrganization(null)
    const seen = handlers()
    renderApp('/exposure')
    const [bad] = await toolRows()
    expect(bad).toHaveTextContent('Northwind Traders')
    expect(
      await screen.findByText(/Choose an organization at the top to approve a tool/),
    ).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /^(Approve|Undo)/ })).not.toBeInTheDocument()
    await userEvent
      .setup()
      .selectOptions(screen.getByLabelText('Organization'), 'Northwind Traders')
    expect(
      await screen.findByRole('button', { name: 'Approve AnyDesk on WS-014' }),
    ).toBeInTheDocument()
    expect(seen.every((s) => s.method === 'GET')).toBe(true)
  })

  it('TRM-11-T01 says which tools are not approved, where, by whom and why', async () => {
    handlers()
    renderApp('/exposure')
    const [bad, good] = await toolRows()
    expect(bad).toHaveTextContent('AnyDesk')
    expect(bad).toHaveTextContent('Not approved')
    expect(bad).toHaveTextContent('AnyDesk is not on the approved list')
    expect(bad).toHaveTextContent('WS-014')
    expect(bad).toHaveTextContent('ana@example.test')
    expect(bad).toHaveTextContent('Installed 20 Dec 2026')
    expect(good).toHaveTextContent('Approved')
    expect(good).not.toHaveTextContent('Not approved')
    // Only its use was seen: that is not an install date.
    expect(good).toHaveTextContent('Install not seen')
    expect(good).toHaveTextContent('First seen 10 Dec 2026')
    expect(good).toHaveTextContent('No account recorded')
  })

  it('TRM-11-T02 approves a tool on one host, and undoes it', async () => {
    const seen = handlers({ entries: [] })
    renderApp('/exposure')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Approve AnyDesk on WS-014' }))
    const dialog = await screen.findByRole('dialog', { name: 'Approve AnyDesk' })
    expect(within(dialog).getByRole('radio', { name: 'Only on WS-014' })).toBeChecked()
    await user.type(within(dialog).getByLabelText('Note (optional)'), 'Help desk')
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    const post = seen.find((s) => s.method === 'POST')
    expect(post?.body).toEqual({ value: 'anydesk', scope: 'WS-014', note: 'Help desk' })
    expect(post?.organization).toBe('org-a')
    expect(await screen.findByText('AnyDesk is now approved on WS-014.')).toBeInTheDocument()
    // Its button is gone: the keyboard stays at the list, not at the top of the page.
    await waitFor(() => expect(document.activeElement).not.toBe(document.body))
    expect(document.querySelector('main')).toContainElement(document.activeElement as HTMLElement)
    await user.click(
      await screen.findByRole('button', { name: 'Undo the approval of AnyDesk on WS-014 only' }),
    )
    await waitFor(() =>
      expect(seen.find((s) => s.method === 'DELETE')?.url.pathname).toMatch(/entries\/e2$/),
    )
    expect(seen.find((s) => s.method === 'DELETE')?.organization).toBe('org-a')
    expect(
      await screen.findByRole('button', { name: 'Approve AnyDesk on WS-014' }),
    ).toBeInTheDocument()
  })

  it('puts the key of a tool on the list, and shows people its name', async () => {
    const nable = tool({ key: 'n-able', tool: 'N-able RMM', vendor: 'N-able' })
    const seen = handlers({ tools: { items: [nable] }, entries: [] })
    renderApp('/exposure')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Approve N-able RMM on WS-014' }))
    const dialog = await screen.findByRole('dialog', { name: 'Approve N-able RMM' })
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }))
    await waitFor(() =>
      expect(seen.find((s) => s.method === 'POST')?.body).toEqual({
        value: 'n-able',
        scope: 'WS-014',
      }),
    )
    // Found again by its key. The same tool under another name is not "wider than this tool".
    const undo = await screen.findByRole('button', {
      name: 'Undo the approval of N-able RMM on WS-014 only',
    })
    await user.click(undo)
    expect(
      await screen.findByText('The approval of N-able RMM on WS-014 only was taken back.'),
    ).toBeInTheDocument()
  })

  it('approves everywhere only when that is chosen, and says how far it reaches', async () => {
    const seen = handlers({ entries: [] })
    renderApp('/exposure')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Approve AnyDesk on WS-014' }))
    const dialog = await screen.findByRole('dialog', { name: 'Approve AnyDesk' })
    await user.click(within(dialog).getByRole('radio', { name: 'On every host' }))
    expect(dialog).toHaveTextContent('no longer raises an alert for it on any host')
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }))
    await waitFor(() =>
      expect(seen.find((s) => s.method === 'POST')?.body).toEqual({ value: 'anydesk' }),
    )
    expect(
      await screen.findByRole('button', { name: 'Undo the approval of AnyDesk on every host' }),
    ).toBeInTheDocument()
  })

  it('keeps the dialog open with the reason when an approval is refused', async () => {
    handlers()
    server.use(
      http.post(`${API}/reference-lists/approved_remote_tools/entries`, () =>
        error(409, 'conflict', 'Already on the list'),
      ),
    )
    renderApp('/exposure')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Approve AnyDesk on WS-014' }))
    const dialog = await screen.findByRole('dialog')
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }))
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('Already on the list')
  })

  it('offers an undo only for approvals people made that cover this row', async () => {
    handlers({
      tools: { items: [APPROVED] },
      entries: [
        entry({ id: 'far', scope: 'other-host' }),
        entry({ id: 'else', value: 'anydesk' }),
        entry({ id: 'org', organization_id: 'org-b' }),
        entry({ id: 'over', ends_at: '2020-01-01T00:00:00Z' }),
      ],
    })
    renderApp('/exposure')
    await toolRows()
    await waitFor(() => expect(screen.queryByRole('status')).not.toBeInTheDocument())
    expect(screen.queryByRole('button', { name: /Undo/ })).not.toBeInTheDocument()
  })

  it('says what an approval covers when it is wider than this tool', async () => {
    handlers({ tools: { items: [APPROVED] }, entries: [entry({ value: 'team*', scope: null })] })
    renderApp('/exposure')
    expect(
      await screen.findByRole('button', {
        name: 'Undo the approval of TeamViewer on every host (approved as team*)',
      }),
    ).toHaveTextContent('Undo team* on every host')
  })

  it('someone who may not manage the lists reads the page without the buttons', async () => {
    signedInAs(makeUser('viewer'))
    handlers()
    renderApp('/exposure')
    await toolRows()
    expect(screen.queryByRole('button', { name: /Approve|Undo/ })).not.toBeInTheDocument()
  })

  it('no endpoint log is "nothing to look at", never "none found"', async () => {
    handlers({ tools: { items: [], hosts_seen: 0 } })
    renderApp('/exposure')
    expect(await screen.findByText('There was nothing to look at')).toBeInTheDocument()
    const main = document.querySelector('main')
    expect(main).toHaveTextContent('no endpoint log')
    expect(main).not.toHaveTextContent(/all clear|No remote access tool was seen/)
  })

  it('an empty answer says how much was looked at', async () => {
    handlers({ tools: { items: [], hosts_seen: 9 } })
    renderApp('/exposure')
    expect(await screen.findByText('No remote access tool was seen')).toBeInTheDocument()
    expect(document.querySelector('main')).toHaveTextContent('9 hosts sent logs')
  })

  it.each([[[]], [[tool()]]])(
    'says how tools are recognised, and what that misses (%#)',
    async (items) => {
      handlers({ tools: { items } })
      renderApp('/exposure')
      expect(await screen.findByText(/A program that was renamed is missed/)).toBeInTheDocument()
    },
  )

  it.each([[[]], [[tool()]]])('says when older events were left out (%#)', async (items) => {
    handlers({ tools: { items, truncated: true } })
    renderApp('/exposure')
    expect(await screen.findByText(/older events were not looked at/i)).toBeInTheDocument()
    expect(screen.queryByText('No remote access tool was seen')).not.toBeInTheDocument()
  })

  it('keeps the period and the status in the address', async () => {
    const seen = handlers()
    renderApp('/exposure?days=7&status=unapproved')
    expect(await toolRows()).toHaveLength(1)
    expect(seen[0]?.url.searchParams.get('days')).toBe('7')
    expect(screen.getByLabelText('Seen in the last')).toHaveValue('7')
    await userEvent.setup().selectOptions(screen.getByLabelText('Status'), 'approved')
    expect((await toolRows())[0]).toHaveTextContent('TeamViewer')
  })

  it('shows loading, an error with a retry, and a refusal without one', async () => {
    handlers()
    let answer = () => error(500, 'internal_error', 'Backend is down')
    server.use(
      http.get(`${API}/remote-tools`, async () => {
        await delay(20)
        return answer()
      }),
    )
    const { unmount } = renderApp('/exposure')
    expect(await screen.findByRole('status', { name: 'Loading tools' })).toBeInTheDocument()
    expect(await screen.findByRole('alert')).toHaveTextContent('Backend is down')
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument()
    unmount()
    answer = () => error(403, 'forbidden', 'Not allowed for your role')
    renderApp('/exposure')
    expect(await screen.findByRole('alert')).toHaveTextContent('You do not have access to this')
    expect(screen.queryByRole('button', { name: 'Try again' })).not.toBeInTheDocument()
  })
})

describe('TRM-12 infrastructure', () => {
  beforeEach(() => {
    prefs.setOrganization(null)
    signedInAs(makeUser('analyst'))
  })
  const rows = async () =>
    within(await screen.findByRole('table', { name: 'Infrastructure' }))
      .getAllByRole('row')
      .slice(1)

  it('TRM-12-T01 TRM-12-T02 shows no owner, no logs and the findings of each device', async () => {
    handlers()
    renderApp('/exposure?tab=infrastructure')
    const [vpn, esx] = await rows()
    expect(vpn).toHaveTextContent('VPN')
    expect(vpn).toHaveTextContent('No owner recorded')
    expect(vpn).toHaveTextContent('No log source linked')
    expect(vpn).toHaveTextContent('A known hole is used in attacks')
    expect(vpn).toHaveTextContent('CVE-2024-0001')
    expect(vpn).toHaveTextContent('Reachable from the internet')
    expect(vpn).toHaveTextContent('waf, virtual patch')
    expect(esx).toHaveTextContent('Hypervisor')
    expect(esx).toHaveTextContent('platform team')
    expect(esx).toHaveTextContent('Last log')
    expect(esx).toHaveTextContent('None')
  })

  it('tells "linked but silent" and "stopped" from "sending"', async () => {
    handlers({
      assets: [
        asset({ id: '1', name: 'silent', last_event_at: null }),
        asset({
          id: '2',
          name: 'stopped',
          findings: [{ code: 'logs_stopped', severity: 'high', text: 'No log for 5 days' }],
        }),
      ],
    })
    renderApp('/exposure?tab=infrastructure')
    const [silent, stopped] = await rows()
    expect(silent).toHaveTextContent('Linked, but no log has arrived')
    expect(stopped).toHaveTextContent('Logs stopped')
  })

  it('filters by kind in the address, and an unknown kind in it is ignored', async () => {
    handlers()
    const { unmount } = renderApp('/exposure?tab=infrastructure&kind=nonsense')
    expect(await rows()).toHaveLength(2)
    await userEvent.setup().selectOptions(screen.getByLabelText('Kind'), 'vpn')
    expect(await rows()).toHaveLength(1)
    await userEvent.setup().selectOptions(screen.getByLabelText('Kind'), 'firewall')
    expect(await screen.findByText('No device of this kind')).toBeInTheDocument()
    unmount()
  })

  it('an empty list links to the import, already set to infrastructure', async () => {
    handlers({ assets: [] })
    renderApp('/exposure?tab=infrastructure')
    expect(await screen.findByText('No devices loaded')).toBeInTheDocument()
    expect(document.querySelector('main')).toHaveTextContent('not the same as having none')
    await userEvent.setup().click(screen.getByRole('link', { name: 'Import a device list' }))
    expect(await screen.findByLabelText('Kind of data')).toHaveValue('infrastructure')
  })

  it('does not offer the import to someone who cannot use it', async () => {
    signedInAs(makeUser('viewer'))
    handlers({ assets: [] })
    renderApp('/exposure?tab=infrastructure')
    await screen.findByText('No devices loaded')
    expect(screen.queryByRole('link', { name: 'Import a device list' })).not.toBeInTheDocument()
  })
})

describe('RSP-07 what to fix first', () => {
  beforeEach(() => {
    prefs.setOrganization('org-a')
    signedInAs(makeUser('analyst'))
  })
  const ranking = (extra: Partial<ExposureRanking> = {}) =>
    server.use(
      http.get(`${API}/exposure`, () =>
        HttpResponse.json({
          items: [
            {
              rank: 1,
              score: 85,
              reasons: [
                { text: 'A known hole is used in attacks', points: 50 },
                { text: 'Reachable from the internet', points: 45 },
                { text: 'A web application firewall is in front', points: -10 },
              ],
              asset: VPN,
            },
            { rank: 2, score: 0, reasons: [], asset: asset() },
          ],
          total: 2,
          ...extra,
        } satisfies ExposureRanking),
      ),
    )
  const url = '/exposure?tab=ranking'

  it('RSP-07-T01 T02 lists devices most urgent first, with what raises and what lowers', async () => {
    handlers()
    ranking()
    renderApp(url)
    const [first, second] = within(await screen.findByRole('table', { name: 'What to fix first' }))
      .getAllByRole('row')
      .slice(1)
    expect(first).toHaveTextContent('vpn-edge')
    expect(first).toHaveTextContent('85 of 100')
    expect(first).toHaveTextContent('No owner recorded')
    expect(first).toHaveTextContent('+50A known hole is used in attacks')
    expect(first).toHaveTextContent('−10, lowers itA web application firewall is in front')
    expect(second).toHaveTextContent('Nothing raises it')
  })

  it('says when not every device is in the list', async () => {
    handlers()
    ranking({ total: 340 })
    renderApp(url)
    expect(await screen.findByText('The first 2 of 340 devices.')).toBeInTheDocument()
  })

  it('has nothing to rank without a device list, and shows an error with a retry', async () => {
    handlers()
    ranking({ items: [], total: 0 })
    const { unmount } = renderApp(url)
    expect(await screen.findByText('No devices loaded')).toBeInTheDocument()
    unmount()
    server.use(http.get(`${API}/exposure`, () => error(500, 'internal_error', 'Down')))
    renderApp(url)
    expect(await screen.findByRole('alert')).toHaveTextContent('Down')
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument()
  })

  it('has no accessibility violations a script can find', async () => {
    handlers()
    ranking()
    const { container } = renderApp(url)
    await screen.findByRole('table', { name: 'What to fix first' })
    expect(await axe(container)).toHaveNoViolations()
  })
})

describe('deleting the device list', () => {
  const url = '/exposure?tab=infrastructure'
  const deletes = () => {
    const seen: (string | null)[] = []
    server.use(
      http.delete(`${API}/infrastructure`, ({ request }) => {
        seen.push(request.headers.get('x-organization'))
        return HttpResponse.json({ deleted: 2 })
      }),
    )
    return seen
  }
  beforeEach(() => {
    prefs.setOrganization('org-a')
    signedInAs(makeUser('admin'))
  })

  it('names the organization and the number of records, and wants the name typed', async () => {
    handlers()
    const seen = deletes()
    renderApp(url)
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Delete the device list…' }))
    const dialog = await screen.findByRole('dialog')
    expect(dialog).toHaveTextContent('2 devices of Northwind Traders')
    expect(dialog).toHaveTextContent('cannot be undone')
    const confirm = within(dialog).getByRole('button', { name: 'Delete' })
    expect(confirm).toBeDisabled()
    await user.type(within(dialog).getByLabelText('Confirmation'), 'Northwind Traders')
    await user.click(confirm)
    expect(
      await screen.findByText('2 devices of Northwind Traders were deleted.'),
    ).toBeInTheDocument()
    expect(seen).toEqual(['org-a'])
  })

  it('asks for an organization first, and offers nothing to others', async () => {
    prefs.setOrganization(null)
    handlers()
    const { unmount } = renderApp(url)
    expect(
      await screen.findByText('Choose an organization at the top to delete its device list.'),
    ).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /Delete/ })).not.toBeInTheDocument()
    unmount()
    signedInAs(makeUser('analyst'))
    renderApp(url)
    await screen.findByRole('table', { name: 'Infrastructure' })
    expect(document.querySelector('main')).not.toHaveTextContent(/delete/i)
  })

  it('keeps the dialog and says why when it is refused', async () => {
    handlers()
    server.use(http.delete(`${API}/infrastructure`, () => error(403, 'forbidden', 'Not allowed')))
    renderApp(url)
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Delete the device list…' }))
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('Confirmation'), 'Northwind Traders')
    await user.click(within(dialog).getByRole('button', { name: 'Delete' }))
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('Not allowed')
  })
})

describe('tools and devices: the page', () => {
  beforeEach(() => {
    prefs.setOrganization('org-a')
    signedInAs(makeUser('analyst'))
  })
  afterEach(() => delete document.documentElement.dataset.theme)

  it('moves between the tabs with the keyboard and keeps the tab in the address', async () => {
    handlers()
    renderApp('/exposure')
    const user = userEvent.setup()
    const first = await screen.findByRole('tab', { name: 'Remote access tools' })
    first.focus()
    await user.keyboard('{ArrowRight}')
    expect(await screen.findByRole('table', { name: 'Infrastructure' })).toBeInTheDocument()
  })

  it('opens the approval with the keyboard and gives focus back on Escape', async () => {
    handlers()
    renderApp('/exposure')
    const user = userEvent.setup()
    const button = await screen.findByRole('button', { name: 'Approve AnyDesk on WS-014' })
    button.focus()
    await user.keyboard('{Enter}')
    await screen.findByRole('dialog')
    await user.keyboard('{Escape}')
    await waitFor(() => expect(button).toHaveFocus())
  })

  it('shows names from logs and files as text, and lets long ones wrap', async () => {
    const markup = '<img src=x onerror=alert(1)>'
    handlers({
      tools: { items: [tool({ tool: markup, host: LONG, accounts: [LONG] })] },
      assets: [asset({ name: markup, owner: LONG })],
    })
    const { unmount } = renderApp('/exposure')
    expect(await screen.findByText(markup)).toBeInTheDocument()
    expect(document.querySelector('main img')).toBeNull()
    for (const long of screen.getAllByText(LONG))
      expect(long.closest('.wrap-anywhere')).toBeTruthy()
    unmount()
    renderApp('/exposure?tab=infrastructure')
    expect(await screen.findByText(markup)).toBeInTheDocument()
    expect(screen.getByText(LONG).closest('.wrap-anywhere')).toBeTruthy()
  })

  it.each(['light', 'dark'])('has no accessibility violations a script can find, %s', async (t) => {
    if (t === 'dark') document.documentElement.dataset.theme = 'dark'
    handlers()
    const first = renderApp('/exposure')
    await toolRows()
    expect(await axe(first.container)).toHaveNoViolations()
    await userEvent.setup().click(screen.getByRole('button', { name: 'Approve AnyDesk on WS-014' }))
    expect(await axe(await screen.findByRole('dialog'))).toHaveNoViolations()
    first.unmount()
    const second = renderApp('/exposure?tab=infrastructure')
    await screen.findByRole('table', { name: 'Infrastructure' })
    expect(await axe(second.container)).toHaveNoViolations()
  })
})
