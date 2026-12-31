import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import { makeUser } from '@/test/fixtures'
import { renderApp, signedInAs } from '@/test/render'
import { API, server } from '@/test/server'

const node = (key: string, type: string, label: string, over: Record<string, unknown> = {}) => ({
  key,
  type,
  label,
  organization: 'Demo Org',
  risk: null,
  ownership: null,
  severity: null,
  integration_id: null,
  ...over,
})
const MAP = {
  nodes: [
    node('o:ana', 'owner', 'ana@x.test', { ownership: 'ok' }),
    node('o:gone', 'owner', 'gone@x.test', { ownership: 'departed' }),
    node('i:a', 'integration', 'Mailer', {
      risk: 'high',
      ownership: 'none',
      severity: 'high',
      integration_id: 'a',
    }),
    node('i:b', 'integration', 'Zapier', {
      risk: 'critical',
      ownership: 'departed',
      severity: 'critical',
      integration_id: 'b',
    }),
    node('i:c', 'integration', 'Loom', { risk: 'medium', ownership: 'ok', integration_id: 'c' }),
    node('d:mail', 'data', 'mail'),
  ],
  edges: [
    { source: 'o:ana', target: 'i:c', kind: 'owns', access: null },
    { source: 'o:gone', target: 'i:b', kind: 'owns', access: null },
    { source: 'i:a', target: 'd:mail', kind: 'reaches', access: 'write' },
    { source: 'i:b', target: 'i:c', kind: 'creates', access: null },
  ],
  truncated: false,
  total_integrations: 3,
  shown_integrations: 3,
}
const BLAST = {
  found: true,
  message: null,
  organizations: [
    {
      organization_id: 'o1',
      organization: 'Demo Org',
      integrations: [
        { id: 'a', name: 'Mailer', vendor: 'Acme', source: 'entra', via: null, depth: 0 },
      ],
      data: [{ category: 'mail', access: 'write' }],
      systems: ['entra'],
      users: ['ana@x.test'],
      organization_wide: false,
      organization_wide_scopes: [],
      identities_in_organization: 10,
      unrecognised_scopes: 0,
      risk: 'high',
    },
  ],
}

function respond(map: unknown = MAP) {
  const seen: string[] = []
  const blast: string[] = []
  server.use(
    http.get(`${API}/organizations`, () => HttpResponse.json({ items: [], total: 0 })),
    http.get(`${API}/trust/map`, ({ request }) => {
      seen.push(new URL(request.url).search)
      return HttpResponse.json(map as never)
    }),
    http.get(`${API}/trust/blast-radius`, ({ request }) => {
      blast.push(new URL(request.url).search)
      return HttpResponse.json(BLAST)
    }),
  )
  return { seen, blast }
}

describe('UI-05 trust map page', () => {
  beforeEach(() => signedInAs(makeUser('analyst')))

  it('draws owners, integrations and data, and marks ones with no owner or a departed owner', async () => {
    respond()
    renderApp('/trust-map')
    await screen.findByRole('group', { name: /Trust map: 6 nodes and 4 links/ })
    const nodes = screen.getAllByTestId('trust-node')

    expect(nodes.map((n) => n.getAttribute('data-node'))).toEqual([
      'owner',
      'owner',
      'integration',
      'integration',
      'integration',
      'data',
    ])
    const orphans = nodes.filter((n) => n.getAttribute('data-orphan') === 'true')
    expect(orphans.map((n) => n.getAttribute('data-key')).sort()).toEqual(['i:a', 'i:b', 'o:gone'])
    expect(screen.getByRole('button', { name: 'Mailer, no owner' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Zapier, owner has left' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Loom' })).toBeInTheDocument()
  })

  it('draws more access as a thicker line and "can create" as dashed', async () => {
    respond()
    renderApp('/trust-map')
    await screen.findByRole('group', { name: /Trust map/ })
    const edges = screen.getAllByTestId('trust-edge')
    const reach = edges.find((e) => e.getAttribute('data-edge') === 'reaches')!
    const creates = edges.find((e) => e.getAttribute('data-edge') === 'creates')!

    expect(reach.getAttribute('data-access')).toBe('write')
    expect(Number(reach.getAttribute('stroke-width'))).toBeGreaterThan(1)
    expect(creates.getAttribute('stroke-dasharray')).toBeTruthy()
  })

  it('shows the blast radius of an integration when it is chosen, from the graph or the table', async () => {
    const { blast } = respond()
    renderApp('/trust-map')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Mailer, no owner' }))

    const panel = await screen.findByRole('region', { name: 'What it could reach' })
    expect(
      await within(panel).findByRole('table', { name: 'Integrations reached' }),
    ).toBeInTheDocument()
    expect(blast.at(-1)).toContain('integration=a')

    await user.click(screen.getByRole('button', { name: 'Show what Loom could reach' }))
    await vi.waitFor(() => expect(blast.at(-1)).toContain('integration=c'))
  })

  it('lists the same map as a table for people who cannot use the picture', async () => {
    respond()
    renderApp('/trust-map')
    const table = await screen.findByRole('table', { name: 'Integrations on the trust map' })
    const rows = within(table).getAllByRole('row')

    expect(rows).toHaveLength(4)
    const zapier = rows.find((r) => r.textContent?.includes('Zapier'))!
    expect(zapier).toHaveTextContent('gone@x.test')
    expect(zapier).toHaveTextContent('Owner has left')
    const mailer = rows.find((r) => r.textContent?.includes('Mailer'))!
    expect(mailer).toHaveTextContent('No owner recorded')
    expect(mailer).toHaveTextContent('mail: reads and changes')
  })

  it('sends the filters to the server', async () => {
    const { seen } = respond()
    renderApp('/trust-map')
    const user = userEvent.setup()
    await screen.findByRole('group', { name: /Trust map/ })
    await user.selectOptions(screen.getByLabelText('Scope risk'), 'high')
    await user.selectOptions(screen.getByLabelText('Reaches'), 'mail')
    await user.type(screen.getByLabelText('Vendor'), 'zap')

    await vi.waitFor(() => {
      const last = seen.at(-1) ?? ''
      expect(last).toContain('risk=high')
      expect(last).toContain('category=mail')
      expect(last).toContain('vendor=zap')
    })
  })

  it('says when only the riskiest are shown', async () => {
    respond({ ...MAP, truncated: true, total_integrations: 140, shown_integrations: 60 })
    renderApp('/trust-map')
    expect(
      await screen.findByText(/Showing the 60 riskiest of 140 integrations/),
    ).toBeInTheDocument()
  })

  it('points to the import when nothing has been imported', async () => {
    respond({
      nodes: [],
      edges: [],
      truncated: false,
      total_integrations: 0,
      shown_integrations: 0,
    })
    renderApp('/trust-map')
    expect(await screen.findByText('No integrations to show')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Import integrations' })).toBeInTheDocument()
  })

  it('shows a name with markup as text', async () => {
    respond({
      ...MAP,
      nodes: [node('i:x', 'integration', '<img src=x onerror=alert(1)>', { integration_id: 'x' })],
      edges: [],
    })
    const { container } = renderApp('/trust-map')
    expect((await screen.findAllByText('<img src=x onerror=alert(1)>')).length).toBeGreaterThan(0)
    expect(container.querySelector('img[src="x"]')).toBeNull()
  })

  it('has no accessibility violations a script can find', async () => {
    respond()
    const { container } = renderApp('/trust-map')
    await screen.findByRole('table', { name: 'Integrations on the trust map' })
    expect(await axe(container)).toHaveNoViolations()
  })
})
