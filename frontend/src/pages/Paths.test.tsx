import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import { makeUser } from '@/test/fixtures'
import { renderApp, signedInAs } from '@/test/render'
import { API, server } from '@/test/server'

const node = (type: string, ref: string, label: string, target = false) => ({
  key: `${type}:${ref}`,
  type,
  label,
  target,
})
const edge = (source: string, target: string, kind: string) => ({ source, target, kind })

const NODES = [
  node('identity', 'i-bob', 'Bob Brooks'),
  node('identity', 'i-carol', 'Carol Diaz'),
  node('group', 'helpdesk', 'Help Desk'),
  node('role', 'ops', 'Infrastructure Operator'),
  node('permission', 'put', 'iam:PutRolePolicy'),
  node('permission', 'attach', 'iam:AttachUserPolicy'),
  node('admin', '*', 'Administrator access', true),
]
const EDGES = [
  edge('identity:i-bob', 'group:helpdesk', 'member_of'),
  edge('group:helpdesk', 'role:ops', 'has_role'),
  edge('role:ops', 'permission:put', 'grants'),
  edge('permission:put', 'admin:*', 'escalates'),
  edge('identity:i-carol', 'permission:attach', 'has_permission'),
  edge('permission:attach', 'admin:*', 'escalates'),
]
const SUMMARY = {
  identities: 120,
  with_path: 2,
  already_admin: 3,
  no_path: 100,
  too_long: 0,
  unknown: 15,
  shortest: 2,
  longest: 4,
  links_loaded: true,
  max_depth: 12,
  graph_nodes: 40,
  graph_edges: 60,
}
const ITEMS = [
  {
    identity_id: 'i-carol',
    name: 'Carol Diaz',
    external_id: 'carol@x.test',
    source: 'idp',
    enabled: true,
    status: 'path',
    length: 2,
    via: 'iam:AttachUserPolicy',
    summary: 'Carol Diaz → iam:AttachUserPolicy → Administrator access',
  },
  {
    identity_id: 'i-bob',
    name: 'Bob Brooks',
    external_id: 'bob@x.test',
    source: 'idp',
    enabled: true,
    status: 'path',
    length: 4,
    via: 'Help Desk',
    summary:
      'Bob Brooks → Help Desk → Infrastructure Operator → iam:PutRolePolicy → Administrator access',
  },
]

function handlers(extra: Parameters<typeof server.use> = []) {
  server.use(
    ...extra,
    http.get(`${API}/organizations`, () => HttpResponse.json({ items: [], total: 0 })),
    http.get(`${API}/identities/escalation-summary`, () => HttpResponse.json(SUMMARY)),
    http.get(`${API}/identities/escalation-paths`, () =>
      HttpResponse.json({ items: ITEMS, total: 2, page: 1, page_size: 25 }),
    ),
    http.get(`${API}/privilege-graph`, () =>
      HttpResponse.json({
        nodes: NODES,
        edges: EDGES,
        truncated: false,
        total_paths: 2,
        shown_paths: 2,
        total_nodes: NODES.length,
        max_nodes: 300,
        max_depth: 12,
      }),
    ),
    http.get(`${API}/identities/i-bob/escalation-path`, () =>
      HttpResponse.json({
        identity_id: 'i-bob',
        status: 'path',
        length: 4,
        nodes: [NODES[0], NODES[2], NODES[3], NODES[4], NODES[6]],
        edges: EDGES.slice(0, 4),
        steps: [
          'Bob Brooks is a member of Help Desk',
          'Help Desk holds the role Infrastructure Operator',
          'Infrastructure Operator carries iam:PutRolePolicy',
          'iam:PutRolePolicy lets the holder reach Administrator access',
        ],
        depth_limited: false,
        max_depth: 12,
      }),
    ),
  )
}

describe('UI-04 privilege path graph', () => {
  beforeEach(() => signedInAs(makeUser('analyst')))

  it('UI-04-T01 draws the nodes and the edges of the seeded escalation path', async () => {
    handlers()
    renderApp('/paths')
    const graph = await screen.findByRole('group', { name: /Privilege graph/ })
    for (const label of [
      'Bob Brooks',
      'Help Desk',
      'Infrastructure Operator',
      'iam:PutRolePolicy',
    ]) {
      expect(within(graph).getByText(label)).toBeInTheDocument()
    }
    expect(within(graph).getAllByText('Administrator access').length).toBeGreaterThan(0)
    expect(graph.querySelectorAll('[data-edge]')).toHaveLength(EDGES.length)
    expect(graph.querySelectorAll('[data-node]')).toHaveLength(NODES.length)
  })

  it('UI-04-T02 selecting a user highlights the shortest path and writes it out in words', async () => {
    handlers()
    renderApp('/paths')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Show the path of Bob Brooks' }))
    const steps = await screen.findByRole('list', { name: 'Path in words' })
    expect(within(steps).getAllByRole('listitem')).toHaveLength(4)
    expect(
      within(steps).getByText('Help Desk holds the role Infrastructure Operator'),
    ).toBeInTheDocument()
    const graph = screen.getByRole('group', { name: /Privilege graph/ })
    await vi.waitFor(() =>
      expect(graph.querySelectorAll('[data-edge][data-highlight="true"]')).toHaveLength(4),
    )
    expect(graph.querySelectorAll('[data-edge][data-highlight="false"]')).toHaveLength(2)
    expect(screen.getByRole('button', { name: 'Show the path of Bob Brooks' })).toHaveAttribute(
      'aria-pressed',
      'true',
    )
  })

  it('selecting a person in the graph does the same as selecting the row', async () => {
    handlers()
    renderApp('/paths')
    const user = userEvent.setup()
    const graph = await screen.findByRole('group', { name: /Privilege graph/ })
    await user.click(within(graph).getByRole('button', { name: 'Bob Brooks' }))
    expect(await screen.findByRole('list', { name: 'Path in words' })).toBeInTheDocument()
  })

  it('lists who can escalate, shortest first, with the number of steps', async () => {
    handlers()
    renderApp('/paths')
    const table = await screen.findByRole('table', {
      name: 'Identities that can reach administrator access',
    })
    const rows = within(table).getAllByRole('row').slice(1)
    expect(rows[0]).toHaveTextContent('Carol Diaz')
    expect(rows[0]).toHaveTextContent('2 steps')
    expect(rows[1]).toHaveTextContent('Bob Brooks')
    expect(rows[1]).toHaveTextContent('4 steps')
    expect(screen.getByText('Can reach admin')).toBeInTheDocument()
  })

  it('says what the answer rests on when no group data has been imported', async () => {
    handlers([
      http.get(`${API}/identities/escalation-summary`, () =>
        HttpResponse.json({ ...SUMMARY, links_loaded: false }),
      ),
    ])
    renderApp('/paths')
    expect(await screen.findByText(/No group or role data has been imported/)).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Import access links' })).toHaveAttribute(
      'href',
      '/import',
    )
  })

  it('says so when nobody can reach administrator access', async () => {
    handlers([
      http.get(`${API}/identities/escalation-paths`, () =>
        HttpResponse.json({ items: [], total: 0, page: 1, page_size: 25 }),
      ),
      http.get(`${API}/privilege-graph`, () =>
        HttpResponse.json({
          nodes: [],
          edges: [],
          truncated: false,
          total_paths: 0,
          shown_paths: 0,
          total_nodes: 0,
          max_nodes: 300,
          max_depth: 12,
        }),
      ),
    ])
    renderApp('/paths')
    // Both the graph and the table say it.
    expect((await screen.findAllByText(/No identity can reach administrator access/)).length).toBe(
      2,
    )
  })

  it('tells the reader when paths were left out to keep the picture readable', async () => {
    handlers([
      http.get(`${API}/privilege-graph`, () =>
        HttpResponse.json({
          nodes: NODES,
          edges: EDGES,
          truncated: true,
          total_paths: 90,
          shown_paths: 2,
          total_nodes: 700,
          max_nodes: 300,
          max_depth: 12,
        }),
      ),
    ])
    renderApp('/paths')
    expect(await screen.findByText(/Showing the 2 shortest of 90 paths/)).toBeInTheDocument()
  })

  it('has no accessibility violations a script can find', async () => {
    handlers()
    const { container } = renderApp('/paths')
    await screen.findByRole('group', { name: /Privilege graph/ })
    expect(await axe(container)).toHaveNoViolations()
  })
})
