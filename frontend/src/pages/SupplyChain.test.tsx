import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { axe } from 'vitest-axe'
import type {
  DependencyReview,
  DependencyReviewPage,
  ManifestReport,
  SupplyFinding,
  SupplyFindingPage,
  SupplyPackage,
  SupplyProject,
  SupplyProjectDetail,
} from '@/api/supply'
import { prefs } from '@/lib/prefs'
import { makeUser } from '@/test/fixtures'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'

const ID = '11111111-1111-4111-8111-111111111111'
const OTHER = '22222222-2222-4222-8222-222222222222'

const pkg = (extra: Partial<SupplyPackage> = {}): SupplyPackage => ({
  ecosystem: 'npm',
  name: 'qs',
  version: '6.5.2',
  requirement: '6.5.2',
  pinned: true,
  direct: false,
  dev: false,
  depth: 3,
  path: ['express', 'body-parser', 'qs'],
  ...extra,
})
const project = (extra: Partial<SupplyProject> = {}): SupplyProject => ({
  id: ID,
  organization_id: 'org-a',
  name: 'web-shop',
  manifest: 'package-lock.json',
  kind: 'package_lock',
  ecosystem: 'npm',
  owner: 'ana@example.test',
  packages: 40,
  direct: 8,
  unpinned: 1,
  findings: 2,
  worst_severity: 'high',
  complete: true,
  incomplete_reason: null,
  problem_count: 0,
  updated_at: '2026-12-01T10:00:00Z',
  synthetic: true,
  ...extra,
})
const finding = (extra: Partial<SupplyFinding> = {}): SupplyFinding => ({
  project_id: ID,
  project: 'web-shop',
  organization_id: 'org-a',
  owner: 'ana@example.test',
  advisory_id: 'GHSA-aaaa-bbbb-cccc',
  aliases: ['CVE-2022-0001'],
  kind: 'vulnerable',
  severity: 'high',
  title: 'Slow parsing of crafted input',
  fixed_in: '6.5.3',
  certain: true,
  package: pkg(),
  ...extra,
})
const LOOSE = finding({
  advisory_id: 'MAL-2026-1',
  aliases: [],
  kind: 'malicious',
  severity: 'critical',
  title: 'Steals tokens',
  fixed_in: null,
  certain: false,
  package: pkg({
    name: 'left-lib',
    version: null,
    requirement: '^1.0',
    pinned: false,
    direct: true,
    depth: 1,
    path: ['left-lib'],
  }),
})

const PROJECTS = [
  project(),
  project({
    id: OTHER,
    organization_id: 'org-b',
    name: 'billing',
    manifest: 'requirements.txt',
    kind: 'requirements',
    ecosystem: 'pypi',
    owner: null,
    packages: 12,
    findings: 0,
    worst_severity: null,
    unpinned: 0,
  }),
]

function handlers({
  projects = PROJECTS,
  findings = [LOOSE, finding()],
  detail = {},
  advisoryProblems = 0,
}: {
  projects?: SupplyProject[]
  findings?: SupplyFinding[]
  detail?: Partial<SupplyProjectDetail>
  advisoryProblems?: number
} = {}) {
  const seen: URLSearchParams[] = []
  server.use(
    http.get(`${API}/supply/projects`, () =>
      HttpResponse.json({
        items: projects,
        packages: projects.reduce((n, p) => n + p.packages, 0),
        affected_projects: projects.filter((p) => p.findings > 0).length,
        advisory_problems: advisoryProblems,
      }),
    ),
    http.get(`${API}/supply/projects/:id`, ({ params }) => {
      const found = projects.find((p) => p.id === params.id)
      if (!found) return error(404, 'not_found', 'No such project')
      return HttpResponse.json({
        ...found,
        items: [pkg(), LOOSE.package],
        project_findings: found.findings ? findings : [],
        problems: [],
        ...detail,
      } satisfies SupplyProjectDetail)
    }),
    http.get(`${API}/supply/findings`, ({ request }) => {
      seen.push(new URL(request.url).searchParams)
      return HttpResponse.json({
        items: findings,
        total: findings.length,
        page: 1,
        page_size: 25,
        by_severity: {},
        advisory_problems: advisoryProblems,
      } satisfies SupplyFindingPage)
    }),
    ...overviewHandlers(),
  )
  return seen
}

describe('TRM-07 supply chain: applications', () => {
  beforeEach(() => signedInAs(makeUser('analyst')))

  it('lists each application with its packages, what is not pinned and the worst finding', async () => {
    handlers()
    renderApp('/supply-chain')
    const table = await screen.findByRole('table', { name: 'Applications' })
    const rows = within(table).getAllByRole('row').slice(1)
    expect(rows[0]).toHaveTextContent('web-shop')
    expect(rows[0]).toHaveTextContent('npm lockfile')
    expect(rows[0]).toHaveTextContent('40')
    expect(rows[0]).toHaveTextContent('8 direct')
    expect(rows[0]).toHaveTextContent('high')
    expect(rows[0]).toHaveTextContent('2 findings')
    expect(rows[1]).toHaveTextContent('No owner recorded')
    expect(rows[1]).toHaveTextContent('None known')
  })

  it('names the organization of each row only while all of them are viewed', async () => {
    handlers()
    renderApp('/supply-chain')
    const table = await screen.findByRole('table', { name: 'Applications' })
    expect(await within(table).findByText('Contoso Health')).toBeInTheDocument()
    await userEvent
      .setup()
      .selectOptions(screen.getByRole('combobox', { name: 'Organization' }), 'Northwind Traders')
    await waitFor(() =>
      expect(screen.queryByRole('columnheader', { name: 'Organization' })).not.toBeInTheDocument(),
    )
  })

  it('says that nothing is loaded, which is not the same as nothing wrong', async () => {
    handlers({ projects: [], findings: [] })
    renderApp('/supply-chain?tab=findings')
    expect(await screen.findByText('Nothing to check yet')).toBeInTheDocument()
    expect(screen.getByText(/That is not a clean result/)).toBeInTheDocument()
    await userEvent.setup().click(screen.getByRole('tab', { name: /Applications/ }))
    expect(await screen.findByText('No dependency lists yet')).toBeInTheDocument()
  })

  it('shows a skeleton, then an error with a retry that works', async () => {
    let fail = true
    handlers()
    server.use(
      http.get(`${API}/supply/projects`, () =>
        fail ? error(500, 'internal_error', 'Backend is down') : undefined,
      ),
    )
    renderApp('/supply-chain')
    expect(await screen.findByRole('status', { name: 'Loading applications' })).toBeInTheDocument()
    expect(await screen.findByRole('alert')).toHaveTextContent('Backend is down')
    fail = false
    await userEvent.setup().click(screen.getByRole('button', { name: 'Try again' }))
    expect(await screen.findByRole('table', { name: 'Applications' })).toBeInTheDocument()
  })

  it('says so when the server refuses, and a customer cannot open the page at all', async () => {
    handlers()
    server.use(
      http.get(`${API}/supply/projects`, () =>
        error(403, 'forbidden', 'Not allowed for your role'),
      ),
    )
    const { unmount } = renderApp('/supply-chain')
    expect(await screen.findByRole('alert')).toHaveTextContent('You do not have access to this')
    expect(screen.queryByRole('button', { name: 'Try again' })).not.toBeInTheDocument()
    unmount()
    signedInAs(makeUser('customer'))
    renderApp('/supply-chain')
    expect(await screen.findByRole('heading', { name: /do not have access/ })).toBeInTheDocument()
  })
})

describe('TRM-08 supply chain: findings', () => {
  beforeEach(() => signedInAs(makeUser('analyst')))

  it('shows the path down from the application, the fix, and how certain it is in words', async () => {
    handlers()
    renderApp('/supply-chain?tab=findings')
    const table = await screen.findByRole('table', { name: 'Findings' })
    const [loose, sure] = within(table).getAllByRole('row').slice(1)
    const path = within(sure!).getByRole('list', { name: 'Path to qs' })
    expect(
      within(path)
        .getAllByRole('listitem')
        .map((li) => li.textContent),
    ).toEqual(['web-shop', '→express', '→body-parser', '→qs'])
    expect(sure).toHaveTextContent('Certain')
    expect(sure).toHaveTextContent('Update to 6.5.3 or later')
    expect(sure).toHaveTextContent('GHSA-aaaa-bbbb-cccc · CVE-2022-0001')
    expect(loose).toHaveTextContent('May be affected: the version is not pinned')
    expect(loose).toHaveTextContent('not pinned (^1.0)')
    expect(loose).toHaveTextContent('malicious')
    expect(loose).toHaveTextContent('Remove it: no safe version is listed')
  })

  it('reads the filters from the address and writes them back to it', async () => {
    const seen = handlers()
    renderApp('/supply-chain?tab=findings&severity=high&q=qs&page=2')
    await screen.findByRole('table', { name: 'Findings' })
    expect(Object.fromEntries(seen[0]!)).toMatchObject({ severity: 'high', q: 'qs', page: '2' })
    expect(screen.getByLabelText('Severity')).toHaveValue('high')
    const user = userEvent.setup()
    await user.clear(screen.getByLabelText('Search'))
    await user.type(screen.getByLabelText('Search'), 'left')
    await waitFor(() => expect(seen.at(-1)!.get('q')).toBe('left'))
    expect(seen.at(-1)!.get('page')).toBe('1')
    await user.selectOptions(screen.getByLabelText('Severity'), 'critical')
    await waitFor(() => expect(seen.at(-1)!.get('severity')).toBe('critical'))
    // the filters are in the links on the page, so an application opens on the same view
    expect(
      within(screen.getByRole('table', { name: 'Findings' })).getAllByRole('link')[0],
    ).toHaveAttribute(
      'href',
      expect.stringMatching(/q=left.*severity=critical|severity=critical.*q=left/),
    )
  })

  it('ignores a filter value nobody offers', async () => {
    const seen = handlers()
    renderApp('/supply-chain?tab=findings&severity=awful&page=-3')
    await screen.findByRole('table', { name: 'Findings' })
    expect(seen[0]!.get('severity')).toBeNull()
    expect(seen[0]!.get('page')).toBe('1')
  })

  it('offers to clear filters that match nothing', async () => {
    const seen = handlers({ findings: [] })
    renderApp('/supply-chain?tab=findings&q=zzz')
    expect(await screen.findByText('No findings match')).toBeInTheDocument()
    await userEvent.setup().click(screen.getByRole('button', { name: 'Clear the filters' }))
    expect(await screen.findByText('No known bad packages')).toBeInTheDocument()
    expect(seen.at(-1)!.get('q')).toBeNull()
  })

  it('shows names from a file as text, never as markup', async () => {
    const name = '<img src=x onerror=alert(1)>'
    handlers({ findings: [finding({ project: name, package: pkg({ name, path: [name] }) })] })
    const { container } = renderApp('/supply-chain?tab=findings')
    expect((await screen.findAllByText(name)).length).toBeGreaterThan(1)
    expect(container.querySelector('img[src="x"]')).toBeNull()
  })
})

describe('TRM-07 supply chain: one application', () => {
  beforeEach(() => signedInAs(makeUser('analyst')))

  it('opens from a link, and closing it moves focus into the page', async () => {
    handlers()
    renderApp(`/supply-chain?project=${ID}`)
    const dialog = await screen.findByRole('dialog', { name: 'web-shop' })
    expect(dialog).toContainElement(document.activeElement as HTMLElement)
    expect(await within(dialog).findByText('Synthetic demo data')).toBeInTheDocument()
    expect(within(dialog).getByRole('region', { name: 'Findings' })).toHaveTextContent(
      'What to do: Update to 6.5.3 or later',
    )
    await userEvent.setup().keyboard('{Escape}')
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    await waitFor(() => expect(screen.getByRole('link', { name: 'web-shop' })).toHaveFocus())
  })

  it('gives focus back to the finding that opened it', async () => {
    handlers()
    renderApp('/supply-chain?tab=findings')
    const table = await screen.findByRole('table', { name: 'Findings' })
    const link = within(table).getAllByRole('link', { name: 'web-shop' })[1]!
    link.focus()
    const user = userEvent.setup()
    await user.keyboard('{Enter}')
    await user.click(
      within(await screen.findByRole('dialog', { name: 'web-shop' })).getByRole('button', {
        name: 'Close',
      }),
    )
    await waitFor(() =>
      expect(within(table).getAllByRole('link', { name: 'web-shop' })[1]).toHaveFocus(),
    )
  })

  it('finds packages by name and shows only the ones that are not pinned', async () => {
    handlers()
    renderApp(`/supply-chain?project=${ID}`)
    const section = await screen.findByRole('region', { name: 'Packages' })
    expect(section).toHaveTextContent('Showing 2 of 2 packages')
    const user = userEvent.setup()
    await user.selectOptions(within(section).getByLabelText('Show'), 'unpinned')
    expect(within(section).getAllByRole('row')).toHaveLength(2)
    expect(section).toHaveTextContent('left-lib')
    await user.type(within(section).getByLabelText('Find a package'), 'zzz')
    expect(section).toHaveTextContent('No packages match.')
  })

  it('draws a long list a part at a time', async () => {
    handlers({
      detail: { items: Array.from({ length: 120 }, (_, i) => pkg({ name: `pkg-${i}` })) },
    })
    renderApp(`/supply-chain?project=${ID}`)
    const section = await screen.findByRole('region', { name: 'Packages' })
    expect(within(section).getAllByRole('row')).toHaveLength(51)
    await userEvent
      .setup()
      .click(within(section).getByRole('button', { name: 'Show more packages' }))
    expect(within(section).getAllByRole('row')).toHaveLength(101)
  })

  it('an unknown or malformed id is not found, and a malformed one is never requested', async () => {
    const asked: string[] = []
    handlers()
    server.events.on('request:start', ({ request }) => void asked.push(request.url))
    const { unmount } = renderApp('/supply-chain?project=33333333-3333-4333-8333-333333333333')
    expect(await screen.findByText(/There is no such application here/)).toBeInTheDocument()
    unmount()
    renderApp('/supply-chain?project=../../users')
    expect(await screen.findByText(/There is no such application here/)).toBeInTheDocument()
    expect(asked.filter((url) => url.endsWith('/users'))).toEqual([])
    server.events.removeAllListeners()
  })

  it('only someone who may purge data can delete it, and only after confirming', async () => {
    handlers()
    const { unmount } = renderApp(`/supply-chain?project=${ID}`)
    await screen.findByRole('region', { name: 'Packages' })
    expect(screen.queryByRole('button', { name: /Delete this application/ })).toBeNull()
    unmount()

    signedInAs(makeUser('admin'))
    let deleted: { id: unknown; organization: string | null } | null = null
    let left = PROJECTS
    server.use(
      http.get(`${API}/supply/projects`, () =>
        HttpResponse.json({
          items: left,
          packages: 52,
          affected_projects: 1,
          advisory_problems: 0,
        }),
      ),
      http.delete(`${API}/supply/projects/:id`, ({ params, request }) => {
        deleted = { id: params.id, organization: request.headers.get('x-organization') }
        left = PROJECTS.slice(1)
        return new HttpResponse(null, { status: 204 })
      }),
    )
    renderApp(`/supply-chain?project=${ID}`)
    const user = userEvent.setup()
    const start = await screen.findByRole('button', { name: 'Delete this application' })
    await user.click(start)
    expect(deleted).toBeNull()
    expect(screen.getByRole('button', { name: 'Keep it' })).toHaveFocus()
    await user.click(screen.getByRole('button', { name: 'Keep it' }))
    expect(start).toHaveFocus()
    await user.click(start)
    await user.click(screen.getByRole('button', { name: 'Yes, delete it' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    expect(deleted).toEqual({ id: ID, organization: 'org-a' })
    await waitFor(() =>
      expect(screen.queryByRole('link', { name: 'web-shop' })).not.toBeInTheDocument(),
    )
    expect(document.activeElement).not.toBe(document.body)
  })
})

describe('TRM-08 supply chain: what could not be checked', () => {
  const partial = project({
    name: 'half-app',
    findings: 0,
    worst_severity: null,
    complete: false,
    incomplete_reason: '2 lines were left out',
    problem_count: 2,
  })
  beforeEach(() => signedInAs(makeUser('analyst')))

  it('marks an incomplete list with the reason, and does not call it free of findings', async () => {
    handlers({ projects: [partial, project()] })
    renderApp('/supply-chain')
    const table = await screen.findByRole('table', { name: 'Applications' })
    const [half, whole] = within(table).getAllByRole('row').slice(1)
    expect(half).toHaveTextContent('incomplete list')
    expect(half).toHaveTextContent('2 lines were left out')
    expect(half).toHaveTextContent('None found, but the list is incomplete')
    expect(whole).not.toHaveTextContent('incomplete')
  })

  it('the drawer says why and lists the lines that were left out', async () => {
    handlers({
      projects: [{ ...partial, problem_count: 150 }],
      detail: {
        problems: [
          { line: 4, message: 'Installed from a web address' },
          { line: null, message: 'An entry has no name' },
        ],
      },
    })
    renderApp(`/supply-chain?project=${ID}`)
    const dialog = await screen.findByRole('dialog', { name: 'half-app' })
    expect(await within(dialog).findByText(/2 lines were left out/)).toBeInTheDocument()
    const left = within(dialog).getByRole('region', { name: 'Lines left out' })
    expect(left).toHaveTextContent('4Installed from a web address')
    expect(left).toHaveTextContent('The first 2 of 150')
    expect(within(dialog).getByRole('region', { name: 'Findings' })).toHaveTextContent(
      /matches an advisory held here.*not everything could be checked/i,
    )
  })

  it.each(['', '?tab=findings'])(
    'shows a notice on %s when advisories could not be read',
    async (view) => {
      handlers({ advisoryProblems: 3 })
      renderApp(`/supply-chain${view}`)
      expect(await screen.findByText(/3 advisory records could not be read/)).toBeInTheDocument()
    },
  )

  it.each([
    ['an unreadable advisory', [project({ findings: 0 })], 1],
    ['an incomplete list', [partial], 0],
  ] as const)('never says "No known bad packages" with %s', async (_, projects, bad) => {
    handlers({ projects: [...projects], findings: [], advisoryProblems: bad })
    renderApp('/supply-chain?tab=findings')
    expect(
      await screen.findByText('Nothing found, but not everything could be checked'),
    ).toBeInTheDocument()
    expect(screen.queryByText('No known bad packages')).not.toBeInTheDocument()
  })

  it('a pinned version that cannot be compared is not called "not pinned"', async () => {
    handlers({ findings: [finding({ certain: false, package: pkg({ version: 'build-7' }) })] })
    renderApp('/supply-chain?tab=findings')
    const table = await screen.findByRole('table', { name: 'Findings' })
    expect(table).toHaveTextContent('May be affected: the version cannot be compared')
    expect(table).not.toHaveTextContent('not pinned')
  })
})

describe('TRM-09 supply chain: dependencies to review', () => {
  const review = (extra: Partial<DependencyReview> = {}): DependencyReview => ({
    project_id: ID,
    organization_id: 'org-a',
    project: 'web-shop',
    ecosystem: 'npm',
    package: 'reqeusts',
    version: '1.2.0',
    previous_version: null,
    direct: false,
    path: ['express', 'reqeusts'],
    first_seen: '2026-12-24T09:00:00Z',
    flags: [
      { code: 'lookalike', severity: 'high', text: 'One letter away from requests' },
      { code: 'new', severity: 'low', text: 'Not in the list sent before' },
    ],
    ...extra,
  })
  const reviews = (items: DependencyReview[]) => {
    const asked: URLSearchParams[] = []
    server.use(
      http.get(`${API}/supply/review`, ({ request }) => {
        asked.push(new URL(request.url).searchParams)
        return HttpResponse.json({
          items,
          total: items.length,
          page: 1,
          page_size: 25,
          by_code: {},
        } satisfies DependencyReviewPage)
      }),
    )
    return asked
  }
  const rows = async () =>
    within(await screen.findByRole('table', { name: 'Dependencies to review' }))
      .getAllByRole('row')
      .slice(1)
  beforeEach(() => signedInAs(makeUser('analyst')))
  afterEach(() => delete document.documentElement.dataset.theme)

  it('TRM-09-T01 T02 T03 says what stands out and what brings the package in', async () => {
    handlers()
    reviews([
      review(),
      review({
        package: 'left-lib',
        version: null,
        previous_version: '1.0.0',
        path: ['left-lib'],
        flags: [
          { code: 'install_script', severity: 'high', text: 'Runs a script when installed' },
          { code: 'unpinned', severity: 'medium', text: 'Any version may be installed' },
          { code: 'version_changed', severity: 'info', text: 'Was 1.0.0' },
          { code: 'unknown_registry', severity: 'medium', text: 'Comes from another address' },
        ],
      }),
    ])
    renderApp('/supply-chain?tab=review')
    const [first, second] = await rows()
    expect(first).toHaveTextContent('Name close to another')
    expect(first).toHaveTextContent('One letter away from requests')
    expect(first).toHaveTextContent('New')
    const path = within(first!).getByRole('list', { name: 'Path to reqeusts' })
    expect(path).toHaveTextContent('web-shop→express→reqeusts')
    expect(first).toHaveTextContent('24 Dec 2026')
    expect(second).toHaveTextContent('not pinned')
    expect(second).toHaveTextContent('before: 1.0.0')
    for (const label of [
      'Runs an install script',
      'Not pinned',
      'Version changed',
      'Unknown source',
    ])
      expect(second).toHaveTextContent(label)
  })

  it('filters by kind and application in the address', async () => {
    handlers()
    const asked = reviews([review()])
    renderApp(`/supply-chain?tab=review&code=new&app=${OTHER}`)
    await rows()
    expect(asked[0]?.get('code')).toBe('new')
    expect(asked[0]?.get('project_id')).toBe(OTHER)
    expect(screen.getByLabelText('Application')).toHaveValue(OTHER)
    await userEvent.setup().selectOptions(screen.getByLabelText('What stands out'), 'lookalike')
    await waitFor(() => expect(asked.at(-1)?.get('code')).toBe('lookalike'))
    // The link in a row opens the drawer and keeps the filter.
    expect(screen.getByRole('link', { name: 'web-shop' })).toHaveAttribute(
      'href',
      expect.stringContaining('code=lookalike'),
    )
  })

  it.each([
    ['nothing loaded', '', [] as SupplyProject[], 'Nothing to review yet'],
    ['a filter', '&code=new', [project()], 'Nothing matches'],
    ['an incomplete list', '', [project({ complete: false })], 'not everything could be checked'],
    ['a whole list', '', [project()], 'Nothing stands out'],
  ])('an empty answer says why: %s', async (_, query, projects, title) => {
    handlers({ projects })
    reviews([])
    renderApp(`/supply-chain?tab=review${query}`)
    expect(await screen.findByText(new RegExp(title))).toBeInTheDocument()
    if (title !== 'Nothing stands out')
      expect(screen.queryByText('Nothing stands out')).not.toBeInTheDocument()
  })

  it('shows an error with a retry', async () => {
    handlers()
    server.use(http.get(`${API}/supply/review`, () => error(500, 'internal_error', 'Down')))
    renderApp('/supply-chain?tab=review')
    expect(await screen.findByRole('alert')).toHaveTextContent('Down')
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument()
  })

  it.each(['light', 'dark'])('has no accessibility violations a script can find, %s', async (t) => {
    if (t === 'dark') document.documentElement.dataset.theme = 'dark'
    handlers()
    reviews([review({ package: 'x'.repeat(200) })])
    const { container } = renderApp('/supply-chain?tab=review')
    await rows()
    expect(await axe(container)).toHaveNoViolations()
  })
})

describe('TRM-07 supply chain: sending in a list', () => {
  const report = (extra: Partial<ManifestReport> = {}): ManifestReport => ({
    project: project({ name: 'new-app', packages: 3, unpinned: 1, findings: 1 }),
    replaced: false,
    problems: [],
    ...extra,
  })
  const file = (name = 'requirements.txt', text = 'requests==2.31.0\n') => new File([text], name)
  beforeEach(() => {
    prefs.setOrganization('org-a')
    signedInAs(makeUser('analyst'))
  })
  const openForm = async () => {
    const user = userEvent.setup({ applyAccept: false })
    await user.click(await screen.findByRole('button', { name: 'Send in a dependency list' }))
    return { user, dialog: await screen.findByRole('dialog') }
  }

  it('sends the file with its name and owner, then shows what was read and what was left out', async () => {
    handlers()
    let seen: { query: object; type: string | null; org: string | null; body: string } | null = null
    server.use(
      http.post(`${API}/supply/projects`, async ({ request }) => {
        seen = {
          query: Object.fromEntries(new URL(request.url).searchParams),
          type: request.headers.get('content-type'),
          org: request.headers.get('x-organization'),
          body: await request.text(),
        }
        return HttpResponse.json(
          report({
            replaced: true,
            problems: [{ line: 4, message: 'Installed from a web address, so it has no version' }],
          }),
          { status: 201 },
        )
      }),
    )
    renderApp('/supply-chain')
    const { user, dialog } = await openForm()
    const send = within(dialog).getByRole('button', { name: 'Send in' })
    expect(send).toBeDisabled()
    await user.type(within(dialog).getByLabelText('Application name'), ' new-app ')
    await user.type(within(dialog).getByLabelText('Owner (optional)'), 'web team')
    await user.upload(within(dialog).getByLabelText('File'), file())
    await waitFor(() => expect(send).toBeEnabled())
    await user.click(send)
    expect(await within(dialog).findByRole('status')).toHaveTextContent(
      /new-app was saved\.3 packages read, 1 not pinned, 1 finding\. It replaced the earlier list/,
    )
    expect(seen).toEqual({
      query: { name: 'new-app', filename: 'requirements.txt', owner: 'web team' },
      type: 'text/plain',
      org: 'org-a',
      body: 'requests==2.31.0\n',
    })
    expect(within(dialog).getByRole('table', { name: 'Lines left out' })).toHaveTextContent(
      '4Installed from a web address',
    )
    await user.click(within(dialog).getByRole('button', { name: 'Open the application' }))
    const drawer = await screen.findByRole('dialog', { name: 'web-shop' })
    await waitFor(() => expect(drawer).toContainElement(document.activeElement as HTMLElement))
  })

  it('stops a file of the wrong kind before anything is sent, and shows what the server refuses', async () => {
    handlers()
    let sent = 0
    server.use(
      http.post(`${API}/supply/projects`, () => {
        sent += 1
        return error(422, 'validation_error', 'This is not valid JSON (line 1)')
      }),
    )
    renderApp('/supply-chain')
    const { user, dialog } = await openForm()
    await user.type(within(dialog).getByLabelText('Application name'), 'x')
    await user.upload(within(dialog).getByLabelText('File'), file('setup.exe'))
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('Only .txt and .json files')
    expect(within(dialog).getByRole('button', { name: 'Send in' })).toBeDisabled()
    expect(sent).toBe(0)
    await user.upload(within(dialog).getByLabelText('File'), file('package-lock.json', '{'))
    await user.click(within(dialog).getByRole('button', { name: 'Send in' }))
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('This is not valid JSON')
  })

  it('asks staff to choose an organization first when there are several', async () => {
    prefs.setOrganization(null)
    handlers()
    renderApp('/supply-chain')
    const { user, dialog } = await openForm()
    await user.type(within(dialog).getByLabelText('Application name'), 'x')
    await user.upload(within(dialog).getByLabelText('File'), file())
    expect(within(dialog).getByRole('alert')).toHaveTextContent('More than one organization exists')
    expect(within(dialog).getByRole('button', { name: 'Send in' })).toBeDisabled()
  })

  it.each(['viewer', 'auditor'])('a %s may look but not send anything in', async (role) => {
    signedInAs(makeUser(role))
    handlers()
    renderApp('/supply-chain')
    await screen.findByRole('table', { name: 'Applications' })
    expect(screen.queryByRole('button', { name: /Send in/ })).not.toBeInTheDocument()
  })

  it('has no accessibility violations a script can find, on each view', async () => {
    handlers()
    const { container, unmount } = renderApp('/supply-chain')
    await screen.findByRole('table', { name: 'Applications' })
    expect(await axe(container)).toHaveNoViolations()
    const { dialog } = await openForm()
    expect(await axe(dialog)).toHaveNoViolations()
    unmount()
    const second = renderApp('/supply-chain?tab=findings')
    await screen.findByRole('table', { name: 'Findings' })
    expect(await axe(second.container)).toHaveNoViolations()
    second.unmount()
    renderApp(`/supply-chain?project=${ID}`)
    await screen.findByRole('region', { name: 'Packages' })
    expect(await axe(screen.getByRole('dialog'))).toHaveNoViolations()
  })
})
