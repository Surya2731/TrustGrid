import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { makeUser, PERMISSIONS } from '@/test/fixtures'
import { overviewHandlers, renderApp, signedInAs } from '@/test/render'
import { API, server } from '@/test/server'
import { prefs } from '@/lib/prefs'

const MENU: Record<string, string[]> = {
  admin: [
    'Overview',
    'Incidents',
    'Alerts',
    'Timeline',
    'Response',
    'Access requests',
    'Detection',
    'Problem coverage',
    'Guided demo',
    'Identities',
    'Risk findings',
    'Correlation',
    'Privilege paths',
    'Integrations',
    'Trust map',
    'Blast radius',
    'Are we affected?',
    'Supply chain',
    'Tools and devices',
    'Contractor risk',
    'Collectors',
    'Import data',
    'Datasets',
    'Platform console',
    'Organizations',
    'Users and roles',
    'Live connections',
    'Settings',
    'Audit log',
  ],
  analyst: [
    'Overview',
    'Incidents',
    'Alerts',
    'Timeline',
    'Response',
    'Access requests',
    'Detection',
    'Problem coverage',
    'Guided demo',
    'Identities',
    'Risk findings',
    'Correlation',
    'Privilege paths',
    'Integrations',
    'Trust map',
    'Blast radius',
    'Are we affected?',
    'Supply chain',
    'Tools and devices',
    'Contractor risk',
    'Collectors',
    'Import data',
    'Datasets',
    'Organizations',
    'Live connections',
    'Settings',
  ],
  viewer: [
    'Overview',
    'Incidents',
    'Alerts',
    'Timeline',
    'Response',
    'Access requests',
    'Detection',
    'Problem coverage',
    'Identities',
    'Risk findings',
    'Correlation',
    'Privilege paths',
    'Integrations',
    'Trust map',
    'Blast radius',
    'Are we affected?',
    'Supply chain',
    'Tools and devices',
    'Collectors',
    'Datasets',
    'Organizations',
    'Live connections',
    'Settings',
  ],
  auditor: [
    'Overview',
    'Incidents',
    'Alerts',
    'Timeline',
    'Response',
    'Access requests',
    'Detection',
    'Problem coverage',
    'Identities',
    'Risk findings',
    'Correlation',
    'Privilege paths',
    'Integrations',
    'Trust map',
    'Blast radius',
    'Are we affected?',
    'Supply chain',
    'Tools and devices',
    'Contractor risk',
    'Collectors',
    'Datasets',
    'Organizations',
    'Live connections',
    'Settings',
    'Audit log',
  ],
  enterprise: [
    'Overview',
    'Incidents',
    'Alerts',
    'Timeline',
    'Response',
    'Access requests',
    'Detection',
    'Identities',
    'Risk findings',
    'Correlation',
    'Privilege paths',
    'Integrations',
    'Trust map',
    'Blast radius',
    'Are we affected?',
    'Supply chain',
    'Tools and devices',
    'Contractor risk',
    'Collectors',
    'Import data',
    'Datasets',
    'Users and roles',
    'Live connections',
    'Settings',
  ],
  customer: [
    'Overview',
    'Identities',
    'Risk findings',
    'Correlation',
    'Privilege paths',
    'Integrations',
    'Trust map',
    'Blast radius',
  ],
}

describe('UI-16 role-aware app shell', () => {
  it.each(Object.keys(PERMISSIONS))(
    'UI-16-T01 the %s menu holds only the permitted pages',
    async (role) => {
      signedInAs(makeUser(role))
      server.use(...overviewHandlers())
      renderApp('/')
      const nav = await screen.findByRole('navigation', { name: 'Main' })
      const links = within(nav)
        .getAllByRole('link')
        .map((a) => a.textContent)
      expect(links).toEqual(MENU[role])
    },
  )

  it.each([
    ['customer', '/users'],
    ['customer', '/organizations'],
    ['customer', '/collectors'],
    ['enterprise', '/organizations'],
    ['viewer', '/import'],
    ['auditor', '/import'],
    ['analyst', '/users'],
  ])('UI-16-T01 %s opening %s directly gets a not-allowed page', async (role, path) => {
    signedInAs(makeUser(role))
    server.use(...overviewHandlers())
    renderApp(path)
    expect(await screen.findByRole('heading', { name: /do not have access/i })).toBeInTheDocument()
  })

  it('UI-16-T02 a customer sees only their organization: its name, no switcher, no organization header', async () => {
    prefs.setOrganization('org-b') // a leftover choice must not leak into a customer's requests
    signedInAs(makeUser('customer'))
    let header: string | null = 'unset'
    server.use(
      http.get(`${API}/identities`, ({ request }) => {
        header = request.headers.get('x-organization')
        return HttpResponse.json({ items: [], total: 5, page: 1, page_size: 1 })
      }),
      ...overviewHandlers(),
    )
    renderApp('/')
    expect(await screen.findByLabelText('Organization')).toHaveTextContent('Northwind Traders')
    expect(screen.queryByRole('combobox', { name: 'Organization' })).not.toBeInTheDocument()
    await screen.findByRole('heading', { name: 'Overview' })
    await screen.findAllByText('5')
    expect(header).toBeNull()
  })

  it('UI-16-T03 platform staff switch organization and every request then names it', async () => {
    signedInAs(makeUser('analyst'))
    const seen: (string | null)[] = []
    server.use(
      http.get(`${API}/identities`, ({ request }) => {
        seen.push(request.headers.get('x-organization'))
        return HttpResponse.json({ items: [], total: 1, page: 1, page_size: 1 })
      }),
      ...overviewHandlers(),
    )
    renderApp('/')
    const switcher = await screen.findByRole('combobox', { name: 'Organization' })
    expect(switcher).toHaveValue('') // all organizations
    await userEvent.setup().selectOptions(switcher, 'Contoso Health')
    await screen.findByRole('heading', { name: 'Overview' })
    await vi.waitFor(() => expect(seen).toContain('org-b'))
    expect(seen[0]).toBeNull()
    expect(prefs.organization()).toBe('org-b')
  })

  it('toggles the theme and remembers it', async () => {
    signedInAs(makeUser('viewer'))
    server.use(...overviewHandlers())
    renderApp('/')
    await userEvent
      .setup()
      .click(await screen.findByRole('button', { name: 'Switch to dark theme' }))
    expect(document.documentElement.dataset.theme).toBe('dark')
    expect(prefs.theme()).toBe('dark')
    await userEvent.setup().click(screen.getByRole('button', { name: 'Switch to light theme' }))
    expect(document.documentElement.dataset.theme).toBeUndefined()
  })
})
