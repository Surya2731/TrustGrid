import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import type { JsonBodyType } from 'msw'
import { axe } from 'vitest-axe'
import { makeUser } from '@/test/fixtures'
import { renderApp, signedInAs } from '@/test/render'
import { API, server } from '@/test/server'

const ORG = {
  organization_id: 'o1',
  organization: 'Demo Org',
  integrations: [
    {
      id: 'a',
      name: 'Terraform Cloud',
      vendor: 'Terraform',
      source: 'google',
      via: null,
      depth: 0,
    },
    {
      id: 'b',
      name: 'Deploy Key',
      vendor: 'GitHub',
      source: 'github',
      via: 'Terraform Cloud',
      depth: 1,
    },
  ],
  data: [
    { category: 'cloud', access: 'admin' },
    { category: 'code', access: 'write' },
    { category: 'mail', access: 'read' },
  ],
  systems: ['github', 'google'],
  users: ['ana@example.test', 'bo@example.test', 'cy@example.test'],
  organization_wide: true,
  organization_wide_scopes: ['Files.Read.All'],
  identities_in_organization: 120,
  unrecognised_scopes: 2,
  risk: 'critical',
}

function respond(body: JsonBodyType) {
  const seen: string[] = []
  server.use(
    http.get(`${API}/organizations`, () => HttpResponse.json({ items: [], total: 0 })),
    http.get(`${API}/trust/blast-radius`, ({ request }) => {
      seen.push(new URL(request.url).search)
      return HttpResponse.json(body)
    }),
  )
  return seen
}

describe('TRM-05 blast radius page', () => {
  beforeEach(() => signedInAs(makeUser('analyst')))

  it('asks for a vendor first and does not query the server until it has one', async () => {
    const seen = respond({ found: false, message: null, organizations: [] })
    renderApp('/blast-radius')
    expect(await screen.findByText('Choose a vendor')).toBeInTheDocument()
    expect(seen).toHaveLength(0)
  })

  it('shows what a vendor could reach: data in words, systems, people, and the chain', async () => {
    const seen = respond({ found: true, message: null, organizations: [ORG] })
    renderApp('/blast-radius')
    const user = userEvent.setup()
    await user.type(await screen.findByLabelText('Vendor'), 'Terraform')
    await user.click(screen.getByRole('button', { name: 'Show blast radius' }))
    const data = await screen.findByRole('list', { name: 'Data it could reach' })
    expect(within(data).getByText('cloud: full control of')).toBeInTheDocument()
    expect(within(data).getByText('code: read and change')).toBeInTheDocument()
    expect(within(data).getByText('mail: read')).toBeInTheDocument()
    expect(new URLSearchParams(seen[0]).get('vendor')).toBe('Terraform')
    const chain = screen.getByRole('table', { name: 'Integrations reached' })
    expect(within(chain).getByText('Created by Terraform Cloud')).toBeInTheDocument()
    expect(within(chain).getByText('Starting point')).toBeInTheDocument()
    expect(screen.getByText('People who authorised them').closest('div')).toHaveTextContent('3')
  })

  it('warns when a scope reaches everyone, and when some scopes are not recognised', async () => {
    respond({ found: true, message: null, organizations: [ORG] })
    renderApp('/blast-radius?vendor=Terraform')
    expect(await screen.findByText(/Reaches everyone/)).toHaveTextContent(
      /Files\.Read\.All.*120 people/,
    )
    expect(screen.getByText(/2 scopes not recognised/)).toHaveTextContent(
      /real reach may be larger/,
    )
  })

  it('opens from an integration id in the address', async () => {
    const seen = respond({ found: true, message: null, organizations: [ORG] })
    renderApp('/blast-radius?integration=a')
    await screen.findByRole('table', { name: 'Integrations reached' })
    expect(new URLSearchParams(seen[0]).get('integration')).toBe('a')
  })

  it('says plainly when nothing is found, with the server message', async () => {
    respond({
      found: false,
      message: 'No integration is recorded for that vendor, or it is switched off',
      organizations: [],
    })
    renderApp('/blast-radius?vendor=Nobody')
    expect(await screen.findByText('Nothing found')).toBeInTheDocument()
    expect(screen.getByText(/No integration is recorded for that vendor/)).toBeInTheDocument()
  })

  it('names each organization when there are several', async () => {
    respond({
      found: true,
      message: null,
      organizations: [ORG, { ...ORG, organization_id: 'o2', organization: 'Other Org' }],
    })
    renderApp('/blast-radius?vendor=Terraform')
    expect(await screen.findByText('Demo Org')).toBeInTheDocument()
    expect(screen.getByText('Other Org')).toBeInTheDocument()
  })

  it('has no accessibility violations a script can find', async () => {
    respond({ found: true, message: null, organizations: [ORG] })
    const { container } = renderApp('/blast-radius?vendor=Terraform')
    await screen.findByRole('table', { name: 'Integrations reached' })
    expect(await axe(container)).toHaveNoViolations()
  })
})
