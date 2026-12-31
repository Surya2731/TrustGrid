import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { delay, http, HttpResponse } from 'msw'
import { fileNameOf } from '@/api/files'
import * as saving from '@/lib/download'
import { prefs } from '@/lib/prefs'
import { exampleHandlers } from '@/test/example'
import { makeUser } from '@/test/fixtures'
import { makeDetail, makePage, uid } from '@/test/incidents'
import { renderApp, signedInAs } from '@/test/render'
import { API, error, server } from '@/test/server'

const CSV = 'name,email\r\nAnn,ann@example.test\r\n'
const csv = (name = 'identities-2026-11-10.csv') =>
  new HttpResponse(CSV, {
    headers: {
      'Content-Type': 'text/csv',
      'Content-Disposition': `attachment; filename="${name}"`,
    },
  })

/** Every list has rows; each export asked for is written down. */
const serve = (answer: () => Response | Promise<Response> = () => csv()) => {
  const asked: { path: string; authorization: string | null; organization: string | null }[] = []
  server.use(
    http.get(`${API}/exports/:kind`, ({ request }) => {
      const url = new URL(request.url)
      url.searchParams.sort()
      asked.push({
        path: decodeURIComponent(url.pathname.replace(`${API}/exports/`, '') + url.search),
        authorization: request.headers.get('Authorization'),
        organization: request.headers.get('X-Organization'),
      })
      return answer()
    }),
    http.get(`${API}/organizations`, () =>
      HttpResponse.json({
        items: [
          { id: 'org-a', name: 'Northwind Traders' },
          { id: 'org-b', name: 'Contoso Health' },
        ],
        total: 2,
      }),
    ),
    ...exampleHandlers(),
  )
  return asked
}
const saved = () => vi.spyOn(saving, 'download').mockImplementation(() => {})
const button = () => screen.findByRole('button', { name: 'Export CSV' })

afterEach(() => vi.restoreAllMocks())

describe('UI-11 export of a list', () => {
  it('UI-11-T01 fetches the file with the session and saves it under the name the server gave', async () => {
    const asked = serve()
    const save = saved()
    prefs.setOrganization('org-a')
    signedInAs(makeUser('analyst'), 'token-for-this-tab')
    renderApp('/identities')
    await userEvent.setup().click(await button())
    expect(await screen.findByText('Saved as identities-2026-11-10.csv.')).toBeInTheDocument()
    expect(asked).toEqual([
      { path: 'identities', authorization: 'Bearer token-for-this-tab', organization: 'org-a' },
    ])
    const [blob, name] = save.mock.calls[0]!
    expect(name).toBe('identities-2026-11-10.csv')
    expect(await blob.text()).toBe(CSV)
  })

  it.each([
    [
      '/identities?search=ann&class=human&source=idp&enabled=true',
      'identities?identity_class=human&q=ann&source=idp&status=enabled',
    ],
    ['/identities?enabled=false', 'identities?status=disabled'],
    ['/identities?stale=true&page=3&sort=name', 'identities?status=stale'],
    ['/findings', 'findings'],
    ['/findings?severity=critical', 'findings?severity=critical'],
    [
      '/integrations?search=crm&risk=high&kind=api_key&source=entra&flagged=true',
      'integrations?q=crm&severity=high&source=entra&status=flagged&type=api_key',
    ],
    ['/integrations?flagged=false', 'integrations?status=not_flagged'],
    ['/incidents', 'incidents?status=active'],
    [
      '/incidents?status=all&assignee=none&severity=high&q=mail',
      'incidents?assignee=none&q=mail&severity=high',
    ],
    ['/incidents?status=closed&assignee=me', 'incidents?assignee=ME&status=closed'],
    ['/alerts', 'alerts?status=open'],
    [
      '/alerts?status=all&entity=ann&rule=DR-009&severity=low',
      'alerts?q=ann&rule_id=DR-009&severity=low',
    ],
    ['/supply-chain?tab=findings&severity=high&q=left', 'packages?q=left&severity=high'],
    ['/exposure?tab=infrastructure&kind=vpn', 'infrastructure?type=vpn'],
    ['/response', 'runs'],
    [`/response?status=done&incident=${uid(1)}`, `runs?incident_id=${uid(1)}&status=done`],
  ])('UI-11-T01 %s sends the filters the page shows', async (route, path) => {
    const asked = serve()
    saved()
    const me = makeUser('analyst')
    signedInAs(me)
    renderApp(route)
    await userEvent.setup().click(await button())
    await waitFor(() => expect(asked).toHaveLength(1))
    expect(asked[0]!.path).toBe(path.replace('ME', me.id))
  })

  it('says so when the file holds more than the page shows', async () => {
    serve()
    signedInAs(makeUser('analyst'))
    renderApp('/identities?stale=true&enabled=false')
    await button()
    expect(
      screen.getByText('The file holds every stale account, both enabled and disabled.'),
    ).toBeInTheDocument()
  })

  it('is offered for the first list of the risk findings only', async () => {
    serve()
    signedInAs(makeUser('analyst'))
    renderApp('/findings')
    await button()
    await userEvent.setup().click(screen.getByRole('tab', { name: /MFA gaps/ }))
    await waitFor(() =>
      expect(screen.queryByRole('button', { name: 'Export CSV' })).not.toBeInTheDocument(),
    )
  })

  it.each([
    '/identities',
    '/findings',
    '/integrations',
    '/incidents',
    '/alerts',
    '/supply-chain?tab=findings',
    '/exposure?tab=infrastructure',
    '/response',
  ])('a viewer, who may read but not export, is not offered it on %s', async (route) => {
    serve()
    signedInAs(makeUser('viewer'))
    renderApp(route)
    expect((await screen.findAllByRole('table')).length).toBeGreaterThan(0)
    expect(screen.queryByRole('button', { name: 'Export CSV' })).not.toBeInTheDocument()
  })

  it('a double click asks once, and the button keeps the keyboard focus while it waits', async () => {
    let finish = () => {}
    const asked = serve(async () => {
      await new Promise<void>((resolve) => (finish = resolve))
      return csv()
    })
    const save = saved()
    signedInAs(makeUser('analyst'))
    renderApp('/identities')
    const user = userEvent.setup()
    await user.dblClick(await button())
    expect(await screen.findByText('Preparing the file…')).toBeInTheDocument()
    expect(await button()).toHaveFocus()
    expect(await button()).toHaveAttribute('aria-disabled', 'true')
    await waitFor(() => expect(asked).toHaveLength(1))
    finish()
    await waitFor(() => expect(save).toHaveBeenCalledOnce())
    expect(asked).toHaveLength(1)
  })

  it('a long wait can be cancelled: nothing is saved, and it can be asked for again', async () => {
    const asked = serve(async () => {
      await delay(asked.length === 1 ? 'infinite' : 0)
      return csv()
    })
    const save = saved()
    signedInAs(makeUser('analyst'))
    renderApp('/identities')
    const user = userEvent.setup()
    await user.click(await button())
    await waitFor(() => expect(asked).toHaveLength(1))
    await user.click(screen.getByRole('button', { name: 'Cancel the download' }))
    expect(await button()).toHaveFocus()
    expect(screen.queryByRole('alert')).not.toBeInTheDocument()
    expect(save).not.toHaveBeenCalled()
    await user.click(await button())
    await waitFor(() => expect(save).toHaveBeenCalledOnce())
  })

  it('says why the server refused, and saves nothing', async () => {
    serve(() => error(422, 'validation_error', 'This list has no filter called "source"'))
    const save = saved()
    signedInAs(makeUser('analyst'))
    renderApp('/identities')
    await userEvent.setup().click(await button())
    expect(await screen.findByRole('alert')).toHaveTextContent('no filter called "source"')
    expect(save).not.toHaveBeenCalled()
  })

  it('a file that breaks off half way is not saved', async () => {
    serve(
      () =>
        new HttpResponse(
          new ReadableStream({
            start(controller) {
              controller.enqueue(new TextEncoder().encode('name\r\nAn'))
              controller.error(new Error('gone'))
            },
          }),
        ),
    )
    const save = saved()
    signedInAs(makeUser('analyst'))
    renderApp('/identities')
    await userEvent.setup().click(await button())
    expect(await screen.findByRole('alert')).toHaveTextContent('The file did not arrive')
    expect(save).not.toHaveBeenCalled()
  })

  it.each([
    [null, 'alerts.csv'],
    ['attachment', 'alerts.csv'],
    ['attachment; filename="alerts-1.csv"', 'alerts-1.csv'],
    ['attachment; filename=alerts-1.csv', 'alerts-1.csv'],
    ['attachment; filename="../../.bashrc"', 'alerts.csv'],
    ['attachment; filename="alerts.csv.exe"', 'alerts.csv'],
    ['attachment; filename="a\\b.csv"', 'alerts.csv'],
  ])('names a file from %s as %s', (header, name) => {
    const headers = header ? { 'Content-Disposition': header } : undefined
    expect(fileNameOf(new Response('', { headers }), 'alerts.csv')).toBe(name)
  })
})

describe('UI-11 report of an incident', () => {
  const report = (
    extra: Parameters<typeof makeDetail>[1],
    role: 'auditor' | 'viewer' = 'auditor',
  ) => {
    const asked: string[] = []
    const detail = makeDetail(1, extra)
    server.use(
      http.get(`${API}/incidents`, ({ request }) =>
        HttpResponse.json(makePage([detail], new URL(request.url).searchParams)),
      ),
      http.get(`${API}/incidents/:id/report`, ({ request }) => {
        const format = new URL(request.url).searchParams.get('format')
        asked.push(`${format} ${request.headers.get('X-Organization')}`)
        return new HttpResponse('content', {
          headers: { 'Content-Disposition': `attachment; filename="incident-INC-0001.${format}"` },
        })
      }),
      http.get(`${API}/incidents/${uid(1)}`, () => HttpResponse.json(detail)),
      ...exampleHandlers(),
    )
    signedInAs(makeUser(role))
    renderApp(`/incidents?incident=${uid(1)}`)
    return asked
  }

  it('UI-11-T02 a closed incident is saved as PDF or as Markdown', async () => {
    const asked = report({ status: 'closed', next_statuses: [] })
    const save = saved()
    const user = userEvent.setup()
    const box = await screen.findByRole('region', { name: 'Report' })
    expect(box).not.toHaveTextContent('not final')
    await user.click(within(box).getByRole('button', { name: 'Report as PDF' }))
    expect(await within(box).findByText('Saved as incident-INC-0001.pdf.')).toBeInTheDocument()
    await user.click(within(box).getByRole('button', { name: 'Report as Markdown' }))
    expect(await within(box).findByText('Saved as incident-INC-0001.md.')).toBeInTheDocument()
    expect(asked).toEqual(['pdf org-a', 'md org-a'])
    expect(save).toHaveBeenCalledTimes(2)
  })

  it('says beforehand that the report of an open incident is not final', async () => {
    report({ status: 'open' })
    expect(await screen.findByRole('region', { name: 'Report' })).toHaveTextContent('not final')
  })

  it('is not offered to a role that may not export', async () => {
    report({ status: 'closed' }, 'viewer')
    await screen.findByRole('tab', { name: /Summary/ })
    expect(screen.queryByRole('region', { name: 'Report' })).not.toBeInTheDocument()
  })
})
