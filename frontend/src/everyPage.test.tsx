// UI-13-T01. The pages come from the routes themselves: a new one is checked the day it is added.
import { screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { createRoutesFromChildren } from 'react-router-dom'
import type { RouteObject } from 'react-router-dom'
import { axe } from 'vitest-axe'
import { AppRoutes } from '@/App'
import { prefs } from '@/lib/prefs'
import { exampleHandlers } from '@/test/example'
import { makeUser } from '@/test/fixtures'
import { renderApp, signedInAs } from '@/test/render'
import { API, server } from '@/test/server'

interface Page {
  path: string
  signedIn: boolean
}
const pagesIn = (routes: RouteObject[], signedIn = false, base = ''): Page[] =>
  routes.flatMap((route) => {
    const path = route.index ? base || '/' : `${base}/${route.path ?? ''}`.replace(/\/+/g, '/')
    return route.children
      ? pagesIn(route.children, true, route.path ? path : base)
      : [{ path: path.replace('*', 'no-such-page').replace(':portal', 'admin'), signedIn }]
  })
// Calling it is enough: AppRoutes only lists the routes.
const pages = pagesIn(createRoutesFromChildren(AppRoutes().props.children as React.ReactNode))
  // The last route sends an unknown address to the start page, when nobody is signed in too.
  .filter(({ path, signedIn }) => signedIn || path !== '/no-such-page')

/** Pages that show nothing until they are asked something: the address that asks. */
const ASKED: Record<string, string> = {
  '/timeline': '/timeline?entity=ann@example.test',
  '/affected': '/affected?q=vendor',
  '/blast-radius': '/blast-radius?vendor=vendor',
}
/** Pages that have nothing of the server's to show, only a form or a sentence. */
const NO_DATA = ['/import', '/no-such-page']

/** All answers are in and drawn. */
const settled = async ({ queryClient }: ReturnType<typeof renderApp>) => {
  await screen.findByRole('heading', { level: 1 })
  await waitFor(() => {
    expect(queryClient.isFetching()).toBe(0)
    expect(document.querySelector('[aria-busy="true"]')).toBeNull()
  })
}

/** Without this, a page that failed to load or found nothing would pass unseen. */
const expectData = (what: string) => {
  const main = within(screen.getByRole('main'))
  expect(
    main.queryAllByRole('alert').map((a) => a.textContent),
    what,
  ).toEqual([])
  const shown = main.queryAllByText(/\b[a-z ]+ [12]\b|@example\.test|2026|\b[23]\b/i)
  expect(shown.length, `${what} shows data`).toBeGreaterThan(1)
  // An empty list is a dashed box. Said here, because a page can hold a list and an empty one.
  expect(document.querySelector('main .border-dashed.text-center'), what).toBeNull()
}
const serveAll = () =>
  server.use(
    http.get(`${API}/organizations`, () =>
      HttpResponse.json({
        items: ['Northwind Traders', 'Contoso Health'].map((name, i) => ({
          id: ['org-a', 'org-b'][i],
          name,
          active: true,
          identities: 5,
          created_at: '2026-11-10T12:00:00Z',
        })),
        total: 2,
        page: 1,
        page_size: 25,
      }),
    ),
    ...exampleHandlers(),
  )

describe('UI-13-T01 no accessibility violations', () => {
  it('takes every page from the routes', () => {
    expect(pages.length).toBeGreaterThan(30)
    expect(pages).toContainEqual({ path: '/', signedIn: true })
    expect(pages).toContainEqual({ path: '/live-connections', signedIn: true })
    expect(pages).toContainEqual({ path: '/sso/callback', signedIn: false })
  })

  it.each(pages)('$path', { timeout: 60_000 }, async ({ path, signedIn }) => {
    serveAll()
    if (signedIn) {
      prefs.setOrganization('org-a')
      signedInAs(makeUser('admin'))
    }
    const page = renderApp(ASKED[path] ?? path)
    const look = async (what: string) => {
      await settled(page)
      if (signedIn && !NO_DATA.includes(path)) expectData(what)
      expect(await axe(document.body), what).toHaveNoViolations()
    }
    await look('as it opens')
    const tabs = screen.queryAllByRole('tab').map((tab) => tab.textContent)
    for (const name of tabs.slice(1)) {
      await userEvent.click(screen.getAllByRole('tab').find((t) => t.textContent === name)!)
      await look(`tab ${name}`)
    }
  })

  it.each([
    ['a page the role may not see', '/users', makeUser('viewer')],
    ['a new password is needed', '/', makeUser('admin', { restriction: 'password_change' })],
    ['a second step must be set up', '/', makeUser('admin', { restriction: 'mfa_enrolment' })],
  ])('instead of a page: %s', async (_, path, user) => {
    serveAll()
    signedInAs(user)
    await settled(renderApp(path))
    expect(await axe(document.body)).toHaveNoViolations()
  })
})
