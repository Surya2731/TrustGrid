import { readFileSync } from 'node:fs'
import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { signIn, signInAs } from './helpers'

test.describe('sign in', () => {
  test('UI-01-T01 a valid login shows the overview with real numbers', async ({ page }) => {
    await signInAs(page, 'analyst@demo.test')
    const identities = page.getByRole('link', { name: /^Identities / })
    await expect(identities).toBeVisible()
    await expect(identities).toHaveAccessibleName(/^Identities [1-9]/)
  })

  test('UI-01-T02 a wrong password shows an error and does not leave the login page', async ({
    page,
  }) => {
    await signIn(page, 'analyst@demo.test', 'not-the-password-123')
    await expect(page.getByRole('alert')).toContainText('Invalid email or password')
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
  })

  test('UI-01-T04 no token is in browser storage and the refresh cookie is httpOnly', async ({
    page,
    context,
  }) => {
    await signInAs(page, 'analyst@demo.test')
    const stored = await page.evaluate(
      () => JSON.stringify({ ...localStorage, ...sessionStorage }) + document.cookie,
    )
    expect(stored).not.toMatch(/eyJ/) // no JWT anywhere a script can read
    expect(stored).not.toContain('tg_refresh')
    const cookie = (await context.cookies()).find((c) => c.name === 'tg_refresh')
    expect(cookie?.httpOnly).toBe(true)
    expect(cookie?.sameSite).toBe('Strict')
  })

  test('a reload keeps the session through the cookie, and signing out ends it', async ({
    page,
  }) => {
    await signInAs(page, 'analyst@demo.test')
    await page.reload()
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
    await page.getByRole('button', { name: 'analyst@demo.test' }).click()
    await page.getByRole('menuitem', { name: 'Sign out' }).click()
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
    await page.reload()
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible() // the cookie no longer works
  })

  test('UI-01-T03 an expired session sends the user to the login page', async ({
    page,
    context,
  }) => {
    await signInAs(page, 'analyst@demo.test')
    await context.clearCookies() // the refresh cookie is gone and the access token is refused from now on
    await page.route('**/api/v1/identities*', (route) =>
      route.fulfill({
        status: 401,
        json: { code: 'unauthorized', message: 'Token expired', details: null, request_id: 'x' },
      }),
    )
    await page.getByRole('link', { name: 'Identities', exact: true }).click()
    await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
    await expect(page.getByRole('status')).toContainText('Your session has ended')
  })
})

test.describe('identities', () => {
  test('UI-03 search, open the drawer and read why', async ({ page }) => {
    await signInAs(page, 'analyst@demo.test')
    await page.getByRole('link', { name: 'Identities', exact: true }).click()
    await page.getByLabel('Search').fill('admin')
    await page
      .getByRole('button', { name: /^Open admin$/ })
      .first()
      .click()
    const drawer = page.getByRole('dialog')
    await expect(drawer.getByText('Why this account is in this state')).toBeVisible()
    await drawer.getByRole('tab', { name: 'Admin roles' }).click()
    await expect(drawer.getByText(/administrator role/i).first()).toBeVisible()
    await drawer.getByRole('tab', { name: 'Sharing' }).click()
    await expect(drawer.getByText(/generic name/i).first()).toBeVisible()
  })

  test('IDN-11 the explorer opens worst first and the drawer explains the score', async ({
    page,
  }) => {
    await signInAs(page, 'analyst@demo.test')
    await page.getByRole('link', { name: 'Identities', exact: true }).click()
    const first = page.getByRole('table', { name: 'Identities' }).getByRole('row').nth(1)
    // The worst identity is critical. Who it is depends on the roster (a leaver who still signs in
    // can outrank an administrator with no MFA), so Viktor Hale is opened by name below.
    await expect(first).toContainText('critical')
    await page
      .getByRole('button', { name: /^Open Viktor Hale$/ })
      .first()
      .click()
    const drawer = page.getByRole('dialog')
    await drawer.getByRole('tab', { name: 'Risk score' }).click()
    const parts = drawer.getByRole('list', { name: 'What makes up the score' })
    for (const label of [
      'MFA',
      'Admin roles',
      'Credentials',
      'Excess permissions',
      'Shared account',
    ]) {
      await expect(parts.getByText(label, { exact: true })).toBeVisible()
    }
    await expect(drawer.getByLabel(/^Risk score \d+ of 100$/)).toBeVisible()
  })

  test('IDN-11 the overview has an organization score and risk findings open on the worst', async ({
    page,
  }) => {
    await signInAs(page, 'analyst@demo.test')
    const tile = page.getByRole('link', { name: /^Organization risk score \d+$/ })
    await expect(tile).toBeVisible()
    await tile.click()
    await expect(page.getByRole('tab', { name: /Highest risk/ })).toHaveAttribute(
      'aria-selected',
      'true',
    )
    const table = page.getByRole('table', { name: 'Highest risk identities' })
    await expect(table.getByRole('row').nth(1)).toContainText('critical')
  })

  test('IDN-12 the overview and risk findings show a leaver who still has an account', async ({
    page,
  }) => {
    await signInAs(page, 'analyst@demo.test')
    const tile = page.getByRole('link', { name: /^Orphaned accounts \d+$/ })
    await expect(tile).toHaveAccessibleDescription(
      /belong to people who left and are still enabled/,
    )
    await tile.click()
    await expect(page.getByRole('tab', { name: /Orphaned accounts/ })).toHaveAttribute(
      'aria-selected',
      'true',
    )
    const table = page.getByRole('table', { name: 'Orphaned accounts' })
    const dana = table.getByRole('row').filter({ hasText: 'Dana Whitfield' }).first() // one per organization
    await expect(dana).toContainText('critical')
    await expect(dana).toContainText('privileged')
    await expect(dana).toContainText(/left 21 days ago/)
    await expect(dana).toContainText(/signed in/)
    await expect(table.getByText('Maya Patel')).toHaveCount(0) // an employee who is still here
    await expect(table.getByText('build-farm')).toHaveCount(0) // a machine is not a person
  })

  test('UI-04 the privilege path graph shows how a build account reaches admin', async ({
    page,
  }) => {
    await signInAs(page, 'analyst@demo.test')
    const tile = page.getByRole('link', { name: /^Paths to admin \d+$/ })
    await expect(tile).toHaveAccessibleDescription(/already hold administrator access/)
    await tile.click()
    await expect(page.getByRole('heading', { name: 'Privilege paths' })).toBeVisible()
    const graph = page.getByRole('group', { name: /^Privilege graph:/ })
    await expect(graph.getByText('Administrator access').first()).toBeVisible()
    const table = page.getByRole('table', {
      name: 'Identities that can reach administrator access',
    })
    const row = table.getByRole('row').filter({ hasText: 'ci-deployer' }).first() // one per organization
    await expect(row).toContainText('2 steps')
    await row.getByRole('button', { name: 'Show the path of ci-deployer' }).click()
    const steps = page.getByRole('list', { name: 'Path in words' })
    await expect(
      steps.getByText('iam:AttachRolePolicy lets the holder reach Administrator access'),
    ).toBeVisible()
    await expect(graph.locator('[data-edge][data-highlight="true"]')).toHaveCount(2)
    // the longest paths come last: a project member reaches admin through a circle of groups
    const next = page.getByRole('button', { name: 'Next page' })
    while (await next.isEnabled()) await next.click()
    await expect(table.getByText(/Project A → Project B → Platform Ops/).first()).toBeVisible()
  })

  test('TRM-01 the integration inventory shows a whole mailbox with no owner, and says what each scope allows', async ({
    page,
  }) => {
    await signInAs(page, 'analyst@demo.test')
    const tile = page.getByRole('link', { name: /^Integrations \d+$/ })
    await expect(tile).toHaveAccessibleDescription(/hold high-risk scopes/)
    await tile.click()
    await expect(page.getByRole('heading', { name: 'Integrations' })).toBeVisible()
    await page.getByLabel('Search').fill('SendBridge')
    const table = page.getByRole('table', { name: 'Integrations' })
    const row = table.getByRole('row').filter({ hasText: 'SendBridge Mailer' }).first() // one per organization
    await expect(row).toContainText('No owner recorded')
    await expect(row).toContainText('critical')
    await row.getByRole('button', { name: 'Open SendBridge Mailer' }).click()
    const scopes = page.getByRole('dialog').getByRole('table', { name: 'Scopes' })
    await expect(scopes.getByText('Full control of mail')).toBeVisible()
    await expect(scopes.getByText('Read and change files')).toBeVisible()
  })

  test('TRM-02 to TRM-04 an app whose owner has left is flagged, with what to do about it', async ({
    page,
  }) => {
    await signInAs(page, 'analyst@demo.test')
    await page.getByRole('link', { name: 'Integrations', exact: true }).click()
    await expect(page.locator('dt', { hasText: 'With findings' })).toBeVisible()
    await page.getByLabel('Findings').selectOption('true')
    await page.getByLabel('Search').fill('Okta SCIM')
    await page
      .getByRole('button', { name: 'Open Okta SCIM Provisioning' })
      .first() // one per organization
      .click()
    const findings = page.getByRole('dialog').getByRole('region', { name: 'Findings' })
    await expect(findings).toContainText('Owner has left')
    await expect(findings).toContainText('High-risk scope')
    await expect(findings).toContainText('nobody answers for this integration')
  })

  test('TRM-05 the blast radius follows what an app can create', async ({ page }) => {
    await signInAs(page, 'analyst@demo.test')
    await page.getByRole('link', { name: 'Blast radius', exact: true }).click()
    await expect(page.getByText('Choose a vendor')).toBeVisible()
    await page.getByLabel('Vendor', { exact: true }).fill('Terraform')
    await page.getByRole('button', { name: 'Show blast radius' }).click()
    const chain = page.getByRole('table', { name: 'Integrations reached' }).first()
    await expect(chain.getByRole('row').filter({ hasText: 'Release Bot' })).toContainText(
      'Created by GitHub Actions Deploy Key',
    )
    await expect(page.getByRole('list', { name: 'Data it could reach' }).first()).toContainText(
      'cloud',
    )
    await page.getByLabel('Vendor', { exact: true }).fill('NoSuchVendor')
    await page.getByRole('button', { name: 'Show blast radius' }).click()
    await expect(page.getByText('Nothing found')).toBeVisible()
  })

  test('IDN-15 the demo shows a secret held by more than one account', async ({ page }) => {
    await signInAs(page, 'analyst@demo.test')
    await page.getByRole('link', { name: 'Risk findings', exact: true }).click()
    await page.getByRole('tab', { name: /Reused credentials/ }).click()
    const table = page.getByRole('table', { name: 'Reused credentials' }).first()
    await expect(table.getByRole('row')).not.toHaveCount(1)
  })

  test('IDN-09 the same person across directories, and candidates to confirm', async ({ page }) => {
    await signInAs(page, 'analyst@demo.test')
    await page.getByRole('link', { name: 'Correlation', exact: true }).click()
    const people = page.getByRole('table', { name: 'People in several directories' })
    await page.getByLabel('Search').fill('Marchetti')
    await expect(people.getByRole('row').filter({ hasText: 'Marchetti' }).first()).toContainText(
      'the same email address',
    )
    await page.getByLabel('Search').fill('Berg')
    await expect(people.getByRole('row').filter({ hasText: 'Berg' }).first()).toContainText(
      'off in one place, on in another',
    )
    await page
      .getByRole('combobox', { name: 'Organization' })
      .selectOption({ label: 'Contoso Health' })
    await page.getByRole('tab', { name: /Candidates/ }).click()
    const candidates = page.getByRole('table', { name: 'Candidate links' })
    const riveras = candidates.getByRole('row').filter({ hasText: 'j.rivera' })
    await expect(riveras.first()).toContainText('Jose Rivera')
    await expect(riveras.first()).toContainText('%')
    const before = await riveras.count()
    await riveras
      .first()
      .getByRole('button', { name: /^Different people/ })
      .click()
    await expect(riveras).toHaveCount(before - 1)
  })

  test('UI-05 the trust map marks an integration with no owner and opens its blast radius', async ({
    page,
  }) => {
    await signInAs(page, 'analyst@demo.test')
    await page.getByRole('link', { name: 'Trust map', exact: true }).click()
    await expect(page.getByRole('group', { name: /Trust map:/ }).first()).toBeVisible()
    const orphan = page.locator('[data-testid="trust-node"][data-orphan="true"]').first()
    await expect(orphan).toBeVisible()
    await page
      .getByRole('button', { name: /^Show what .* could reach$/ })
      .first()
      .click()
    await expect(page.getByRole('region', { name: 'What it could reach' })).toBeVisible()
    await page.getByLabel('Vendor', { exact: true }).fill('NoSuchVendor')
    await expect(page.getByText('No integration matches the filters.')).toBeVisible()
  })

  test('IDN-12 the drawer matches an account to its HR record', async ({ page }) => {
    await signInAs(page, 'analyst@demo.test')
    await page.getByRole('link', { name: 'Identities', exact: true }).click()
    await page.getByLabel('Search').fill('dana.whitfield')
    await page
      .getByRole('button', { name: /^Open Dana Whitfield$/ })
      .first()
      .click()
    const drawer = page.getByRole('dialog')
    await drawer.getByRole('tab', { name: 'HR match' }).click()
    await expect(drawer.getByText(/left 21 days ago/)).toBeVisible()
    await expect(
      drawer.getByText('Disable the account now, then check', { exact: false }),
    ).toBeVisible()
    await expect(drawer.getByText(/Matched to roster record E-\d+/)).toBeVisible()
    await drawer.getByRole('tab', { name: 'Risk score' }).click()
    await expect(
      drawer.getByRole('list', { name: 'What makes up the score' }).getByText('Orphaned account'),
    ).toBeVisible()
  })

  test('the stale tile from the overview opens a filtered list', async ({ page }) => {
    await signInAs(page, 'analyst@demo.test')
    await page.getByRole('link', { name: /^Stale accounts / }).click()
    await expect(page).toHaveURL(/stale=true/)
    await expect(page.getByLabel('Stale accounts only')).toBeChecked()
  })

  test('risk findings show the shared accounts the demo plants, and the device count', async ({
    page,
  }) => {
    await signInAs(page, 'analyst@demo.test')
    await page.getByRole('link', { name: 'Risk findings' }).click()
    await page.getByRole('tab', { name: /Shared accounts/ }).click()
    await expect(page.getByText('Maya Patel').first()).toBeVisible()
    await expect(page.getByText(/6 different devices/).first()).toBeVisible()
    await expect(page.getByText('build-farm')).toHaveCount(0) // machines fan out on purpose
  })
})

test.describe('roles and organizations', () => {
  test('UI-16-T02 a customer sees only their organization and no staff pages', async ({ page }) => {
    await signInAs(page, 'customer@northwind.demo')
    await expect(page.getByLabel('Organization', { exact: true })).toContainText(
      'Northwind Traders',
    )
    await expect(page.getByRole('combobox', { name: 'Organization' })).toHaveCount(0)
    for (const name of ['Import data', 'Users and roles', 'Organizations', 'Datasets']) {
      await expect(page.getByRole('link', { name, exact: true })).toHaveCount(0)
    }
    await page.goto('/users')
    await expect(page.getByRole('heading', { name: /do not have access/i })).toBeVisible()
  })

  test('UI-16-T03 staff switch organization and the numbers change', async ({ page }) => {
    await signInAs(page, 'analyst@demo.test')
    const label = async () => page.getByRole('link', { name: /^Identities [\d,]+$/ }).innerText()
    const all = await label()
    await page
      .getByRole('combobox', { name: 'Organization' })
      .selectOption({ label: 'Contoso Health' })
    await expect.poll(label).not.toBe(all)
  })

  test('UI-16-T01 a viewer cannot reach import or users', async ({ page }) => {
    await signInAs(page, 'viewer@demo.test')
    await expect(page.getByRole('link', { name: 'Import data' })).toHaveCount(0)
    await page.goto('/import')
    await expect(page.getByRole('heading', { name: /do not have access/i })).toBeVisible()
  })
})

test.describe('users', () => {
  test('UI-15-T01 an admin creates a user who must then choose their own password', async ({
    page,
    browser,
  }) => {
    const email = `new.${Date.now()}@demo.test`
    await signInAs(page, 'admin@demo.test')
    await page.getByRole('link', { name: 'Users and roles' }).click()
    await page.getByRole('button', { name: 'New user' }).click()
    await page.getByRole('dialog').getByLabel('Email').fill(email)
    await page.getByRole('dialog').getByRole('button', { name: 'Create user' }).click()
    const temporary = (await page.getByTestId('temporary-password').textContent()) ?? ''
    expect(temporary.length).toBeGreaterThanOrEqual(12)
    await page.getByRole('button', { name: 'I have saved it' }).click()
    await expect(page.getByText(email, { exact: true })).toBeVisible()

    const other = await (await browser.newContext()).newPage()
    await signIn(other, email, temporary)
    await expect(other.getByRole('heading', { name: 'Choose a new password' })).toBeVisible()
    await expect(other.getByRole('navigation', { name: 'Main' })).toHaveCount(0)
    await other.getByLabel('Current password').fill(temporary)
    await other.getByLabel('New password', { exact: true }).fill('a brand new long passphrase')
    await other.getByLabel('Repeat the new password').fill('a brand new long passphrase')
    await other.getByRole('button', { name: 'Change password' }).click()
    await expect(other.getByRole('heading', { name: 'Overview' })).toBeVisible()
  })

  test('UI-15-T04 the only admin cannot be demoted or disabled', async ({ page }) => {
    await signInAs(page, 'admin@demo.test')
    await page.getByRole('link', { name: 'Users and roles' }).click()
    const row = page.getByRole('row', { name: /admin@demo.test/ })
    await expect(row.getByRole('button', { name: 'Disable' })).toBeDisabled()
    await expect(row.getByLabel('Role of admin@demo.test')).toBeDisabled()
  })
})

const overflowOf = (page: Page) =>
  page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)

test.describe('layout', () => {
  test('UI-13-T02 no horizontal scroll at phone width, on every page', async ({ page }) => {
    test.setTimeout(180_000) // one test, every page of the app
    // Read from the routes, so that a new page is measured the day it is added.
    const routes = readFileSync('src/App.tsx', 'utf8').matchAll(/<Route\s+path="([a-z-]+)"/g)
    const pages = [...routes].map((route) => `/${route[1]}`)
    expect(pages.length).toBeGreaterThan(25)
    await page.setViewportSize({ width: 375, height: 800 })
    // Before signing in: afterwards these go straight to the overview.
    for (const path of ['/login', '/login/admin', '/sso/callback']) {
      await page.goto(path)
      await page.waitForLoadState('networkidle')
      expect(await overflowOf(page), path).toBeLessThanOrEqual(0)
    }
    await signInAs(page, 'admin@demo.test')
    for (const path of ['/', ...pages, '/no-such-page']) {
      await page.goto(path)
      await page.waitForLoadState('networkidle')
      expect(await overflowOf(page), path).toBeLessThanOrEqual(0)
    }
  })

  test('UI-13-T03 the theme toggle applies and is remembered', async ({ page }) => {
    await signInAs(page, 'viewer@demo.test')
    await page.getByRole('button', { name: 'Switch to dark theme' }).click()
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
    await page.reload()
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
  })
})
