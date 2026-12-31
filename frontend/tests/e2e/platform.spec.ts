import { expect, test } from '@playwright/test'
import { signInAt } from './helpers'

test.describe('one platform, three doors', () => {
  test('UI-17 an administrator lands on the console and opens an organization', async ({
    page,
  }) => {
    await signInAt(page, 'admin', 'admin@demo.test')
    await expect(page.getByRole('heading', { name: 'Platform console' })).toBeVisible()
    await page.getByRole('button', { name: /^Open Contoso/ }).click()
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
    await expect(
      page.getByLabel('Organization', { exact: true }).locator('option:checked'),
    ).toContainText('Contoso')
  })

  test('FND-18 a customer at the admin door is sent to the right one', async ({ page }) => {
    await signInAt(page, 'admin', 'customer@northwind.demo')
    await page.getByRole('link', { name: 'Go to the customer sign-in' }).click()
    await expect(page.getByRole('heading', { name: 'Customer sign in' })).toBeVisible()
    await page.getByLabel('Password').fill('Demo-Passw0rd!2026')
    await page.getByRole('button', { name: 'Sign in' }).click()
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
    await expect(page.getByRole('link', { name: 'Collectors' })).toHaveCount(0)
  })

  test('FND-19 a new enterprise is added and its administrator signs in', async ({
    page,
    browser,
  }) => {
    await signInAt(page, 'admin', 'admin@demo.test')
    await page.getByRole('button', { name: 'Add enterprise' }).click()
    const dialog = page.getByRole('dialog')
    await dialog.getByLabel('Organization name').fill('Fabrikam Energy')
    await dialog.getByLabel("Administrator's email").fill('it@fabrikam.demo')
    await dialog.getByRole('button', { name: 'Add enterprise' }).click()
    const password = await page.getByTestId('temporary-password').innerText()
    await page.getByRole('button', { name: 'I have saved it' }).click()
    await expect(page.getByRole('cell', { name: 'Fabrikam Energy', exact: true })).toBeVisible()

    const theirs = await (await browser.newContext()).newPage()
    await theirs.goto('/login/enterprise')
    await theirs.getByLabel('Email').fill('it@fabrikam.demo')
    await theirs.getByLabel('Password').fill(password)
    await theirs.getByRole('button', { name: 'Sign in' }).click()
    // They must choose their own password before anything else.
    await expect(theirs.getByLabel(/new password/i).first()).toBeVisible()
    await theirs.context().close()
  })

  test('FND-17 an enterprise administrator sees and manages only their own people', async ({
    page,
  }) => {
    await signInAt(page, 'enterprise', 'admin@northwind.demo')
    await expect(page.getByLabel('Organization', { exact: true })).toContainText('Northwind')
    await page.getByRole('link', { name: 'Users and roles' }).click()
    const users = page.getByRole('table', { name: 'Users' })
    await expect(users).toContainText('customer@northwind.demo')
    await expect(users).not.toContainText('contoso')
    await expect(users).not.toContainText('demo.test')
    await expect(page.getByRole('link', { name: 'Organizations' })).toHaveCount(0)
  })
})

test.describe('collectors', () => {
  test('TEL-17 connect a pack, upload a log, and run it again without duplicates', async ({
    page,
  }) => {
    await signInAt(page, 'enterprise', 'admin@northwind.demo')
    await page.getByRole('link', { name: 'Collectors' }).click()
    await page.getByRole('tab', { name: /Packs/ }).click()
    await page.getByRole('button', { name: 'Connect Okta' }).click()
    const dialog = page.getByRole('dialog')
    await dialog.getByLabel('Name', { exact: true }).fill('Okta test tenant')
    await dialog.getByLabel('Source name').fill('okta-e2e')
    await dialog.getByRole('button', { name: 'Connect', exact: true }).click()

    const drawer = page.getByRole('dialog')
    await expect(drawer.getByRole('heading', { name: 'Okta test tenant' })).toBeVisible()
    const log = '../backend/src/trustgrid/collect/packs/okta/sample.json'
    await drawer.getByLabel('Log file').setInputFiles(log)
    const result = drawer.getByRole('status')
    await expect(result).toContainText(/ok: \d+ new events?/)
    await drawer.getByLabel('Log file').setInputFiles(log)
    await expect(result).toContainText(/0 new events, \d+ already here/)
    await expect(drawer.getByRole('table', { name: 'Latest runs' }).getByRole('row')).toHaveCount(3)

    await drawer.getByRole('button', { name: 'Remove', exact: true }).click()
    await drawer.getByRole('button', { name: 'Remove this collector' }).click()
    await expect(page.getByRole('dialog')).toHaveCount(0)
    await expect(page.getByText('Okta test tenant')).toHaveCount(0)
  })

  test('TEL-12 the silent demo source and the blind spots are shown', async ({ page }) => {
    await signInAt(page, 'enterprise', 'admin@northwind.demo')
    await page.getByRole('link', { name: 'Collectors' }).click()
    const row = page.getByRole('row').filter({ hasText: 'demo-proxy-branch' })
    await expect(row).toContainText('silent')
    await page.getByRole('tab', { name: /Source health/ }).click()
    await expect(page.getByRole('list', { name: 'Coverage' })).toBeVisible()
  })
})
