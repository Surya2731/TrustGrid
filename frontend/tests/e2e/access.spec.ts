import { readFileSync } from 'node:fs'
import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { signInAs } from './helpers'

const VIEWS = [
  ['/access-requests', 'Access requests'],
  ['/access-requests?tab=checks', 'Access requests'],
  ['/exposure?tab=ranking', 'Tools and devices'],
] as const

const chooseOrganization = (page: Page) =>
  page.getByRole('combobox', { name: 'Organization' }).selectOption({ label: 'Contoso Health' })
const settled = async (page: Page, path: string, title: string) => {
  await page.goto(path)
  await expect(page.getByRole('heading', { name: title, level: 1 })).toBeVisible()
  await page.waitForLoadState('networkidle')
}
/** Sends a request for the first identity found, and returns the role that marks its row. */
const askForAccess = async (page: Page): Promise<string> => {
  const role = `e2e role ${Date.now()}`
  await page.goto('/access-requests')
  await chooseOrganization(page)
  await page.getByRole('button', { name: 'Ask for access' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('Who gets it').fill('an')
  await dialog.getByRole('radio').first().check()
  await dialog.getByLabel('Role', { exact: true }).fill(role)
  await dialog.getByLabel('For how long').selectOption('15')
  await dialog.getByLabel('Why', { exact: true }).fill('Browser test')
  await dialog.getByRole('button', { name: 'Send the request' }).click()
  await expect(page.getByRole('dialog')).toHaveCount(0)
  return role
}

test('IDN-14 a request is approved by someone else, and the access is ended early', async ({
  page,
  browser,
}) => {
  await signInAs(page, 'analyst@demo.test')
  const role = await askForAccess(page)
  const mine = page.getByRole('row').filter({ hasText: role })
  await expect(mine).toContainText('Waiting for approval')
  await expect(mine.getByRole('button')).toHaveCount(0)

  const other = await browser.newContext()
  const approver = await other.newPage()
  await signInAs(approver, 'admin@demo.test')
  await approver.goto('/access-requests')
  const row = approver.getByRole('row').filter({ hasText: role })
  await row.getByRole('button', { name: /^Approve/ }).click()
  await approver.getByRole('dialog').getByRole('button', { name: 'Approve' }).click()
  await expect(row).toContainText('Active')
  await expect(row).toContainText(/1[45] min left/)
  await row.getByRole('button', { name: /^End/ }).click()
  await approver.getByRole('dialog').getByLabel('Why').fill('Browser test is over')
  await approver.getByRole('dialog').getByRole('button', { name: 'End the access' }).click()
  await expect(row).toContainText('Ended early')
  await other.close()
})

test('IDN-14-T04 nobody is offered the approval of their own request', async ({ page }) => {
  await signInAs(page, 'admin@demo.test')
  const role = await askForAccess(page)
  const row = page.getByRole('row').filter({ hasText: role })
  await expect(row).toContainText('Someone else must approve this')
  await expect(row.getByRole('button')).toHaveCount(0)
})

test('RSP-08 a reset is done only after a check on another channel, and once', async ({ page }) => {
  await signInAs(page, 'analyst@demo.test')
  // An account that exists, so that there is something to reset.
  await page.goto('/access-requests?tab=checks')
  await chooseOrganization(page)
  const list = page.waitForResponse((r) => /\/api\/v1\/identities\?/.test(r.url()))
  await page.goto('/identities')
  const { items } = (await (await list).json()) as { items: { external_id: string }[] }
  const subject = items[0]?.external_id ?? ''
  expect(subject, 'the demo has identities').toBeTruthy()

  await page.goto('/access-requests?tab=checks')
  await page.getByRole('button', { name: 'Start a check' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('For which account or person').fill(subject)
  await dialog.getByLabel('How the request came in').selectOption('email')
  await dialog.getByRole('button', { name: 'Start the check' }).click()
  await expect(page.getByRole('dialog')).toHaveCount(0)
  const row = page
    .getByRole('table', { name: 'Second-channel checks' })
    .getByRole('row')
    .filter({ hasText: subject })
    .first()
  await expect(row).toContainText('Not verified, so nothing may be done yet')
  await row.getByRole('button', { name: /^Record the result/ }).click()
  await expect(dialog.getByRole('radio', { name: 'Email' })).toHaveCount(0)
  await dialog.getByRole('radio', { name: 'Phone number on file' }).check()
  await dialog.getByRole('radio', { name: /^Confirmed/ }).check()
  await dialog.getByLabel('What was checked').fill('Called back, the ticket number matched')
  await dialog.getByRole('button', { name: 'Save the result' }).click()
  await row.getByRole('button', { name: /^Do it/ }).click()
  await expect(dialog).toContainText('simulated systems only')
  await dialog.getByRole('button', { name: 'Do it now' }).click()
  await expect(row).toContainText('Verified and used')
  await expect(row.getByRole('button')).toHaveCount(0)
})

test('RSP-07 the ranking starts at one and gives its reasons', async ({ page }) => {
  await signInAs(page, 'analyst@demo.test')
  await page.goto('/exposure?tab=ranking')
  const first = page.getByRole('table', { name: 'What to fix first' }).getByRole('row').nth(1)
  await expect(first.getByRole('cell').first()).toHaveText('1')
  await expect(first).toContainText(/\+\d+/)
})

test('deleting people names the organization and the number, and can be left', async ({ page }) => {
  await signInAs(page, 'admin@demo.test')
  await page.goto('/people-risk')
  await expect(page.getByText(/Choose an organization at the top to delete/)).toBeVisible()
  await page.getByRole('combobox', { name: 'Organization' }).selectOption({ index: 1 })
  await page.getByRole('button', { name: 'Delete all records…' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText(/\d+ (person|people) of /)
  await expect(dialog.getByRole('button', { name: 'Delete', exact: true })).toBeDisabled()
  // Nothing is deleted here: the other tests need the demo.
  await page.keyboard.press('Escape')
  await expect(page.getByRole('dialog')).toHaveCount(0)
})

test('the pages fit a phone', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await signInAs(page, 'analyst@demo.test')
  for (const [path, title] of VIEWS) {
    await settled(page, path, title)
    const over = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    )
    expect(over, path).toBeLessThanOrEqual(0)
  }
})

for (const theme of ['light', 'dark'] as const)
  test(`the pages have no accessibility violations, ${theme} theme`, async ({ page }) => {
    const axe = readFileSync('node_modules/axe-core/axe.min.js', 'utf8')
    await signInAs(page, 'analyst@demo.test')
    if (theme === 'dark') await page.getByRole('button', { name: 'Switch to dark theme' }).click()
    for (const [path, title] of VIEWS) {
      await settled(page, path, title)
      await page.evaluate(axe)
      const found = await page.evaluate(async () => {
        const { axe } = window as unknown as {
          axe: { run: () => Promise<{ violations: { id: string; nodes: { html: string }[] }[] }> }
        }
        return (await axe.run()).violations.map((v) => `${v.id}: ${v.nodes[0]?.html}`)
      })
      expect(found, `${path} ${theme}`).toEqual([])
    }
  })
