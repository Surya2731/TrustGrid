import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { signInAt } from './helpers'

const ENTERPRISE = 'admin@northwind.demo'

/** Signed in, with the session in place, then on a tab of the Detection page. */
async function enter(page: Page, tab: string, portal = 'enterprise', email = ENTERPRISE) {
  await signInAt(page, portal, email)
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
  await page.goto(`/detection?tab=${tab}`)
  await expect(page.getByRole('heading', { name: 'Detection', level: 1 })).toBeVisible()
}

const scenario = (page: Page, id: string) =>
  page.getByRole('region', { name: new RegExp(`^${id} `) })

test.describe('detection', () => {
  test("TEL-06-T02 the coverage matrix counts the report's top techniques", async ({ page }) => {
    await enter(page, 'attack')
    await expect(page.getByRole('group', { name: 'Top techniques from the report' })).toContainText(
      /\d+ of [1-9]\d* covered/,
    )
    const matrix = page.getByRole('region', { name: 'Techniques by tactic' })
    const all = await matrix.getByRole('link').count()
    expect(all).toBeGreaterThan(0)
    // The four statuses are all there is: together they make up the matrix.
    const filters = page.getByRole('group', { name: 'Filter by status' }).getByRole('button')
    let sum = 0
    for (const filter of await filters.all()) {
      await filter.click()
      await expect(filter).toHaveAttribute('aria-pressed', 'true')
      sum += await matrix.getByRole('link').count()
      await filter.click()
      await expect(filter).toHaveAttribute('aria-pressed', 'false')
    }
    expect(sum).toBe(all)
    const first = matrix.getByRole('link').first()
    const name = (await first.innerText()).trim()
    await first.click()
    await expect(page.getByRole('dialog', { name })).toBeVisible()
    await page.keyboard.press('Escape')
    await expect(page.getByRole('dialog')).toHaveCount(0)
  })

  test('TEL-07-T02 a surface without logs is a blind spot', async ({ page }) => {
    await enter(page, 'surfaces')
    await expect(page.getByRole('meter', { name: 'Coverage score' })).toBeVisible()
    const rows = page
      .getByRole('table', { name: 'Attack surfaces' })
      .getByRole('row')
      .filter({ hasText: 'Blind spot' })
    const spots = page.getByRole('region', { name: 'Blind spots' })
    await expect(spots.getByRole('heading', { level: 3 })).toHaveCount(await rows.count())
  })

  test('PLT-04-T01 replaying SC-01 fires the expected rules', async ({ page }) => {
    await enter(page, 'scenarios')
    const card = scenario(page, 'SC-01')
    await card.getByRole('button', { name: 'Replay SC-01' }).click()
    await expect(card.getByText('Passed', { exact: true })).toBeVisible()
    const rules = card.getByRole('list', { name: 'Rules', exact: true })
    for (const id of ['DR-004', 'DR-005', 'DR-013', 'DR-030'])
      await expect(rules.getByRole('listitem').filter({ hasText: id })).toContainText('Fired')
    await expect(card.getByRole('img', { name: /^Alerts by minute/ })).toBeVisible()
  })

  test('PLT-04-T02 the benign baseline stays quiet', async ({ page }) => {
    await enter(page, 'scenarios')
    const card = scenario(page, 'SC-12')
    await card.getByRole('button', { name: 'Replay SC-12' }).click()
    await expect(card.getByText('Passed', { exact: true })).toBeVisible()
    await expect(card.getByText(/Nothing high or critical fired/)).toBeVisible()
  })

  // Not in Northwind: the incident specs count what is there.
  test('PLT-04 playing a scenario opens an incident that can be followed', async ({ page }) => {
    await enter(page, 'scenarios', 'enterprise', 'admin@contoso.demo')
    const card = scenario(page, 'SC-01')
    await card.getByRole('button', { name: /^Play into this organization/ }).click()
    const dialog = page.getByRole('dialog')
    await expect(dialog).toContainText('made-up events')
    await expect(dialog).toContainText('Contoso Health')
    await dialog.getByRole('button', { name: 'Add the events' }).click()
    await expect(card.getByText(/^Added \d+/)).toBeVisible()
    await card
      .getByRole('list', { name: 'Incidents' })
      .getByRole('link', { name: /^Open incident 1 of/ })
      .click()
    await expect(page.getByRole('dialog').getByRole('tab', { name: 'Summary' })).toBeVisible()
  })

  test('TEL-05 an entry is added to a list and removed again', async ({ page }) => {
    await enter(page, 'lists')
    const list = page.getByRole('region', { name: 'Trusted domains' })
    await list.getByRole('button', { name: /^Add to/ }).click()
    const value = 'e2e-partner.example'
    await page.getByLabel('Domain', { exact: true }).fill(value)
    await page.getByRole('dialog').getByRole('button', { name: 'Add', exact: true }).click()
    const row = list.getByRole('row').filter({ hasText: value })
    await expect(row).toContainText('In use')
    await page.reload()
    await expect(row).toBeVisible()
    await row.getByRole('button', { name: `Remove ${value}` }).click()
    await page.getByRole('dialog').getByRole('button', { name: 'Remove', exact: true }).click()
    await expect(row).toHaveCount(0)
  })

  test('staff are asked for an organization before they change anything', async ({ page }) => {
    await enter(page, 'lists', 'admin', 'analyst@demo.test')
    await expect(page.getByText(/^Choose an organization at the top/)).toBeVisible()
    for (const add of await page.getByRole('button', { name: /^Add to/ }).all())
      await expect(add).toBeDisabled()
  })

  test('the four tabs fit a phone', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await enter(page, 'attack')
    const overflow = () =>
      page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      )
    await expect(page.getByRole('region', { name: 'Techniques by tactic' })).toBeVisible()
    expect(await overflow(), 'attack').toBeLessThanOrEqual(0)
    await page.getByRole('tab', { name: 'Attack surfaces' }).click()
    await expect(page.getByRole('table', { name: 'Attack surfaces' })).toBeVisible()
    expect(await overflow(), 'surfaces').toBeLessThanOrEqual(0)
    await page.getByRole('tab', { name: 'Scenarios' }).click()
    const card = scenario(page, 'SC-01')
    await card.getByRole('button', { name: 'Replay SC-01' }).click()
    await expect(card.getByRole('img', { name: /^Alerts by minute/ })).toBeVisible()
    expect(await overflow(), 'scenarios').toBeLessThanOrEqual(0)
    // A tooltip at either end stays inside the page.
    for (const mark of [card.locator('[data-mark]').first(), card.locator('[data-mark]').last()]) {
      await mark.hover()
      await expect(card.locator('[data-tooltip]')).toBeVisible()
      expect(await overflow(), 'tooltip').toBeLessThanOrEqual(0)
    }
    await page.getByRole('tab', { name: 'Lists' }).click()
    await expect(page.getByRole('region', { name: 'Trusted domains' })).toBeVisible()
    expect(await overflow(), 'lists').toBeLessThanOrEqual(0)
  })
})
