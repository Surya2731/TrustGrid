import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { signInAt } from './helpers'

// Making the events and running every rule on them takes a while on a busy machine.
const SLOW = { timeout: 60_000 }

async function enter(page: Page) {
  await signInAt(page, 'admin', 'analyst@demo.test')
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
  await page.goto('/demo')
  await expect(page.getByLabel('Scenario')).toBeVisible()
}
async function start(page: Page, scenario = 'SC-01') {
  await page.getByLabel('Scenario').selectOption(scenario)
  await page.getByRole('button', { name: 'Start', exact: true }).click()
  await expect(page.getByRole('region', { name: /^Walkthrough/ })).toBeVisible(SLOW)
}
/** The demo has an organization of its own, which other tests would count: it never stays. */
async function reset(page: Page) {
  await page.getByRole('button', { name: 'Reset the demo' }).click()
  await page.getByRole('dialog').getByRole('button', { name: 'Remove it all' }).click()
  await expect(page.getByText('The demo is empty again.')).toBeVisible(SLOW)
}
const steps = (page: Page) =>
  page.getByRole('list', { name: 'What happened, newest first' }).locator('> li')

test.describe('guided demo', () => {
  test.beforeEach(() => test.setTimeout(150_000))

  test('UI-14-T01 SC-01 plays, and alerts appear as their minute comes', async ({ page }) => {
    await enter(page)
    await start(page)
    await expect(steps(page)).toHaveCount(1)
    await expect(steps(page).first()).toContainText('The attack begins')
    await page.getByLabel('Speed').selectOption('4')
    await expect(steps(page)).toHaveCount(2) // by itself, without a press
    await page.getByRole('button', { name: 'Pause' }).click()
    const seen = await steps(page).count()
    await page.waitForTimeout(1500)
    await expect(steps(page)).toHaveCount(seen)
    await page.getByRole('button', { name: 'Skip to the end' }).click()
    for (const id of ['DR-004', 'DR-005', 'DR-013', 'DR-030'])
      await expect(steps(page).filter({ hasText: id }).first()).toBeVisible()
    // The minutes only ever go up, so newest first they go down.
    const minutes = (await steps(page).allInnerTexts()).map((text) =>
      Number(/Minute ([\d,.]+)/.exec(text)?.[1]?.replaceAll(',', '')),
    )
    expect(minutes).toEqual([...minutes].sort((a, b) => b - a))
    await reset(page)
  })

  test('UI-14-T02 a reset leaves nothing, also after an incident was opened', async ({ page }) => {
    await enter(page)
    await start(page)
    await page.getByRole('button', { name: 'Skip to the end' }).click()
    await page
      .getByRole('list', { name: 'Incidents' })
      .getByRole('link', { name: /^Open incident 1 of/ })
      .click()
    await expect(page.getByRole('dialog').getByRole('tab', { name: 'Summary' })).toBeVisible()
    await expect(page.locator('#org-switch option:checked')).toHaveText('Guided demo')
    await page.goto('/demo')
    await expect(page.getByText(/^Played so far: SC-01/)).toBeVisible()
    await reset(page)
    await expect(page.getByText(/^Played so far/)).toHaveCount(0)
    await expect(page.getByRole('button', { name: 'Reset the demo' })).toHaveCount(0)
    await expect(page.locator('#org-switch option', { hasText: 'Guided demo' })).toHaveCount(0)
  })

  test('steps without movement when less of it is asked for, and fits a phone', async ({
    page,
  }) => {
    await page.emulateMedia({ reducedMotion: 'reduce' })
    await page.setViewportSize({ width: 375, height: 812 })
    await enter(page)
    await start(page, 'SC-04')
    const overflow = () =>
      page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      )
    expect(await overflow(), 'at the start').toBeLessThanOrEqual(0)
    await page.getByRole('button', { name: 'Next step' }).click()
    const now = page.locator('[data-now]')
    const place = await now.getAttribute('style')
    await page.waitForTimeout(1000)
    expect(await now.getAttribute('style')).toBe(place)
    await page.getByRole('button', { name: 'Skip to the end' }).click()
    await expect(page.getByRole('heading', { name: 'How it ended' })).toBeFocused()
    expect(await overflow(), 'at the end').toBeLessThanOrEqual(0)
    await reset(page)
  })
})
