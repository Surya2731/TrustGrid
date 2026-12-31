import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { signInAt } from './helpers'

async function enter(page: Page) {
  await signInAt(page, 'admin', 'viewer@demo.test')
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
  await page.goto('/coverage')
  await expect(page.getByRole('list', { name: 'Problems' })).toBeVisible()
}

test.describe('problem coverage', () => {
  test('UI-09-T01 shows seventeen problems with feature and test counts', async ({ page }) => {
    await enter(page)
    const rows = page.getByRole('list', { name: 'Problems' }).getByRole('article')
    await expect(rows).toHaveCount(17)
    for (const row of await rows.all()) {
      await expect(row).toContainText(/\d+ of \d+ features built/)
      await expect(row).toContainText(/\d+ of \d+ tests pass/)
    }
    await expect(page.getByRole('note', { name: 'What the numbers mean' })).toContainText(
      /our own tests pass/,
    )
    await rows.first().getByRole('button', { name: 'Show features of P1' }).click()
    await expect(rows.first().getByRole('list', { name: 'Features of P1' })).toBeVisible()
  })

  test('UI-09-T02 each status has a colour of its own, and the words that go with it', async ({
    page,
  }) => {
    await enter(page)
    const words = {
      done: 'Built and tested',
      in_progress: 'In progress',
      not_started: 'Not started',
    }
    const filters = page.getByRole('group', { name: 'Filter by status' })
    const colours = new Set<string>()
    for (const [status, label] of Object.entries(words)) {
      const mark = filters.locator(`[data-status="${status}"]`)
      await expect(mark).toHaveText(label)
      colours.add(await mark.locator('svg').evaluate((icon) => getComputedStyle(icon).color))
      for (const row of await page.locator(`article > div [data-status="${status}"]`).all())
        await expect(row).toHaveText(label)
    }
    expect(colours.size).toBe(3)
  })

  test('fits a phone, open and closed', async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 812 })
    await enter(page)
    const overflow = () =>
      page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      )
    expect(await overflow(), 'closed').toBeLessThanOrEqual(0)
    await page.getByRole('button', { name: 'Show all features' }).click()
    expect(await overflow(), 'open').toBeLessThanOrEqual(0)
  })
})
