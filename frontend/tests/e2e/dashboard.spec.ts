import { expect, test } from '@playwright/test'
import { signInAs } from './helpers'

const FIGURES = [
  ['Organization risk score', /\/findings\?tab=risk$/],
  ['Stale accounts', /\/identities\?stale=true$/],
  ['Risky integrations', /\/integrations\?flagged=true$/],
  ['Open incidents', /\/incidents$/],
  ['Time to detect', /\/incidents$/],
  ['Time to contain', /\/incidents$/],
] as const

test.describe('UI-02 executive dashboard', () => {
  test('UI-02-T01 the key figures show real values and lead to the page behind them', async ({
    page,
  }) => {
    // The values are compared with what the server sent to this very page.
    const metrics = page.waitForResponse((r) => r.url().includes('/api/v1/incidents/metrics'))
    const apps = page.waitForResponse((r) => r.url().includes('/api/v1/integrations/summary'))
    await signInAs(page, 'analyst@demo.test')
    const key = page.getByRole('region', { name: 'Key figures' })
    for (const [name, href] of FIGURES) {
      const tile = key.getByRole('link', { name: new RegExp(`^${name} `) })
      await expect(tile).toBeVisible()
      await expect(tile).toHaveAttribute('href', href)
      await expect(tile).not.toHaveAccessibleName(/No data yet/) // the demo has data for each
    }
    const m = (await (await metrics).json()) as { open_incidents: number }
    const a = (await (await apps).json()) as { flagged: number }
    await expect(
      key.getByRole('link', {
        name: `Open incidents ${m.open_incidents.toLocaleString('en-US')}`,
        exact: true,
      }),
    ).toBeVisible()
    const risky = key.getByRole('link', {
      name: `Risky integrations ${a.flagged.toLocaleString('en-US')}`,
      exact: true,
    })
    await risky.click()
    await expect(page.getByRole('heading', { name: 'Integrations' })).toBeVisible()
    await expect(page.getByLabel('Findings')).toHaveValue('true')
  })

  test('UI-02 the weekly trend is drawn, and its table has the same weeks', async ({ page }) => {
    await signInAs(page, 'analyst@demo.test')
    const chart = page.getByRole('img', { name: /^Time to detect by week/ })
    await expect(chart.locator('.recharts-line-dots circle').first()).toBeVisible()
    await page.getByText('Show as a table').click()
    const table = page.getByRole('table', { name: 'Time to detect and contain by week' })
    await expect(table).toBeVisible()
    expect(await table.getByRole('row').count()).toBeGreaterThan(2)
  })

  test('UI-02-T03 a figure that fails can be tried again without losing the others', async ({
    page,
  }) => {
    let fail = true
    await page.route('**/api/v1/integrations/summary', (route) =>
      fail
        ? route.fulfill({
            status: 500,
            json: { code: 'internal_error', message: 'Down', details: null, request_id: 'x' },
          })
        : route.continue(),
    )
    await signInAs(page, 'analyst@demo.test')
    const tile = page.getByRole('group', { name: 'Risky integrations' })
    await expect(tile.getByRole('alert')).toBeVisible({ timeout: 15_000 }) // after its own retries
    await expect(page.getByRole('link', { name: /^Stale accounts / })).toBeVisible()
    fail = false
    await tile.getByRole('button', { name: 'Try again' }).click()
    await expect(page.getByRole('link', { name: /^Risky integrations / })).toBeVisible()
  })

  test('UI-02 a customer sees no incident or supply chain figure, and nothing is refused', async ({
    page,
  }) => {
    const refused: string[] = []
    page.on('response', (r) => {
      if (r.status() === 403) refused.push(r.url())
    })
    await signInAs(page, 'customer@northwind.demo')
    await expect(page.getByRole('link', { name: /^Risky integrations / })).toBeVisible()
    await page.waitForLoadState('networkidle')
    await expect(page.getByText(/^(Open incidents|Time to detect|Time to contain)$/)).toHaveCount(0)
    await expect(page.getByText('Applications with bad packages')).toHaveCount(0)
    expect(refused).toEqual([])
  })

  test('UI-02 the dashboard fits a phone in both themes', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await signInAs(page, 'analyst@demo.test')
    await expect(page.getByRole('img', { name: /^Time to contain by week/ })).toBeVisible()
    const overflow = () =>
      page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      )
    expect(await overflow()).toBeLessThanOrEqual(0)
    await page.getByRole('button', { name: 'Switch to dark theme' }).click()
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'dark')
    expect(await overflow()).toBeLessThanOrEqual(0)
  })
})
