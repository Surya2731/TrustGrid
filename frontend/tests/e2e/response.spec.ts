import { expect, test } from '@playwright/test'
import type { Locator, Page } from '@playwright/test'
import { signInAt } from './helpers'

// The full runs need a server with TRUSTGRID_ACTION_MODE=approval: in the default mode, dry_run,
// none is offered.
async function enter(page: Page, path = '/response', email = 'admin@northwind.demo') {
  await signInAt(page, 'enterprise', email)
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
  await page.goto(path)
  await expect(page.getByRole('note')).toContainText('simulated systems only')
}

/** Asks for a run of the first playbook on the most urgent incident, and opens it. */
async function ask(page: Page, how: 'Dry run' | 'Full run'): Promise<Locator> {
  await page.getByRole('button', { name: 'Respond to an incident' }).click()
  const dialog = page.getByRole('dialog', { name: 'Respond to an incident' })
  await expect(dialog.getByLabel('Incident').getByRole('option').nth(1)).toBeAttached()
  await dialog.getByLabel('Incident').selectOption({ index: 1 })
  await dialog.getByLabel('Playbook').selectOption({ index: 1 })
  await dialog.getByRole('radio', { name: new RegExp(`^${how}`) }).check()
  await dialog.getByRole('button', { name: /^(Start the dry run|Ask for the full run)$/ }).click()
  const drawer = page.getByRole('dialog', { name: /^RUN-/ })
  await expect(drawer.getByRole('list', { name: 'Steps' })).toBeVisible()
  return drawer
}

async function approve(drawer: Locator) {
  await drawer.getByRole('button', { name: 'Approve', exact: true }).click()
  const confirm = drawer.getByRole('region', { name: /^Approve RUN-/ })
  await expect(confirm.getByRole('list', { name: 'What it will act on' })).toBeVisible()
  await confirm.getByRole('button', { name: 'Approve and start' }).click()
  await expect(drawer.getByText('done', { exact: true })).toBeVisible({ timeout: 60_000 })
}

test.describe('response', () => {
  test('UI-08-T01 an approved run progresses to done', async ({ page }) => {
    await enter(page)
    const drawer = await ask(page, 'Full run')
    await expect(drawer.getByText('waiting for approval', { exact: true })).toBeVisible()
    await approve(drawer)
    await expect(drawer.getByText(/^(\d+) of \1 steps finished$/)).toBeVisible()
  })

  test('UI-08-T02 nothing of a rejected run is executed', async ({ page }) => {
    await enter(page)
    const drawer = await ask(page, 'Full run')
    await drawer.getByRole('button', { name: 'Reject', exact: true }).click()
    await drawer.getByLabel('Why is it rejected?').fill('Not needed')
    await drawer.getByRole('button', { name: 'Reject the run' }).click()
    await expect(drawer.getByText('rejected', { exact: true })).toBeVisible()
    await expect(drawer.getByText('Nothing was changed.')).toBeVisible()
    const steps = drawer.getByRole('list', { name: 'Steps' }).locator('> li')
    await expect(drawer.getByText('Skipped', { exact: true })).toHaveCount(await steps.count())
  })

  test('UI-08-T03 undoing a finished run restores the state', async ({ page }) => {
    // Another organization than the test above: its run left nothing there to change, or to undo.
    await enter(page, '/response', 'admin@contoso.demo')
    const drawer = await ask(page, 'Full run')
    await approve(drawer)
    await drawer.getByRole('button', { name: 'Undo this run' }).click()
    // The first step that is to be undone, and the target in the brackets behind its name.
    const line = drawer.getByRole('list', { name: 'Will be undone' }).getByRole('listitem').first()
    const target = /\(([^()]+)\)\s*$/.exec(await line.innerText())![1]!
    await drawer.getByLabel('Why is it undone?').fill('Test')
    await drawer.getByRole('button', { name: 'Undo now' }).click()
    await expect(drawer.getByText('undone', { exact: true })).toBeVisible()
    await expect(drawer.getByText('Undone').first()).toBeVisible()
    // Back to the value before, on the systems themselves.
    const changed = drawer.getByRole('row').filter({ hasText: ', changed' })
    const was = await changed.evaluateAll((rows) =>
      rows
        .filter((row) => row.closest('li')?.textContent?.includes('Undone'))
        .map((row) => [...row.querySelectorAll('td')].map((td) => td.textContent ?? '')),
    )
    expect(was.length).toBeGreaterThan(0)
    await page.goto(`/response?tab=systems&q=${encodeURIComponent(target)}`)
    const row = page
      .getByRole('table', { name: 'Simulated systems' })
      .getByRole('row')
      .filter({ hasText: target })
      .first()
    await expect(row).toContainText(`${was[0]![0]}: ${was[0]![1]}`)
  })

  test('UI-08 a dry run from an incident shows the plan and changes nothing', async ({ page }) => {
    await enter(page)
    await page.goto('/incidents?status=all')
    await page
      .getByRole('table', { name: 'Incidents' })
      .getByRole('row')
      .nth(1)
      .getByRole('link')
      .first()
      .click()
    await page.getByRole('dialog').getByRole('link', { name: 'Respond' }).click()
    const dialog = page.getByRole('dialog', { name: 'Respond to an incident' })
    await expect(dialog.getByText(/^INC-/)).toBeVisible()
    await expect(dialog.getByRole('radio', { name: /^Dry run/ })).toBeChecked()
    await dialog.getByLabel('Playbook').selectOption({ index: 1 })
    await dialog.getByRole('button', { name: 'Start the dry run' }).click()
    const drawer = page.getByRole('dialog', { name: /^RUN-/ })
    await expect(drawer.getByText(/Dry run: nothing was changed/)).toBeVisible()
  })

  test('UI-08 the three tabs and the drawer fit a phone', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await enter(page)
    const overflow = () =>
      page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      )
    const drawer = await ask(page, 'Dry run')
    expect(await drawer.evaluate((d) => d.scrollWidth - d.clientWidth)).toBeLessThanOrEqual(0)
    await page.keyboard.press('Escape')
    await expect(page.getByRole('table', { name: 'Playbook runs' })).toBeVisible()
    expect(await overflow(), 'runs').toBeLessThanOrEqual(0)
    await page.getByRole('tab', { name: 'Playbooks' }).click()
    await expect(page.getByRole('list', { name: 'Steps' }).first()).toBeVisible()
    expect(await overflow(), 'playbooks').toBeLessThanOrEqual(0)
    await page.getByRole('tab', { name: 'Simulated systems' }).click()
    await expect(page.getByRole('table', { name: 'Simulated systems' })).toBeVisible()
    expect(await overflow(), 'systems').toBeLessThanOrEqual(0)
  })
})
