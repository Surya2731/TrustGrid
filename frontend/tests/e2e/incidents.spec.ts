import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { signInAt } from './helpers'

const ENTERPRISE = 'admin@northwind.demo'

/** Signed in, with the session in place: going to another page before that would lose it. */
async function enter(page: Page, portal = 'enterprise', email = ENTERPRISE) {
  await signInAt(page, portal, email)
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
}

/** The first incident in the list that was seen on more than one surface. */
async function openMultiSurfaceIncident(page: Page) {
  await page.goto('/incidents?status=all')
  const row = page
    .getByRole('table', { name: 'Incidents' })
    .getByRole('row')
    .filter({ has: page.getByRole('list', { name: 'Surfaces' }).getByRole('listitem').nth(1) })
    .first()
  await expect(row).toBeVisible()
  await row.getByRole('link').first().click()
  const drawer = page.getByRole('dialog')
  await expect(drawer.getByRole('tab', { name: 'Summary' })).toBeVisible()
  return drawer
}

/** A timeline with events from several sources: that of someone in a multi-surface incident. */
async function openBusyTimeline(page: Page) {
  test.setTimeout(90_000) // it looks at one timeline after the other, a dozen pages or so
  const drawer = await openMultiSurfaceIncident(page)
  const links = await drawer.getByRole('link', { name: /^Timeline of / }).all()
  const targets = await Promise.all(links.map((link) => link.getAttribute('href')))
  const sources = page.getByRole('group', { name: /^Sources/ })
  for (const target of targets) {
    await page.goto(target!)
    // Either the events, or the message that nothing is known (a session, for example).
    await expect(sources.or(page.getByRole('alert'))).toBeVisible()
    if ((await sources.count()) === 0) continue
    await page.getByRole('button', { name: 'All time' }).click()
    await expect(page).not.toHaveURL(/from=/)
    // The old numbers stay on the page until the new ones are there, and a test must not read them.
    await page.reload()
    await expect(sources).toBeVisible()
    if ((await sources.getByRole('checkbox').count()) > 1) return sources
  }
  throw new Error('no entity of the incident has events from more than one source')
}

const total = async (page: Page) =>
  Number(
    (await page.getByRole('region', { name: 'About' }).getByRole('status').innerText()).replace(
      /\D/g,
      '',
    ),
  )

test.describe('alerts and incidents', () => {
  test('UI-07-T01 an alert that is acknowledged stays so after a reload', async ({ page }) => {
    await enter(page)
    await page.getByRole('link', { name: 'Alerts', exact: true }).click()
    const first = page.getByRole('table', { name: 'Alerts' }).getByRole('row').nth(1)
    await first.getByRole('link').first().click()
    const drawer = page.getByRole('dialog')
    await drawer.getByRole('button', { name: 'Acknowledge' }).click()
    await expect(drawer.getByText('acknowledged', { exact: true })).toBeVisible()
    await page.reload()
    await expect(drawer.getByText('acknowledged', { exact: true })).toBeVisible()
    await expect(drawer.getByRole('button', { name: 'Acknowledge' })).toHaveCount(0)
    await drawer.getByRole('button', { name: 'Reopen' }).click()
    await expect(drawer.getByRole('button', { name: 'Acknowledge' })).toBeVisible()
  })

  test('UI-07-T02 a multi-surface incident shows its surface chips', async ({ page }) => {
    await enter(page)
    const drawer = await openMultiSurfaceIncident(page)
    const chips = drawer.getByRole('list', { name: 'Surfaces' }).first().getByRole('listitem')
    expect(await chips.count()).toBeGreaterThan(1)
    await expect(chips.first()).toBeVisible()
    // Closing puts the keyboard user back on the row they came from.
    await page.keyboard.press('Escape')
    await expect(drawer).toHaveCount(0)
    await expect(page.locator(':focus')).toHaveAttribute('id', /^incident-/)
  })

  test('UI-07 a note on an incident is kept', async ({ page }) => {
    await enter(page)
    const drawer = await openMultiSurfaceIncident(page)
    await drawer.getByRole('tab', { name: /Activity/ }).click()
    await drawer.getByLabel('Add a note').fill('Checked with the owner.')
    await drawer.getByRole('button', { name: 'Add note' }).click()
    const activity = drawer.getByRole('list', { name: 'Activity' })
    await expect(activity.getByText('Checked with the owner.').first()).toBeVisible()
    await page.reload()
    await drawer.getByRole('tab', { name: /Activity/ }).click()
    await expect(activity.getByText('Checked with the owner.').first()).toBeVisible()
  })

  test('UI-07 an event in the timeline of an incident is kept as evidence', async ({ page }) => {
    await enter(page)
    await openBusyTimeline(page)
    // The incident came along in the link, and the page says which one it is.
    await expect(page.getByRole('region', { name: 'Incident' })).toContainText(
      /Events you keep go to INC-\d+/,
    )
    const note = 'Kept by the browser test.'
    await page
      .getByRole('button', { name: /^Keep as evidence/ })
      .first()
      .click()
    await page.getByLabel('Note (optional)').fill(note)
    await page.getByRole('button', { name: /^Keep in INC-\d+$/ }).click()
    await expect(page.getByLabel('Note (optional)')).toHaveCount(0)
    await expect(page.getByText('kept as evidence').first()).toBeVisible()

    await page.getByRole('link', { name: 'Back to the incident' }).click()
    const drawer = page.getByRole('dialog')
    await drawer.getByRole('tab', { name: /Evidence/ }).click()
    await expect(drawer.getByRole('list', { name: 'Evidence' }).getByText(note)).toBeVisible()
    await page.reload()
    await drawer.getByRole('tab', { name: /Evidence/ }).click()
    await expect(drawer.getByRole('list', { name: 'Evidence' }).getByText(note)).toBeVisible()
  })

  test('UI-07 detection can be run now, and says what it looked at', async ({ page }) => {
    await enter(page)
    await page.goto('/alerts')
    await page.getByRole('button', { name: 'Run detection now' }).click()
    await expect(page.getByText(/^Looked at [\d,]+ events? from /)).toBeVisible()
  })

  test('UI-07 a dismissed alert cannot open an incident until it is reopened', async ({ page }) => {
    await enter(page)
    // One that is in no incident yet. A high one opens an incident by itself, and the list starts
    // with the most urgent, so look among the medium ones for a body row without an incident link.
    await page.goto('/alerts?severity=medium')
    const row = page
      .getByRole('table', { name: 'Alerts' })
      .locator('tbody tr')
      .filter({ hasNot: page.locator('a[href^="/incidents"]') })
      .first()
    await expect(row, 'the demo has an open alert that is in no incident').toBeVisible()
    await row.getByRole('link').first().click()
    const drawer = page.getByRole('dialog')
    await drawer.getByRole('button', { name: 'Dismiss', exact: true }).click()
    await drawer.getByLabel('Why is it dismissed?').fill('Planned change')
    await drawer.getByRole('button', { name: 'Dismiss alert' }).click()
    const open = drawer.getByRole('button', { name: 'Open an incident' })
    await expect(open).toBeDisabled()
    await expect(drawer.getByText(/reopen it first/)).toBeVisible()
    await drawer.getByRole('button', { name: 'Reopen' }).click()
    await expect(open).toBeEnabled()
  })

  test('UI-07 a result and ticked alerts belong to the organization they came from', async ({
    page,
  }) => {
    await enter(page, 'admin', 'analyst@demo.test')
    await page.goto('/alerts')
    await expect(page.getByRole('table', { name: 'Alerts' })).toBeVisible()
    await page.getByRole('button', { name: 'Run detection now' }).click()
    const result = page.getByText(/^Looked at [\d,]+ events? from /)
    await expect(result).toBeVisible()
    const box = page
      .getByRole('table', { name: 'Alerts' })
      .locator('tbody')
      .getByRole('checkbox', { disabled: false })
      .first()
    const ticked = (await box.count()) > 0
    if (ticked) {
      await box.check()
      await expect(page.getByText('1 alert selected')).toBeVisible()
    }
    await page.getByLabel('Organization', { exact: true }).selectOption({ index: 1 })
    await expect(page.getByRole('region', { name: 'Alert list' })).toBeVisible()
    await expect(result).toHaveCount(0)
    await expect(page.getByText('1 alert selected')).toHaveCount(0)
  })

  test('UI-07 a viewer can read but not change', async ({ page }) => {
    await enter(page, 'admin', 'viewer@demo.test')
    const drawer = await openMultiSurfaceIncident(page)
    await expect(drawer.getByRole('region', { name: 'Actions' })).toHaveCount(0)
  })
})

test.describe('timeline', () => {
  test('UI-06-T01 toggling a source filters the events', async ({ page }) => {
    await enter(page)
    const sources = await openBusyTimeline(page)
    const all = await total(page)
    const label = sources.locator('label').first()
    const count = Number((await label.innerText()).match(/([\d,]+)\s*$/)![1]!.replace(/,/g, ''))
    expect(count).toBeLessThan(all)
    // Not `check()`: the box follows the address of the page, a moment after the click.
    await label.getByRole('checkbox').click()
    await expect(label.getByRole('checkbox')).toBeChecked()
    await expect.poll(() => total(page)).toBe(count)
    await label.getByRole('checkbox').click()
    await expect(label.getByRole('checkbox')).not.toBeChecked()
    await expect.poll(() => total(page)).toBe(all)
  })

  test('UI-06-T02 choosing a time range updates the events', async ({ page }) => {
    await enter(page)
    await openBusyTimeline(page)
    const all = await total(page)
    const times = page.getByRole('list', { name: /^Events on / }).locator('time')
    const week = page.getByRole('button', { name: 'Last 7 days' })
    await week.click()
    await expect(page).toHaveURL(/from=/)
    await expect(week).toBeFocused()
    await page.getByRole('button', { name: 'All time' }).click()
    await expect(page).not.toHaveURL(/from=/)
    await expect.poll(() => total(page)).toBe(all)
    const first = (await times.first().getAttribute('datetime'))!
    // The boxes are in the browser's own time zone.
    const minute = await page.evaluate((iso) => {
      const d = new Date(iso)
      return new Date(d.getTime() - d.getTimezoneOffset() * 60_000).toISOString().slice(0, 16)
    }, first)
    await page.getByLabel('From', { exact: true }).fill(minute)
    await page.getByLabel('To', { exact: true }).fill(minute)
    await page.getByRole('button', { name: 'Apply range' }).click()
    await expect(page).toHaveURL(/from=.*to=/)
    await expect.poll(() => total(page)).toBeLessThan(all)
    for (const time of await times.all())
      expect((await time.getAttribute('datetime'))!.slice(0, 16)).toBe(first.slice(0, 16))

    await page.getByLabel('From', { exact: true }).fill('2001-01-01T00:00')
    await page.getByLabel('To', { exact: true }).fill('2001-01-02T00:00')
    await page.getByRole('button', { name: 'Apply range' }).click()
    await expect(page.getByText('No events match')).toBeVisible()
  })

  test('UI-06 the three pages and the drawer fit a phone', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await enter(page)
    const overflow = () =>
      page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      )
    await page.goto('/alerts')
    await expect(page.getByRole('table', { name: 'Alerts' })).toBeVisible()
    expect(await overflow(), 'alerts').toBeLessThanOrEqual(0)
    const drawer = await openMultiSurfaceIncident(page)
    expect(await overflow(), 'incidents').toBeLessThanOrEqual(0)
    expect(await drawer.evaluate((d) => d.scrollWidth - d.clientWidth)).toBeLessThanOrEqual(0)
    await openBusyTimeline(page)
    expect(await overflow(), 'timeline').toBeLessThanOrEqual(0)
  })
})
