import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { signInAs, signInAt } from './helpers'

const overflow = (page: Page) =>
  page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)

/** A vendor and an application that exist in the demo, read from the pages themselves. */
const anyVendor = async (page: Page): Promise<string> => {
  const list = page.waitForResponse((r) => /\/api\/v1\/integrations\?/.test(r.url()))
  await page.goto('/integrations')
  const body = (await (await list).json()) as { items: { vendor: string }[] }
  const vendor = body.items[0]?.vendor
  expect(vendor, 'the demo has integrations').toBeTruthy()
  return vendor ?? ''
}

/** A package that an application in the demo has a finding for. */
const aBadPackage = async (page: Page): Promise<string> => {
  const list = page.waitForResponse((r) => /\/api\/v1\/supply\/findings/.test(r.url()))
  await page.goto('/supply-chain?tab=findings')
  const body = (await (await list).json()) as { items: { package: { name: string } }[] }
  // One that could be a vendor as well: "@scope/name" is only ever a package.
  const name = body.items.map((f) => f.package.name).find((n) => /^[\w.-]+$/.test(n))
  expect(name, 'the demo has a finding').toBeTruthy()
  return name ?? ''
}

test.describe('supply chain', () => {
  test('TRM-07 an application opens from the list and from its own link', async ({ page }) => {
    await signInAs(page, 'analyst@demo.test')
    await page.getByRole('link', { name: 'Supply chain', exact: true }).click()
    const table = page.getByRole('table', { name: 'Applications' })
    const first = table.getByRole('row').nth(1).getByRole('link')
    const name = (await first.innerText()).trim()
    await first.click()
    const drawer = page.getByRole('dialog', { name })
    await expect(drawer.getByRole('table', { name: 'Packages' })).toBeVisible()
    await expect(page).toHaveURL(/[?&]project=/)
    await page.reload()
    await expect(drawer.getByRole('table', { name: 'Packages' })).toBeVisible()
    await page.keyboard.press('Escape')
    await expect(page.getByRole('dialog')).toHaveCount(0)
    await expect(page).not.toHaveURL(/project=/)
  })

  test('TRM-08 a finding shows the path to the package, the fix and how certain it is', async ({
    page,
  }) => {
    await signInAs(page, 'analyst@demo.test')
    await page.goto('/supply-chain?tab=findings')
    const table = page.getByRole('table', { name: 'Findings' })
    const row = table.getByRole('row').nth(1)
    await expect(row.getByRole('list', { name: /^Path to / })).toBeVisible()
    await expect(row).toContainText(/Certain|May be affected/)
    await expect(row).toContainText(/Update to|Remove it|No fixed version known/)
    await page.getByLabel('Severity').selectOption('critical')
    await expect(page).toHaveURL(/severity=critical/)
    await page.reload()
    await expect(page.getByLabel('Severity')).toHaveValue('critical')
  })

  test('TRM-07 a list is sent in, read, and deleted again', async ({ page }) => {
    const name = `e2e-app-${Date.now()}`
    await signInAs(page, 'admin@demo.test')
    await page
      .getByRole('combobox', { name: 'Organization' })
      .selectOption({ label: 'Contoso Health' })
    await page.getByRole('link', { name: 'Supply chain', exact: true }).click()
    await page.getByRole('button', { name: 'Send in a dependency list' }).click()
    const dialog = page.getByRole('dialog')
    await dialog.getByLabel('Application name').fill(name)
    await dialog.getByLabel('Owner (optional)').fill('web team')
    await dialog.getByLabel('File', { exact: true }).setInputFiles({
      name: 'requirements.txt',
      mimeType: 'text/plain',
      buffer: Buffer.from('requests==2.31.0\nflask>=2\n-r more.txt\n'),
    })
    await dialog.getByRole('button', { name: 'Send in', exact: true }).click()
    await expect(dialog.getByRole('status')).toContainText(`${name} was saved.`)
    await expect(dialog.getByRole('status')).toContainText('2 packages read, 1 not pinned')
    await dialog.getByRole('button', { name: 'Open the application' }).click()
    const drawer = page.getByRole('dialog', { name })
    await expect(drawer.getByRole('table', { name: 'Packages' })).toContainText('flask')
    // The other file was not sent, so the list says that it is not whole, and why.
    await expect(drawer.getByText('This list is incomplete.')).toBeVisible()
    await expect(drawer.getByRole('region', { name: 'Lines left out' })).toContainText('3')
    await drawer.getByRole('button', { name: 'Delete this application' }).click()
    await drawer.getByRole('button', { name: 'Yes, delete it' }).click()
    await expect(page.getByRole('dialog')).toHaveCount(0)
    await expect(page.getByRole('link', { name, exact: true })).toHaveCount(0)
  })
})

test.describe('are we affected?', () => {
  test('TRM-06-T03 a vendor search is answered in under 3 seconds', async ({ page }) => {
    await signInAs(page, 'analyst@demo.test')
    const vendor = await anyVendor(page)
    await page.getByRole('link', { name: 'Are we affected?', exact: true }).click()
    await page.getByLabel('Vendor, package, CVE or advisory id').fill(vendor)
    await page.getByRole('radio', { name: 'Vendor' }).check()
    const started = Date.now()
    await page.getByRole('button', { name: 'Check', exact: true }).click()
    await expect(page.getByRole('region', { name: 'Answer' })).toBeVisible({ timeout: 3000 })
    await expect(page.getByRole('table', { name: 'Exposed integrations' })).toBeVisible({
      timeout: 3000,
    })
    expect(Date.now() - started).toBeLessThan(3000)
    await expect(page).toHaveURL(/type=vendor/)
  })

  test('TRM-10-T03 the revocation plan is in order, has owners and downloads as Markdown', async ({
    page,
  }) => {
    await signInAs(page, 'analyst@demo.test')
    const vendor = await anyVendor(page)
    await page.goto(`/affected?type=vendor&q=${encodeURIComponent(vendor)}`)
    const steps = page.getByRole('list', { name: 'Steps, in order' }).getByRole('listitem')
    await expect(steps.first()).toContainText('Suspend access')
    await expect(steps.last()).toContainText('Check it worked')
    for (const step of await steps.all()) await expect(step).toContainText(/Owner\s*\S/)
    const saving = page.waitForEvent('download')
    await page.getByRole('button', { name: 'Download as Markdown' }).click()
    expect((await saving).suggestedFilename()).toMatch(/^revocation-plan-[a-z0-9-]+\.md$/)
  })

  test('TRM-06 a vendor nobody uses is "not affected", an unknown advisory is "cannot say"', async ({
    page,
  }) => {
    await signInAs(page, 'analyst@demo.test')
    await page.goto('/affected?type=vendor&q=No Such Vendor Anywhere')
    const answer = page.getByRole('region', { name: 'Answer' })
    await expect(answer).toContainText('Not affected')
    await page.goto('/affected?type=advisory&q=CVE-1999-0001')
    await expect(answer).toContainText('We cannot say')
    await expect(answer).not.toContainText('Not affected')
  })

  test('TRM-06 a bad package typed without saying what it is does not come back as "not affected"', async ({
    page,
  }) => {
    await signInAs(page, 'analyst@demo.test')
    const name = await aBadPackage(page)
    await page.goto('/affected')
    await page.getByLabel('Vendor, package, CVE or advisory id').fill(name)
    await page.getByRole('button', { name: 'Check', exact: true }).click()
    const answers = page.getByRole('region', { name: /^Answer as/ })
    await expect(answers).toHaveCount(2)
    await expect(answers.first()).toHaveAttribute('data-verdict', /^(affected|maybe)$/)
    await expect(page.getByText('Not affected', { exact: true })).toHaveCount(0)
    await expect(page.getByRole('table', { name: 'Exposed applications' })).toBeVisible()
  })

  test('TRM-06 a range is refused with a reason, not looked up', async ({ page }) => {
    await signInAs(page, 'analyst@demo.test')
    await page.goto('/affected')
    await page.getByLabel('Vendor, package, CVE or advisory id').fill('lodash@4.17.x')
    await page.getByRole('button', { name: 'Check', exact: true }).click()
    await expect(page.getByRole('alert')).toContainText('cannot be looked up')
    await expect(page.getByRole('region', { name: /^Answer/ })).toHaveCount(0)
  })

  test('TRM-06 a customer has neither page', async ({ page }) => {
    await signInAt(page, 'customer', 'customer@northwind.demo')
    await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
    for (const path of ['/affected', '/supply-chain']) {
      await page.goto(path)
      await expect(page.getByRole('heading', { name: /do not have access/i })).toBeVisible()
    }
  })

  test('the pages fit a phone, with long text too', async ({ page }) => {
    await page.setViewportSize({ width: 390, height: 844 })
    await signInAs(page, 'analyst@demo.test')
    const vendor = await anyVendor(page)
    for (const path of [
      '/supply-chain',
      '/supply-chain?tab=findings',
      `/affected?type=vendor&q=${encodeURIComponent(vendor)}`,
      `/affected?type=vendor&q=${'x'.repeat(200)}`,
      `/affected?q=${'x'.repeat(200)}`,
    ]) {
      await page.goto(path)
      await page.waitForLoadState('networkidle')
      expect(await overflow(page), path).toBeLessThanOrEqual(0)
    }
  })
})
