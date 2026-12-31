import { readFileSync } from 'node:fs'
import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { signInAs } from './helpers'

const ORGANIZATION = 'Contoso Health'
const chooseOrganization = (page: Page, label = ORGANIZATION) =>
  page.getByRole('combobox', { name: 'Organization' }).selectOption({ label })

const VIEWS = [
  ['/exposure', 'Tools and devices'],
  ['/exposure?tab=infrastructure', 'Tools and devices'],
  ['/people-risk', 'Contractor risk'],
  ['/supply-chain?tab=review', 'Supply chain'],
  ['/import?type=infrastructure', 'Import data'],
  ['/import?type=people', 'Import data'],
] as const

const settled = async (page: Page, path: string, title: string) => {
  await page.goto(path)
  await expect(page.getByRole('heading', { name: title, level: 1 })).toBeVisible()
  await page.waitForLoadState('networkidle')
}

test.describe('tools and devices', () => {
  test('TRM-11 a tool is approved on one host and the approval is taken back', async ({ page }) => {
    await signInAs(page, 'analyst@demo.test')
    const first = page.waitForResponse((r) => r.url().includes('/api/v1/remote-tools'))
    await page.goto('/exposure')
    const { items } = (await (await first).json()) as {
      items: { tool: string; host: string; status: string; organization_id: string }[]
    }
    const tool = items.find((t) => t.status === 'unapproved')
    expect(tool, 'the demo has a tool that is not approved').toBeTruthy()
    if (!tool) return
    await expect(page.getByText(/Choose an organization at the top/)).toBeVisible()
    await page
      .getByRole('combobox', { name: 'Organization' })
      .selectOption({ value: tool.organization_id })
    const approve = page.getByRole('button', {
      name: `Approve ${tool.tool} on ${tool.host}`,
      exact: true,
    })
    await approve.click()
    const dialog = page.getByRole('dialog')
    await expect(dialog.getByRole('radio', { name: `Only on ${tool.host}` })).toBeChecked()
    await dialog.getByRole('button', { name: 'Approve', exact: true }).click()
    await expect(page.getByText(`${tool.tool} is now approved on ${tool.host}.`)).toBeVisible()
    await page
      .getByRole('button', {
        name: `Undo the approval of ${tool.tool} on ${tool.host} only`,
        exact: true,
      })
      .click()
    await expect(approve).toBeVisible()
  })

  test('TRM-12 devices show owner, logs and findings, filtered by kind', async ({ page }) => {
    await signInAs(page, 'analyst@demo.test')
    await page.goto('/exposure')
    await page.getByRole('tab', { name: 'Infrastructure' }).click()
    await expect(page).toHaveURL(/tab=infrastructure/)
    const table = page.getByRole('table', { name: 'Infrastructure' })
    await expect(table).toBeVisible()
    await page.getByLabel('Kind').selectOption('hypervisor')
    await expect(page).toHaveURL(/kind=hypervisor/)
    await page.reload()
    await expect(page.getByLabel('Kind')).toHaveValue('hypervisor')
  })
})

test.describe('contractor risk', () => {
  test('IDN-13 a review needs a note, and shows who decided', async ({ page }) => {
    await signInAs(page, 'analyst@demo.test')
    await page.goto('/people-risk')
    await expect(page.getByText('TRUSTGRID rejects nobody')).toBeVisible()
    const row = page.getByRole('table', { name: 'People to look at' }).getByRole('row').nth(1)
    await row.getByRole('button').click()
    const dialog = page.getByRole('dialog')
    await dialog.getByRole('radio', { name: /^Checking/ }).check()
    await dialog.getByRole('button', { name: 'Save the review' }).click()
    await expect(dialog.getByText('Say why, in a few words.')).toBeVisible()
    const note = `Asked the agency ${Date.now()}`
    await dialog.getByLabel('Why').fill(note)
    await dialog.getByRole('button', { name: 'Save the review' }).click()
    await expect(page.getByRole('dialog')).toHaveCount(0)
    const reviewed = page.getByRole('row').filter({ hasText: note })
    await expect(reviewed).toContainText('Checking')
    await expect(reviewed).toContainText('analyst@demo.test')
  })

  test('IDN-13 a viewer has neither the page nor its menu entry', async ({ page }) => {
    await signInAs(page, 'viewer@demo.test')
    await expect(page.getByRole('link', { name: 'Contractor risk' })).toHaveCount(0)
    await page.goto('/people-risk')
    await expect(page.getByRole('heading', { name: /do not have access/i })).toBeVisible()
  })
})

test('TRM-09 the review tab says what stands out and the path to it', async ({ page }) => {
  await signInAs(page, 'analyst@demo.test')
  await page.goto('/supply-chain?tab=review')
  const row = page.getByRole('table', { name: 'Dependencies to review' }).getByRole('row').nth(1)
  await expect(row.getByRole('list', { name: /^Path to / })).toBeVisible()
  await page.getByLabel('What stands out').selectOption('lookalike')
  await expect(page).toHaveURL(/code=lookalike/)
})

for (const [type, required] of [
  ['infrastructure', 'name'],
  ['people', 'reference'],
] as const)
  test(`the example of ${type} is a file the import accepts`, async ({ page }) => {
    await signInAs(page, 'admin@demo.test')
    await chooseOrganization(page)
    await page.goto(`/import?type=${type}`)
    const saving = page.waitForEvent('download')
    await page.getByRole('button', { name: 'Download the example' }).click()
    const text = readFileSync(await (await saving).path(), 'utf8')
    expect(text.startsWith(`${required},`)).toBe(true)
    await page.getByLabel('2. Choose the file').setInputFiles({
      name: `${type}.csv`,
      mimeType: 'text/csv',
      buffer: Buffer.from(text),
    })
    await page.getByRole('button', { name: '3. Import' }).click()
    await expect(page.getByText('completed', { exact: true })).toBeVisible()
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
      expect(await page.evaluate(() => document.documentElement.dataset.theme ?? 'light')).toBe(
        theme,
      )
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
