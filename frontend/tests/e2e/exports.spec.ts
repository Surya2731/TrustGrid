import { readFile } from 'node:fs/promises'
import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { signInAs } from './helpers'

const LISTS = [
  ['identities', '/identities', 'name,external_id,source,class,enabled'],
  ['findings', '/findings', 'name,external_id,source,class,enabled,level,score'],
  ['integrations', '/integrations', 'name,vendor,source,kind'],
  ['incidents', '/incidents', 'reference,title,status,severity'],
  ['alerts', '/alerts', 'rule_id,rule_name,severity,priority,status'],
  ['packages', '/supply-chain?tab=findings', 'project,owner,ecosystem,package,version'],
  ['infrastructure', '/exposure?tab=infrastructure', 'name,kind,vendor,product,version'],
  ['runs', '/response', 'reference,playbook_id,playbook_name'],
] as const

/** Presses a button and gives back the file that the browser saved. */
const saved = async (page: Page, button: string) => {
  const [download] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('button', { name: button }).click(),
  ])
  const bytes = await readFile(await download.path())
  return { name: download.suggestedFilename(), bytes }
}
/** Lines of the file. A cell may hold a line break, so only use it where none does. */
const lines = (bytes: Buffer) =>
  bytes
    .toString('utf8')
    .replace(/^\uFEFF/, '')
    .trimEnd()
    .split(/\r?\n/)

test('UI-11-T01 every list downloads with its columns', async ({ page }) => {
  test.setTimeout(60_000)
  await signInAs(page, 'analyst@demo.test')
  for (const [kind, path, columns] of LISTS) {
    await page.goto(path)
    const { name, bytes } = await saved(page, 'Export CSV')
    expect(name).toMatch(new RegExp(`^trustgrid-${kind}-\\d{4}-\\d{2}-\\d{2}\\.csv$`))
    expect(lines(bytes)[0]!.replaceAll('"', ''), kind).toContain(columns)
    await expect(page.getByText(`Saved as ${name}.`)).toBeVisible()
  }
})

test('UI-11-T01 the file holds the whole filtered list, not one page of everything', async ({
  page,
}) => {
  await signInAs(page, 'analyst@demo.test')
  await page.goto('/identities')
  const all = lines((await saved(page, 'Export CSV')).bytes).length - 1
  expect(all).toBeGreaterThan(25) // more than a page
  await page.getByLabel('Class').selectOption('machine')
  await expect(page).toHaveURL(/class=machine/)
  await expect(
    page.getByRole('table', { name: 'Identities' }).locator('tbody tr').first(),
  ).toContainText('machine')
  const machines = lines((await saved(page, 'Export CSV')).bytes).slice(1)
  expect(machines.length).toBeGreaterThan(0)
  expect(machines.length).toBeLessThan(all)
  expect(machines.every((line) => line.includes('machine'))).toBe(true)
})

test('UI-11-T01 a viewer is not offered the file', async ({ page }) => {
  await signInAs(page, 'viewer@demo.test')
  await page.goto('/identities')
  await expect(page.getByRole('table', { name: 'Identities' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Export CSV' })).toHaveCount(0)
})

test('UI-11-T02 the report of an incident downloads as PDF and as Markdown', async ({ page }) => {
  await signInAs(page, 'analyst@demo.test')
  await page.goto('/incidents?status=all')
  const first = page.getByRole('table', { name: 'Incidents' }).getByRole('row').nth(1)
  await first.getByRole('link').first().click()
  await expect(page.getByRole('region', { name: 'Report' })).toBeVisible()
  const pdf = await saved(page, 'Report as PDF')
  expect(pdf.name).toMatch(/^incident-[\w-]+\.pdf$/)
  expect(pdf.bytes.subarray(0, 5).toString()).toBe('%PDF-')
  const text = await saved(page, 'Report as Markdown')
  expect(text.name).toBe(pdf.name.replace(/pdf$/, 'md'))
  expect(text.bytes.toString('utf8')).toMatch(/^# /)
})
