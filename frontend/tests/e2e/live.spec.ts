import { readFileSync } from 'node:fs'
import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { signInAs } from './helpers'

// The test server has live actions off, as every new installation does. What the page looks like
// with one connected is checked with answers made up here: nothing ever leaves this machine.

const violations = async (page: Page) => {
  await page.evaluate(readFileSync('node_modules/axe-core/axe.min.js', 'utf8'))
  return page.evaluate(async () => {
    const { axe } = window as unknown as {
      axe: { run: () => Promise<{ violations: { id: string; nodes: { html: string }[] }[] }> }
    }
    return (await axe.run()).violations.map((v) => `${v.id}: ${v.nodes[0]?.html}`)
  })
}

test('RSP-10-T01 live actions are off, and the page says how to enable them', async ({ page }) => {
  await signInAs(page, 'admin@demo.test')
  await page.goto('/live-connections')
  const note = page.getByRole('note')
  await expect(note).toContainText('Live actions are off')
  await expect(note).toContainText(/enable/i)
  await expect(page.getByRole('button', { name: 'Connect a system' })).toHaveCount(0)
  await page.goto('/response')
  await expect(page.getByRole('note')).toContainText('simulated systems only')
})

for (const theme of ['light', 'dark'] as const)
  test(`RSP-10 switching one on says that real accounts will be changed, ${theme}`, async ({
    page,
  }) => {
    const sent: unknown[] = []
    const connection = {
      id: '00000000-0000-4000-8000-000000000701',
      organization_id: 'made-up',
      kind: 'entra',
      name: 'Made-up tenant',
      enabled: false,
      settings: { tenant: 'tenant-1', client_id: 'client-1' },
      checked_at: null as string | null,
      problem: 'The secret has expired' as string | null,
      created_by: 'admin@demo.test',
      created_at: '2026-11-10T12:00:00Z',
    }
    await page.route('**/api/v1/live-connections**', async (route) => {
      if (route.request().method() === 'PATCH') {
        sent.push(route.request().postDataJSON())
        connection.enabled = true
        return route.fulfill({ json: connection })
      }
      if (route.request().url().endsWith('/check')) {
        Object.assign(connection, { checked_at: '2026-11-10T12:05:00Z', problem: null })
        return route.fulfill({ json: connection })
      }
      return route.fulfill({ json: { items: [connection], allowed: true, how_to_enable: null } })
    })
    await signInAs(page, 'admin@demo.test')
    if (theme === 'dark') await page.getByRole('button', { name: 'Switch to dark theme' }).click()
    await page.goto('/live-connections')
    await expect(page.getByRole('region', { name: 'Made-up tenant' })).toContainText('switched off')
    expect(await violations(page)).toEqual([])
    const on = page.getByRole('button', { name: 'Switch on Made-up tenant…' })
    await expect(on).toBeDisabled()
    await page.getByRole('button', { name: 'Check Made-up tenant' }).click()
    await on.click()
    const dialog = page.getByRole('dialog')
    await expect(dialog).toContainText('Real accounts will be changed')
    expect(await violations(page)).toEqual([])
    expect(sent).toEqual([])
    await dialog.getByRole('button', { name: 'Switch on for real accounts' }).click()
    await expect(page.getByRole('region', { name: 'Made-up tenant' })).toContainText(
      'on: changes real accounts',
    )
    expect(sent).toEqual([{ enabled: true }])
    expect(await violations(page)).toEqual([])
    await page.goto('/response')
    await expect(page.getByRole('note').first()).toContainText('change real accounts')
    expect(await violations(page)).toEqual([])
  })

test('RSP-10 a viewer may look and change nothing', async ({ page }) => {
  await signInAs(page, 'viewer@demo.test')
  await page.goto('/live-connections')
  await expect(page.getByRole('heading', { name: 'Live connections', level: 1 })).toBeVisible()
  await expect(page.getByRole('note')).toContainText('Live actions are off')
  await expect(page.getByRole('main').getByRole('button')).toHaveCount(0)
})
