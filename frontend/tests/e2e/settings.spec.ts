import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { signInAt } from './helpers'

async function enter(page: Page, email: string, tab = '') {
  await signInAt(page, 'admin', email)
  await expect(page.getByRole('heading', { name: /^(Overview|Platform console)$/ })).toBeVisible()
  await page.goto(`/settings${tab && `?tab=${tab}`}`)
  await expect(page.getByRole('heading', { name: 'Settings', level: 1 })).toBeVisible()
}
const ADMIN = 'admin@demo.test'

// Settings and rules are the same for everybody, so what is changed here is put back, and it is
// something that no other test looks at.
test.describe('settings', () => {
  test('UI-12-T01 a rule that is switched off stays off', async ({ page }) => {
    await enter(page, ADMIN, 'rules')
    const name = 'Administrator ran a program from a downloaded disk image'
    const toggle = page.getByRole('switch', { name })
    await expect(toggle).toBeChecked()
    await toggle.click()
    await page.getByRole('dialog').getByRole('button', { name: 'Switch it off' }).click()
    await expect(toggle).not.toBeChecked()
    await page.reload()
    await expect(toggle).not.toBeChecked()
    await page.getByRole('button', { name: `As delivered: ${name}` }).click()
    await expect(toggle).toBeChecked()
  })

  test('UI-12-T02 a negative number of days is refused at its field', async ({ page }) => {
    await enter(page, ADMIN)
    const field = page.getByLabel('Stale account', { exact: true })
    const before = await field.inputValue()
    await field.fill('-5')
    await page.getByRole('button', { name: 'Save changes' }).click()
    await expect(page.getByText(/^Must be between 1 and /)).toBeVisible()
    await expect(field).toBeFocused()
    // The server says no as well, to somebody who does not use this page.
    const status = await page.evaluate(async () => {
      const refreshed = await fetch('/api/v1/auth/refresh', { method: 'POST' })
      const { access_token } = (await refreshed.json()) as { access_token: string }
      const headers = {
        Authorization: `Bearer ${access_token}`,
        'Content-Type': 'application/json',
      }
      const { version } = (await (await fetch('/api/v1/settings', { headers })).json()) as {
        version: string
      }
      const answer = await fetch('/api/v1/settings', {
        method: 'PUT',
        headers,
        body: JSON.stringify({ version, values: { stale_days: -5 } }),
      })
      return { status: answer.status, text: await answer.text() }
    })
    expect(status.status).toBe(422)
    expect(status.text).toContain('stale_days') // refused for its value, not for its shape
    page.on('dialog', (dialog) => void dialog.accept()) // the browser's own "leave this page?"
    await page.reload()
    await expect(field).toHaveValue(before)
  })

  test('UI-12-T03 an analyst sees no controls of an administrator', async ({ page }) => {
    const asked: string[] = []
    page.on('request', (request) => asked.push(new URL(request.url()).pathname))
    await enter(page, 'analyst@demo.test')
    await expect(page.getByText(/^Only an administrator can see and change/)).toBeVisible()
    await expect(page.getByRole('list', { name: 'Rules' })).toBeVisible()
    await expect(page.getByRole('switch')).toHaveCount(0)
    await expect(page.getByRole('tab', { name: 'Thresholds and names' })).toHaveCount(0)
    expect(asked).toContain('/api/v1/rules')
    expect(asked).not.toContain('/api/v1/settings')
  })

  test('a value is saved, is there after a reload, and goes back to the default', async ({
    page,
  }) => {
    await enter(page, ADMIN)
    const label = 'Most automatic actions'
    const field = page.getByLabel(label, { exact: true })
    const before = await field.inputValue()
    await field.fill('77')
    await page.getByRole('button', { name: 'Save changes' }).click()
    await expect(page.getByText(/^Saved\. In force now/)).toBeVisible()
    await page.reload()
    await expect(field).toHaveValue('77')
    await expect(page.getByText(`Changed by ${ADMIN}`)).toBeVisible()
    await page.getByRole('button', { name: `Back to the default: ${label}` }).click()
    await expect(field).toHaveValue(before)
    await page.getByRole('button', { name: 'Save changes' }).click()
    await expect(page.getByText(/^Saved\. In force now/)).toBeVisible()
    await expect(page.getByText(`Changed by ${ADMIN}`)).toHaveCount(0)
  })

  test('asks before unsaved changes are left behind', async ({ page }) => {
    await enter(page, ADMIN)
    const field = page.getByLabel('Stale account', { exact: true })
    await field.fill('33')
    const link = page.getByRole('link', { name: 'Detection', exact: true })
    await link.click()
    await page.getByRole('dialog').getByRole('button', { name: 'Stay' }).click()
    await expect(field).toHaveValue('33')
    await link.click()
    await page.getByRole('dialog').getByRole('button', { name: 'Leave without saving' }).click()
    await expect(page.getByRole('heading', { name: 'Detection', level: 1 })).toBeVisible()
  })

  test('the three tabs fit a phone', async ({ page }) => {
    await page.setViewportSize({ width: 375, height: 812 })
    await enter(page, ADMIN)
    const overflow = () =>
      page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      )
    await expect(page.getByLabel('Stale account', { exact: true })).toBeVisible()
    expect(await overflow(), 'values').toBeLessThanOrEqual(0)
    await page.getByRole('tab', { name: 'Rules' }).click()
    await expect(page.getByRole('list', { name: 'Rules' })).toBeVisible()
    expect(await overflow(), 'rules').toBeLessThanOrEqual(0)
    await page.getByRole('tab', { name: 'Allow lists' }).click()
    await expect(page.getByRole('region', { name: 'Trusted domains' })).toBeVisible()
    expect(await overflow(), 'lists').toBeLessThanOrEqual(0)
  })
})
