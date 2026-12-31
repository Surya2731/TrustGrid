import { readFileSync } from 'node:fs'
import { expect, test } from '@playwright/test'
import type { Page } from '@playwright/test'
import { signInAs } from './helpers'

// The unit tests run axe on every page too, but without a browser nothing has a colour. Here every
// page is looked at in both themes, with the demo's data on it.
const axe = readFileSync('node_modules/axe-core/axe.min.js', 'utf8')
const pages = [
  '/',
  ...[...readFileSync('src/App.tsx', 'utf8').matchAll(/<Route\s+path="([a-z-]+)"/g)].map(
    (route) => `/${route[1]}`,
  ),
]

async function violations(page: Page, path: string) {
  await page.goto(path)
  await page.waitForLoadState('networkidle')
  await page.evaluate(axe)
  return page.evaluate(async () => {
    const found = window as unknown as {
      axe: { run: () => Promise<{ violations: { id: string; nodes: { html: string }[] }[] }> }
    }
    return (await found.axe.run()).violations.flatMap((v) =>
      v.nodes.slice(0, 3).map((node) => `${v.id}: ${node.html.slice(0, 200)}`),
    )
  })
}

for (const theme of ['light', 'dark'] as const)
  test(`UI-13-T01 every page can be read and used, ${theme}`, async ({ page }) => {
    test.setTimeout(240_000) // one sign-in, every page of the app
    expect(pages.length).toBeGreaterThan(26)
    const problems: Record<string, string[]> = {}
    const look = async (path: string) => {
      const found = await violations(page, path)
      // Light is the page without a theme set on it.
      const set = await page.locator('html').getAttribute('data-theme')
      expect(set === 'dark' ? 'dark' : 'light', path).toBe(theme)
      if (found.length > 0) problems[path] = found
    }
    await signInAs(page, 'admin@demo.test')
    if (theme === 'dark') await page.getByRole('button', { name: 'Switch to dark theme' }).click()
    for (const path of pages) await look(path)
    // The theme stays after signing out, so the sign-in page is seen in it as well.
    await page.context().clearCookies()
    await look('/login/admin')
    expect(problems).toEqual({})
  })
