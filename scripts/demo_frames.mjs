// The pictures of the demo GIF. Started by make_demo_gif.py, which starts TRUSTGRID on a throwaway
// database first:
//   node scripts/demo_frames.mjs <address of the web app> <empty folder for the pictures>
import { writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { join } from 'node:path'

const { chromium } = createRequire(new URL('../frontend/package.json', import.meta.url))(
  '@playwright/test',
)
const [site, folder] = process.argv.slice(2)
const PASSWORD = 'Demo-Passw0rd!2026' // published in README.md
const SLOW = { timeout: 90_000 }

const browser = await chromium.launch()
const windows = []
/** A browser window of its own, with this person signed in. */
async function signedIn(email) {
  const page = await browser.newPage({
    viewport: { width: 1000, height: 640 }, // narrow enough that the menu folds away
    colorScheme: 'light',
    reducedMotion: 'reduce',
    timezoneId: 'UTC',
    acceptDownloads: true,
  })
  windows.push(page)
  page.setDefaultTimeout(30_000)
  await page.goto(`${site}/login/admin`)
  await page.getByLabel('Email').fill(email)
  await page.getByLabel('Password').fill(PASSWORD)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await page.locator('#org-switch').waitFor()
  return page
}

const frames = []
/** Keep what is on the page now, for so many seconds of the GIF. */
async function shot(page, seconds, caption) {
  await page.waitForLoadState('networkidle')
  const wrong = page.getByText(/something went wrong|could not be loaded|try again/i)
  if (await wrong.first().isVisible()) throw new Error(`An error is on the page: ${caption}`)
  const file = `${String(frames.length + 1).padStart(2, '0')}.png`
  await page.screenshot({ path: join(folder, file), animations: 'disabled', caret: 'hide' })
  frames.push({ file, seconds, caption })
}
/** Scroll so that this is near the top, below the bar that stays in place. */
const show = (what, room = 80) =>
  what.evaluate((element, room) => {
    element.style.scrollMarginTop = `${room}px`
    element.scrollIntoView({ block: 'start', behavior: 'instant' })
  }, room)

try {
  const page = await signedIn('analyst@demo.test')

  // The guided demo.
  await page.goto(`${site}/demo`)
  await page.getByLabel('Scenario').selectOption('SC-01')
  await shot(page, 2, 'The guided demo replays an attack: a stolen integration token')
  await page.getByRole('button', { name: 'Start', exact: true }).click()
  const walkthrough = page.getByRole('region', { name: /^Walkthrough/ })
  await walkthrough.waitFor(SLOW)
  await page.getByRole('button', { name: 'Pause' }).click()
  // Room to scroll, so that the walkthrough can stand at the top from its first step.
  await page.evaluate(() => (document.body.style.paddingBottom = '640px'))
  await show(walkthrough, 16)
  await shot(page, 1.5, 'Alerts appear as their minute comes')
  const next = page.getByRole('button', { name: 'Next step' })
  while (await next.isVisible()) {
    await next.click()
    if (await next.isVisible()) await shot(page, 1.3, 'Alerts appear as their minute comes')
  }
  const link = page.getByRole('link', { name: /^Open incident 1 of/ })
  await link.waitFor()
  await shot(page, 3, 'TRUSTGRID joins the alerts into one incident')

  // The incident.
  await page.evaluate(() => {
    document.body.style.paddingBottom = ''
    window.scrollTo(0, 0)
  })
  await link.click()
  await page.waitForURL(/incident=/)
  const incidentPage = page.url()
  const incident = page.getByRole('dialog')
  await incident.getByRole('tab', { name: 'Summary' }).waitFor()
  await incident.getByLabel('Assigned to').waitFor()
  await shot(page, 2.5, 'The incident: how severe, where it was seen, what to do')
  await show(incident.getByRole('tab', { name: 'Summary' }), 20)
  await shot(page, 3.5, 'The summary, with the time until data left')

  // The response, on the simulated systems.
  await incident.getByRole('link', { name: 'Respond' }).click()
  const ask = page.getByRole('dialog', { name: 'Respond to an incident' })
  const playbooks = ask.getByLabel('Playbook')
  const wanted = playbooks.locator('option', { hasText: 'Cut off a compromised integration' })
  await wanted.waitFor({ state: 'attached' })
  await playbooks.selectOption(await wanted.getAttribute('value'))
  await ask.getByRole('radio', { name: /^Full run/ }).check()
  await shot(page, 2.2, 'A playbook cuts the integration off, on simulated systems')
  await ask.getByRole('button', { name: 'Ask for the full run' }).click()
  const run = page.getByRole('dialog', { name: /^RUN-/ })
  await run.getByText('waiting for approval', { exact: true }).waitFor()
  await shot(page, 2.5, 'An analyst asks for it. Nothing happens until somebody approves')
  await page.waitForURL(/run=/)

  // An analyst may ask. Somebody else approves.
  const admin = await signedIn('admin@demo.test')
  await admin.locator('#org-switch').selectOption({ label: 'Guided demo' })
  await admin.goto(page.url())
  const same = admin.getByRole('dialog', { name: /^RUN-/ })
  await same.getByRole('button', { name: 'Approve', exact: true }).click()
  const confirm = same.getByRole('region', { name: /^Approve RUN-/ })
  await confirm.getByRole('list', { name: 'What it will act on' }).waitFor()
  await confirm.scrollIntoViewIfNeeded()
  await shot(admin, 3, 'An administrator sees what it will act on, and approves')
  await confirm.getByRole('button', { name: 'Approve and start' }).click()
  await same.getByText('done', { exact: true }).waitFor(SLOW)
  await shot(admin, 3, 'Done on the simulated systems, and it can be undone')

  // The report, as the browser saves it. After the run, so that the report tells about it.
  await page.goto(incidentPage)
  const saving = page.waitForEvent('download')
  await incident.getByRole('button', { name: 'Report as PDF' }).click()
  await (await saving).saveAs(join(folder, 'report.pdf'))
  frames.push({
    file: 'report.pdf',
    seconds: 3,
    caption: 'The incident report, as PDF or Markdown',
  })

  await page.goto(`${site}/coverage`)
  await page.getByRole('list', { name: 'Problems' }).waitFor()
  await shot(page, 3, 'From each problem of the threat report to its tests')
  writeFileSync(join(folder, 'frames.json'), JSON.stringify(frames, null, 2))
} catch (error) {
  for (const [i, page] of windows.entries())
    await page.screenshot({ path: join(folder, `failed-${i}.png`) })
  throw error
} finally {
  await browser.close()
}
