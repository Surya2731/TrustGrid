import { expect } from '@playwright/test'
import type { Page } from '@playwright/test'

export const PASSWORD = 'Demo-Passw0rd!2026'

export async function signIn(page: Page, email: string, password = PASSWORD) {
  await page.goto('/')
  await page.getByLabel('Email').fill(email)
  await page.getByLabel('Password').fill(password)
  await page.getByRole('button', { name: 'Sign in' }).click()
}

export async function signInAs(page: Page, email: string) {
  await signIn(page, email)
  await expect(page.getByRole('heading', { name: 'Overview' })).toBeVisible()
}

export async function signInAt(page: Page, portal: string, email: string) {
  await page.goto(`/login/${portal}`)
  await page.getByLabel('Email').fill(email)
  await page.getByLabel('Password').fill(PASSWORD)
  await page.getByRole('button', { name: 'Sign in' }).click()
}
