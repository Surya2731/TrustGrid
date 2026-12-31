import { defineConfig, devices } from '@playwright/test'

// Each slot has its own ports and its own throwaway database, so shards can run side by side:
//   E2E_SLOT=0 npx playwright test --shard=1/2 & E2E_SLOT=1 npx playwright test --shard=2/2
const slot = Number(process.env.E2E_SLOT ?? 0)
const apiPort = 8791 + slot
const webPort = 5180 + slot

export default defineConfig({
  testDir: './tests/e2e',
  outputDir: `test-results/slot-${slot}`,
  fullyParallel: false,
  workers: 1,
  reporter: [['list']],
  timeout: 30_000,
  use: { baseURL: `http://127.0.0.1:${webPort}`, trace: 'retain-on-failure' },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: [
    {
      command: 'bash tests/e2e/backend.sh',
      url: `http://127.0.0.1:${apiPort}/api/v1/health`,
      env: { E2E_API_PORT: String(apiPort) },
      reuseExistingServer: false,
      timeout: 60_000,
    },
    {
      command: `npx vite --host 127.0.0.1 --port ${webPort}`,
      url: `http://127.0.0.1:${webPort}`,
      env: { TRUSTGRID_API: `http://127.0.0.1:${apiPort}` },
      reuseExistingServer: false,
      timeout: 60_000,
    },
  ],
})
