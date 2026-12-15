// SPDX-License-Identifier: Apache-2.0
// Browser e2e against the real stack (tests/e2e/ui-test.sh starts it): Traefik + plugin + engine + backend + UI.
import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: 'e2e',
  testMatch: 'ui.spec.ts', // the real stack; screenshots and layout have their own configs (mocked API)
  timeout: 90_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  forbidOnly: Boolean(process.env.CI),
  reporter: [['list']],
  use: {
    baseURL: process.env.OPENWAF_UI_URL ?? 'http://127.0.0.1:8090',
    ignoreHTTPSErrors: true, // public mode in ui-test.sh: Traefik's default certificate on https://ui.localhost:8443
    trace: 'retain-on-failure',
    screenshot: 'only-on-failure',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
