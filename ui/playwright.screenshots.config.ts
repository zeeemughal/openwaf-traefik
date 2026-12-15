// SPDX-License-Identifier: Apache-2.0
// Screenshots for docs/img/ui/ (npm run screenshots): the built app with a mocked API and made-up data
// (documentation addresses 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 and example.com only).
import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: 'e2e',
  testMatch: 'screenshots.spec.ts',
  outputDir: 'test-results-screenshots',
  workers: 1,
  reporter: [['list']],
  use: {
    baseURL: 'http://127.0.0.1:4173',
    ...devices['Desktop Chrome'],
    viewport: { width: 1280, height: 860 },
    colorScheme: 'light',
  },
  webServer: {
    command: 'npm run build && npm run preview',
    url: 'http://127.0.0.1:4173',
    reuseExistingServer: false,
    timeout: 120_000,
  },
});
