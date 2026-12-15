// SPDX-License-Identifier: Apache-2.0
// Layout checks (npm run layout): the built app with the mocked API at phone to desktop widths, light and dark.
// LAYOUT_SHOTS=<dir> also saves a full-page screenshot of each case.
import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: 'e2e',
  testMatch: ['layout.spec.ts', 'refresh.spec.ts'],
  outputDir: 'test-results-layout', // its own: runs in parallel do not delete each other's traces
  workers: 2,
  reporter: [['list']],
  use: { baseURL: 'http://127.0.0.1:4174', trace: 'retain-on-failure', ...devices['Desktop Chrome'] },
  webServer: {
    command: 'npm run build && npx vite preview --port 4174 --strictPort',
    url: 'http://127.0.0.1:4174',
    reuseExistingServer: false,
    timeout: 120_000,
  },
});
