// SPDX-License-Identifier: Apache-2.0
// Refresh on every page that has one (mocked API, answers slowed down): the button is disabled and says
// "Refreshing…" while loading, every endpoint of the page is asked again, then the time of the update changes.
// The real-stack test (ui.spec.ts) checks that a new event shows up.
import { expect, test } from '@playwright/test';
import { mockApi } from './mock-api';

const PAGES: [string, string[]][] = [
  ['overview', ['/api/status', '/api/stats']],
  ['logs', ['/api/logs']],
  ['sites', ['/api/sites']],
  ['audit', ['/api/audit']],
];

for (const [name, endpoints] of PAGES) {
  test(`Refresh on ${name}: loading state, every endpoint again, the update time`, async ({ page }) => {
    await mockApi(page, 'rich');
    const asked: string[] = [];
    await page.route('**/api/**', async (route) => {
      asked.push(new URL(route.request().url()).pathname);
      await new Promise((resolve) => setTimeout(resolve, 400));
      await route.fallback();
    }); // registered last: runs first, then the mock answers
    await page.goto('/');
    await page.evaluate(() => sessionStorage.setItem('openwaf.token', 'refresh-token-0000'));
    await page.goto(`/#/${name}`);
    await page.reload();
    const updated = page.getByTestId('updated');
    await expect(updated).toHaveText(/^updated \d\d:\d\d:\d\d$/);
    const stamp = await updated.textContent();
    await page.waitForTimeout(1_100); // the next time differs by at least a second
    asked.length = 0;

    await page.getByRole('button', { name: 'Refresh' }).click();
    await expect(page.getByRole('button', { name: 'Refreshing…' })).toBeDisabled();
    await expect(page.getByRole('button', { name: 'Refresh' })).toBeEnabled();
    expect([...new Set(asked)]).toEqual(expect.arrayContaining(endpoints));
    await expect(updated).not.toHaveText(stamp ?? '');
  });
}
