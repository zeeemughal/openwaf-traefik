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
  ['apps', ['/api/apps']],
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

test('a request that never answers: Refresh gives up, shows the error and can be clicked again', async ({
  page,
}) => {
  await page.clock.install(); // the client's read timeout runs on the page's (fake) timers
  await mockApi(page, 'rich');
  await page.goto('/');
  await page.evaluate(() => sessionStorage.setItem('openwaf.token', 'refresh-token-0000'));
  await page.goto('/#/logs');
  await page.reload();
  await expect(page.getByTestId('updated')).toHaveText(/^updated /);

  let held = 0;
  await page.route('**/api/logs**', () => {
    held += 1; // never answered
  });
  await page.getByRole('button', { name: 'Refresh' }).click();
  await expect(page.getByRole('button', { name: 'Refreshing…' })).toBeDisabled();
  await expect.poll(() => held).toBe(1);
  await page.clock.runFor(31_000);
  await expect(page.getByRole('alert')).toContainText('no answer from the backend within 30 s');
  await expect(page.getByRole('button', { name: 'Refresh' })).toBeEnabled();
  await page.unroute('**/api/logs**'); // the backend answers again: a click recovers
  await page.getByRole('button', { name: 'Refresh' }).click();
  await expect(page.getByRole('alert')).toHaveCount(0);
});
