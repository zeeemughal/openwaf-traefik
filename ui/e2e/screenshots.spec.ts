// SPDX-License-Identifier: Apache-2.0
// Screenshots of every page for docs/img/ui/ (npm run screenshots), with the mocked API (e2e/mock-api.ts).
import { test, type Page } from '@playwright/test';
import { mockApi } from './mock-api';

const OUT = '../docs/img/ui';

async function shot(page: Page, name: string) {
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(300);
  await page.screenshot({ path: `${OUT}/${name}.png`, fullPage: false });
}

test('screenshots', async ({ page }) => {
  await mockApi(page);
  await page.goto('/');
  await shot(page, 'login');
  await page.evaluate(() => sessionStorage.setItem('openwaf.token', 'screenshot-token-0000'));
  await page.reload();
  const pages: [string, string][] = [
    ['overview', '#/overview'],
    ['sites', '#/sites'],
    ['logs', '#/logs'],
    ['explain', '#/explain/aZkrsQx7'],
    ['ip-lists', '#/ip-lists'],
    ['exclusions', '#/exclusions'],
    ['countries', '#/countries'],
    ['custom-rules', '#/custom-rules'],
    ['rate-limits', '#/rate-limits'],
    ['settings', '#/settings'],
    ['audit', '#/audit'],
  ];
  for (const [name, hash] of pages) {
    await page.goto(`/${hash}`);
    if (name === 'overview') await page.locator('canvas').first().waitFor();
    if (name === 'sites') {
      // the discovered hosts first (one row per host), with the routers of a partly inspected host open
      await page
        .getByRole('row', { name: /legacy\.example\.com/ })
        .getByRole('button', { name: '2 routers' })
        .click();
      await page
        .getByRole('heading', { name: 'Discovered from Traefik' })
        .evaluate((heading) => heading.scrollIntoView({ block: 'start' }));
    }
    await shot(page, name);
  }
  await page.goto('/#/ip-lists');
  await page.getByLabel('IP or CIDR').fill('198.51.100.140');
  await page.getByRole('button', { name: 'Preview change' }).click();
  await page.getByRole('dialog').getByText('+- 198.51.100.140').waitFor();
  await shot(page, 'change-preview');
});
