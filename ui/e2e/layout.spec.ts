// SPDX-License-Identifier: Apache-2.0
// Layout at 1440 / 1280 / 1024 / 768 / 390 px, light and dark, with busy (`rich`) and fresh (`empty`) data:
// nothing overflows the page or its card, cards side by side line up (same top, same height), the page header's
// buttons stay on screen. LAYOUT_SHOTS=<dir> saves a screenshot of each case (before / after comparisons).
import { expect, test, type Page } from '@playwright/test';
import { mockApi, type Variant } from './mock-api';

const WIDTHS = [1440, 1280, 1024, 768, 390];
const PAGES = ['overview', 'settings', 'sites', 'logs']; // busy and fresh data
// the other pages share the same cards and grid: busy data only
const OTHER = [
  'apps',
  'ip-lists',
  'exclusions',
  'countries',
  'custom-rules',
  'rate-limits',
  'audit',
  'explain/aZkrsQx7',
];
const SHOTS = process.env.LAYOUT_SHOTS;

async function open(page: Page, hash: string, variant: Variant) {
  await mockApi(page, variant);
  await page.goto('/');
  await page.evaluate(() => sessionStorage.setItem('openwaf.token', 'layout-token-0000'));
  await page.goto(`/#/${hash}`);
  await page.reload(); // the session is read when the app starts
  await expect(page.getByRole('navigation', { name: 'Main' })).toBeVisible();
  await page.waitForLoadState('networkidle');
  await expect(page.getByText('Loading…')).toHaveCount(0);
  if (hash === 'overview' && variant !== 'empty') await page.locator('canvas').first().waitFor();
  await page.waitForTimeout(250); // the chart's resize
}

async function problems(page: Page): Promise<string[]> {
  return page.evaluate(() => {
    const out: string[] = [];
    const doc = document.documentElement;
    if (doc.scrollWidth > window.innerWidth + 1) out.push(`page scrolls sideways: ${doc.scrollWidth}px`);
    for (const card of document.querySelectorAll<HTMLElement>('.card, header')) {
      if (card.scrollWidth > card.clientWidth + 1) {
        const title = card.querySelector('h1, h2')?.textContent?.trim() ?? card.className;
        out.push(`"${title}" overflows its card by ${card.scrollWidth - card.clientWidth}px`);
      }
    }
    // (a wide table scrolls sideways inside its own box: its buttons may be off screen until scrolled)
    for (const button of document.querySelectorAll<HTMLElement>('main button:not(.table-scroll button)')) {
      const box = button.getBoundingClientRect();
      if (box.width && box.right > window.innerWidth + 1)
        out.push(`button "${button.textContent?.trim()}" off screen`);
    }
    // on a desktop a table fits its card (no button or column cut off at the right); below that a wide table
    // scrolls sideways inside its card
    if (window.innerWidth >= 1280) {
      for (const box of document.querySelectorAll<HTMLElement>('.table-scroll')) {
        if (box.scrollWidth > box.clientWidth + 1) {
          const card = box.closest<HTMLElement>('.card, section');
          const title =
            card?.querySelector('h2')?.textContent?.trim() ||
            card?.getAttribute('aria-label') ||
            `${box.querySelector('th')?.textContent?.trim() ?? 'table'}… table`;
          out.push(`table in "${title}" is wider than its card (${box.scrollWidth} > ${box.clientWidth})`);
        }
      }
    }
    // cards side by side in a grid: same top, same height
    for (const grid of document.querySelectorAll<HTMLElement>('.grid, .tiles')) {
      const rows = new Map<number, HTMLElement[]>();
      for (const child of grid.children as HTMLCollectionOf<HTMLElement>) {
        const top = Math.round(child.getBoundingClientRect().top);
        rows.set(top, [...(rows.get(top) ?? []), child]);
      }
      for (const items of rows.values()) {
        const heights = new Set(items.map((item) => Math.round(item.getBoundingClientRect().height)));
        if (heights.size > 1)
          out.push(`${grid.className}: cards in one row differ in height (${[...heights]})`);
      }
      // a single row fills the width (no empty column at the right)
      const last = grid.lastElementChild;
      if (rows.size === 1 && last) {
        const gap = grid.getBoundingClientRect().right - last.getBoundingClientRect().right;
        if (gap > 2) out.push(`${grid.className}: ${Math.round(gap)}px empty at the right of its row`);
      }
    }
    return out;
  });
}

for (const scheme of ['light', 'dark'] as const) {
  test.describe(scheme, () => {
    test.use({ colorScheme: scheme });
    for (const width of WIDTHS) {
      for (const name of PAGES) {
        for (const variant of ['rich', 'empty'] as Variant[]) {
          if (variant === 'empty' && !['overview', 'logs'].includes(name)) continue;
          test(`${name} ${variant} ${width}px`, async ({ page }) => {
            await page.setViewportSize({ width, height: 900 });
            await open(page, name, variant);
            if (SHOTS) {
              await page.screenshot({
                path: `${SHOTS}/${name}-${variant}-${width}-${scheme}.png`,
                fullPage: true,
              });
            }
            expect(await problems(page)).toEqual([]);
          });
        }
      }
      for (const hash of OTHER) {
        const name = hash.split('/')[0];
        test(`${name} rich ${width}px`, async ({ page }) => {
          await page.setViewportSize({ width, height: 900 });
          await open(page, hash, 'rich');
          if (SHOTS)
            await page.screenshot({ path: `${SHOTS}/${name}-rich-${width}-${scheme}.png`, fullPage: true });
          expect(await problems(page)).toEqual([]);
        });
      }
    }
  });
}
