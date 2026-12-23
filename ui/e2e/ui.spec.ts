// SPDX-License-Identifier: Apache-2.0
// The UI against the real stack: sign in, every page, IP block add/remove, apply, an attack in Logs + Explain +
// exclusion, headers, no CSP violations (guard.ts checks every test).
import type { Page } from '@playwright/test';
import { expect, test } from './guard';

const TOKEN = process.env.OPENWAF_E2E_TOKEN ?? '';
const WAF = process.env.OPENWAF_WAF_URL ?? 'http://127.0.0.1:8000';
const XSS_UA = `<img src=x onerror="window.__xss='ua'"><script>window.__xss='script'</script>`;
const PAGES = [
  ['Overview', 'Overview'],
  ['Sites', 'Sites'],
  ['Apps', 'Apps'],
  ['Logs', 'Logs'],
  ['IP lists', 'IP lists'],
  ['Exclusions', 'Exclusions'],
  ['Countries & networks', 'Countries & networks'],
  ['Custom rules', 'Custom rules'],
  ['Rate limits', 'Rate limits'],
  ['Settings', 'Settings'],
  ['Audit log', 'Audit log'],
] as const;

test.describe.configure({ mode: 'serial' });

async function signIn(page: Page, token = TOKEN) {
  await page.goto('/');
  await page.getByLabel('API token').fill(token);
  await page.getByRole('button', { name: 'Sign in' }).click();
}

async function nav(page: Page, name: string) {
  await page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name, exact: true }).click();
  await expect(page.getByRole('heading', { level: 1, name, exact: true })).toBeVisible();
}

async function confirmChange(page: Page, button: string, expectInDiff?: string) {
  const dialog = page.getByRole('dialog');
  await expect(dialog).toBeVisible();
  if (expectInDiff) await expect(dialog.getByLabel('Changes to openwaf.yml')).toContainText(expectInDiff);
  await dialog.getByRole('button', { name: button, exact: true }).click();
  await expect(dialog).toBeHidden({ timeout: 45_000 });
}

test('security headers on the app, assets and the API', async ({ request }) => {
  const index = await request.get('/');
  const csp = index.headers()['content-security-policy'] ?? '';
  expect(csp).toContain("default-src 'self'");
  expect(csp).toContain("script-src 'self';");
  expect(csp).toContain("object-src 'none'");
  expect(csp).toContain("frame-ancestors 'none'");
  expect(csp).not.toContain('unsafe-inline');
  const asset = (await index.text()).match(/\/assets\/[^"]+\.js/)?.[0] ?? '';
  const answers = [
    index,
    await request.get(asset),
    await request.get('/api/status'),
    await request.get('/api/status', { headers: { Authorization: `Bearer ${TOKEN}` } }),
  ];
  expect(answers.map((a) => a.status())).toEqual([200, 200, 401, 200]);
  for (const answer of answers) {
    const h = answer.headers();
    expect(h['content-security-policy']).toBe(csp);
    expect(h['x-frame-options']).toBe('DENY');
    expect(h['x-content-type-options']).toBe('nosniff');
    expect(h['referrer-policy']).toBe('no-referrer');
  }
  expect(answers[2]?.headers()['cache-control']).toBe('no-store');
  expect(answers[3]?.headers()['cache-control']).toBe('no-store');
  expect(answers[1]?.headers()['cache-control']).toContain('immutable');
});

test('sign in: a wrong token is refused, the right one is kept for this tab only', async ({ page }) => {
  await signIn(page, 'wrong-token-0123456789');
  await expect(page.getByRole('alert')).toContainText('wrong or expired token');
  await signIn(page);
  await expect(page.getByRole('heading', { level: 1, name: 'Overview' })).toBeVisible();
  expect(await page.evaluate(() => localStorage.length)).toBe(0);
  expect(await page.evaluate(() => document.cookie)).toBe('');
  await page.getByRole('button', { name: 'Sign out' }).click();
  await expect(page.getByLabel('API token')).toBeVisible();
  expect(await page.evaluate(() => sessionStorage.length)).toBe(0);
});

test('every page opens without errors', async ({ page }) => {
  await signIn(page);
  for (const [link] of PAGES) {
    await nav(page, link);
    await page.waitForLoadState('networkidle'); // the page's API calls have answered
    await expect(page.getByText('Loading…')).toHaveCount(0);
    await expect(page.getByRole('alert')).toHaveCount(0);
    await expect(page.locator('.card').first()).toBeVisible();
  }
  // sites discovered from Traefik: one row per host, its routers on demand with the per-app label settings the
  // entrypoint WAF ignores and why
  await nav(page, 'Sites');
  const labelsRow = page
    .getByRole('row')
    .filter({ has: page.getByRole('link', { name: 'labels.localhost' }) });
  await expect(labelsRow).toHaveCount(1);
  await labelsRow.getByRole('button', { name: /routers$/ }).click();
  const routers = page.getByRole('table', { name: 'Routers of labels.localhost' });
  await expect(routers.getByText('labels-late@docker')).toBeVisible();
  await expect(routers.getByText('ignored').first()).toBeVisible();
  // app.localhost is on web (entrypoint WAF) and bare (none): partly inspected, flagged
  const appRow = page.getByRole('row').filter({ has: page.getByRole('link', { name: 'app.localhost' }) });
  await expect(appRow).toContainText('partial');
  await expect(page.getByText(/hosts? not fully inspected/)).toBeVisible();
});

test('block and unblock a CIDR (preview first, confirm in the page)', async ({ page }) => {
  await signIn(page);
  await nav(page, 'IP lists');
  await page.getByLabel('IP or CIDR').fill('203.0.113.0/24');
  await page.getByRole('button', { name: 'Preview change' }).click();
  await confirmChange(page, 'Apply change', '203.0.113.0/24');
  const blockList = page.getByRole('region', { name: 'Block list' });
  await expect(blockList.getByText('203.0.113.0/24')).toBeVisible();
  await blockList.getByRole('button', { name: 'Remove 203.0.113.0/24' }).click();
  await confirmChange(page, 'Remove', '203.0.113.0/24');
  await expect(blockList.getByText('203.0.113.0/24')).toHaveCount(0);
  await nav(page, 'Audit log');
  await expect(page.getByRole('cell', { name: 'ip block del' }).first()).toBeVisible();
  await expect(page.getByRole('cell', { name: 'ip block add' }).first()).toBeVisible();
});

test('rate limits: a preset is added, edited (replace) and removed', async ({ page }) => {
  await signIn(page);
  await nav(page, 'Rate limits');
  await page.getByRole('button', { name: 'API budget…' }).click();
  await confirmChange(page, 'Apply change', 'name: API');
  const row = page.getByRole('row').filter({ hasText: 'API' });
  await expect(row).toContainText('300 / 1 min');
  await row.getByRole('button', { name: 'Edit' }).click();
  await page.getByLabel('Requests per window').fill('120');
  await page.getByRole('button', { name: 'Preview change' }).click();
  await confirmChange(page, 'Apply change', 'limit: 120');
  await expect(row).toContainText('120 / 1 min');
  await row.getByRole('button', { name: 'Remove' }).click();
  await confirmChange(page, 'Remove');
  await expect(page.getByText('No rate limits.')).toBeVisible();
});

test('apply openwaf.yml from Settings', async ({ page }) => {
  await signIn(page);
  await nav(page, 'Settings');
  await page.getByRole('button', { name: 'Validate openwaf.yml' }).click();
  await expect(page.getByText(/^Valid\. Rules generated/)).toBeVisible();
  await page.getByRole('button', { name: 'Apply…' }).click();
  await confirmChange(page, 'Apply');
  await expect(page.getByText('Rules applied')).toBeVisible();
});

test('an attack shows up in Logs as text; Explain suggests an exclusion that can be added and removed', async ({
  page,
  request,
}) => {
  const marker = `uie2e${Date.now()}`;
  const attack = await request.get(`${WAF}/${marker}?q=1%27%20UNION%20SELECT%20password%20FROM%20users--`, {
    headers: { Host: 'app.localhost', 'User-Agent': XSS_UA },
  });
  expect(attack.status()).toBe(403);

  await signIn(page);
  await nav(page, 'Logs');
  const row = page.getByRole('row').filter({ hasText: marker });
  await expect(async () => {
    await page.getByRole('button', { name: 'Refresh' }).click();
    await expect(row).toHaveCount(1, { timeout: 2_000 });
  }).toPass({ timeout: 30_000 });
  await expect(row).toContainText(XSS_UA); // the user agent, verbatim as text
  expect(await row.locator('img, script').count()).toBe(0);
  expect(await page.evaluate(() => (window as unknown as { __xss?: string }).__xss)).toBeUndefined();

  await row.getByRole('link', { name: 'Explain' }).click();
  await expect(page.getByRole('heading', { name: 'Rules that matched' })).toBeVisible();
  await expect(page.getByTestId('explain-ua')).toHaveText(XSS_UA);
  await page.getByRole('button', { name: 'Add exclusion…' }).first().click();
  await confirmChange(page, 'Apply change', 'exclusions:');

  await nav(page, 'Exclusions');
  await expect(page.getByRole('cell', { name: `/${marker}` })).toBeVisible();
  await page.getByRole('button', { name: 'Remove' }).first().click();
  await confirmChange(page, 'Remove');
  await expect(page.getByText('No exclusions.')).toBeVisible();
});

// Refresh, not a page reload: an event made after the pages loaded shows up after ONE click. Both pages (two tabs)
// are open before the attack; the test waits for the collector (it reads the engine's audit log every few seconds)
// through the API first, so a miss is Refresh's fault, not the collector's.
test('Refresh re-fetches: a new event appears in Logs and on Overview, with the time of the update', async ({
  page,
  context,
  request,
}) => {
  const auth = { Authorization: `Bearer ${TOKEN}` };
  const blocked = async () =>
    (await (await request.get('/api/stats?hours=24', { headers: auth })).json()).totals.blocked as number;
  await signIn(page);
  await nav(page, 'Logs');
  await expect(page.getByTestId('updated')).toHaveText(/^updated \d\d:\d\d:\d\d$/);
  const overview = await context.newPage();
  await signIn(overview);
  await nav(overview, 'Overview');
  const summary = overview.getByText(/^[\d,]+ attacks \(/);
  const shown = (await summary.textContent()) ?? '';
  const before = await blocked();

  const marker = `refresh${Date.now()}`;
  const attack = await request.get(`${WAF}/${marker}?q=1%27%20UNION%20SELECT%20password%20FROM%20users--`, {
    headers: { Host: 'app.localhost' },
  });
  expect(attack.status()).toBe(403);
  await expect(async () => {
    const logs = await (await request.get('/api/logs?limit=50', { headers: auth })).json();
    expect(JSON.stringify(logs.events)).toContain(marker);
    expect(await blocked()).toBeGreaterThan(before);
  }).toPass({ timeout: 30_000 }); // the collector has it

  const row = page.getByRole('row').filter({ hasText: marker });
  await expect(row).toHaveCount(0); // not there before the click
  const stamp = await page.getByTestId('updated').textContent();
  await page.waitForTimeout(1_100); // the next "updated" time differs by at least a second
  await page.getByRole('button', { name: 'Refresh' }).click();
  await expect(row).toHaveCount(1, { timeout: 5_000 });
  await expect(page.getByRole('button', { name: 'Refresh' })).toBeEnabled();
  await expect(page.getByTestId('updated')).not.toHaveText(stamp ?? '');

  await expect(summary).toHaveText(shown); // Overview has not changed by itself
  await overview.getByRole('button', { name: 'Refresh' }).click();
  await expect(summary).not.toHaveText(shown, { timeout: 5_000 });
  await overview.close();
});

// Through Traefik (public mode, ui-test.sh) the WAF in block mode sits in front of the dashboard: its own requests
// carry rule text, attack strings and large bodies, and use PUT / DELETE - they must all get through.
test('attack-like dashboard content is saved: custom rules near the body limit, an exclusion', async ({
  page,
}) => {
  const probe = `' OR 1=1 -- <script>alert(1)</script> ../../etc/passwd \${jndi:ldap://x/a} ; cat /etc/shadow`;
  const rule = `SecRule ARGS "@rx (?i)union\\s+select" "id:10001,phase:2,deny,status:403,log,msg:'SQLi probe'"`;
  const filler = Array.from(
    { length: 1950 },
    (_, i) => `# ${String(i).padStart(4, '0')} union select password from users where 1=1 -- <svg onload=x>`,
  );
  const text = [`# ${probe}`, rule, ...filler].join('\n');
  expect(text.length).toBeGreaterThan(131_072); // above the engine's default body limit (128 KiB)

  await signIn(page);
  await nav(page, 'Custom rules');
  const editor = page.getByLabel('Custom rules');
  const original = await editor.inputValue();
  await editor.fill(text);
  await page.getByRole('button', { name: 'Preview change' }).click();
  await confirmChange(page, 'Apply change', 'id:10001');
  await expect(page.getByRole('alert')).toHaveCount(0);
  await editor.fill(original);
  await page.getByRole('button', { name: 'Preview change' }).click();
  await confirmChange(page, 'Apply change');

  await nav(page, 'Exclusions');
  await page.getByLabel('Rules (ids, ranges, tag:…)').fill('942100, tag:attack-sqli');
  await page.getByLabel('Path (empty = all)').fill('/search/../admin');
  await page.getByLabel('Target variable').fill('ARGS:q');
  await page.getByLabel('Comment').fill(probe);
  await page.getByRole('button', { name: 'Preview change' }).click();
  await confirmChange(page, 'Apply change', 'tag:attack-sqli');
  const row = page.getByRole('row').filter({ hasText: 'ARGS:q' });
  await expect(row).toContainText(probe);
  await row.getByRole('button', { name: 'Remove' }).click();
  await confirmChange(page, 'Remove');
  await expect(page.getByRole('row').filter({ hasText: 'ARGS:q' })).toHaveCount(0);
});

test('overview chart draws and its tooltip works under the CSP', async ({ page }) => {
  await signIn(page);
  const chart = page.getByRole('img', { name: 'Events over time by label' });
  await expect(chart.locator('canvas')).toBeVisible();
  const box = await chart.boundingBox();
  if (!box) throw new Error('no chart');
  await page.mouse.move(box.x + box.width - 40, box.y + box.height / 2);
  await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2);
  await expect(page.getByRole('heading', { name: 'Top rules' })).toBeVisible();
});

// review of #11, M1: the change confirmed is exactly the change previewed
test('a change made elsewhere after the preview: refused, previewed again', async ({ page, request }) => {
  const auth = { Authorization: `Bearer ${TOKEN}` };
  for (const rule of ['913100', '942100']) {
    const added = await request.post('/api/exclusions', {
      headers: auth,
      data: { rules: [rule], comment: 'e2e-m1' },
    });
    expect(added.status()).toBe(200);
  }
  await signIn(page);
  await nav(page, 'Exclusions');
  const rows = page.getByRole('row').filter({ hasText: 'e2e-m1' });
  await expect(rows).toHaveCount(2);
  await rows.first().getByRole('button', { name: 'Remove' }).click();
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByLabel('Changes to openwaf.yml')).toContainText('913100');
  // another client (tab, CLI, MCP) removes the first e2e exclusion meanwhile
  const config = await (await request.get('/api/config', { headers: auth })).json();
  const first = config.exclusions.findIndex((e: { comment: string }) => e.comment === 'e2e-m1');
  expect((await request.delete(`/api/exclusions/${first}`, { headers: auth })).status()).toBe(200);
  await dialog.getByRole('button', { name: 'Remove', exact: true }).click();
  await expect(dialog).toContainText('openwaf.yml or the rules generated from it changed since this preview');
  await dialog.getByRole('button', { name: 'Preview again' }).click();
  // the exclusion shown (913100) is no longer at that position: the new preview says so, nothing can be applied
  await expect(dialog).toContainText('is not the expected one');
  await expect(dialog.getByRole('button', { name: 'Remove', exact: true })).toHaveCount(0);
  await dialog.getByRole('button', { name: 'Close' }).click();
  await page.reload();
  await nav(page, 'Exclusions');
  await expect(page.getByRole('row').filter({ hasText: 'e2e-m1' })).toContainText('942100'); // never removed
  const left = (await (await request.get('/api/config', { headers: auth })).json()).exclusions.findIndex(
    (e: { comment: string }) => e.comment === 'e2e-m1',
  );
  expect((await request.delete(`/api/exclusions/${left}`, { headers: auth })).status()).toBe(200);
});

// review of #11, L6: a modal dialog keeps the focus; Escape closes it wherever the focus is
test('dialogs trap the focus and close with Escape', async ({ page }) => {
  await signIn(page);
  await nav(page, 'IP lists');
  await page.getByLabel('IP or CIDR').fill('198.51.100.77');
  await page.getByRole('button', { name: 'Preview change' }).click();
  const dialog = page.getByRole('dialog');
  await expect(dialog.getByRole('button', { name: 'Apply change' })).toBeEnabled();
  // the page behind is inert: Tab cycles through the dialog (and the browser's own UI, where the page has no
  // active element), never to an element of the page
  let inDialog = 0;
  for (let i = 0; i < 8; i++) {
    await page.keyboard.press('Tab');
    const where = await page.evaluate(() => {
      const el = document.activeElement;
      if (!el || el === document.body) return 'browser';
      return el.closest('dialog')
        ? 'dialog'
        : `page: <${el.tagName.toLowerCase()}> ${el.textContent?.slice(0, 40) ?? ''}`;
    });
    expect(where === 'dialog' || where === 'browser', where).toBe(true);
    if (where === 'dialog') inDialog++;
  }
  expect(inDialog).toBeGreaterThan(2);
  await dialog.getByRole('button', { name: 'Cancel' }).focus();
  await page.keyboard.press('Escape');
  await expect(dialog).toBeHidden();
});

// review of #11, L4: answers nginx makes before a location is chosen carry the headers too
test('a 414 from nginx has the security headers', async ({ request, baseURL }) => {
  test.skip(
    Boolean(baseURL?.startsWith('https:')),
    'public mode: Traefik answers an overlong request line itself',
  );
  const answer = await request.get('/' + 'a'.repeat(20000));
  expect(answer.status()).toBe(414);
  expect(answer.headers()['content-security-policy']).toContain("frame-ancestors 'none'");
  expect(answer.headers()['x-frame-options']).toBe('DENY');
});
