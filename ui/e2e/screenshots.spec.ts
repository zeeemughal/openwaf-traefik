// SPDX-License-Identifier: Apache-2.0
// Screenshots of every page for docs/img/ui/ (npm run screenshots). The API is mocked with made-up data:
// documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and example.com hosts only.
import { test, type Page, type Route } from '@playwright/test';

const OUT = '../docs/img/ui';
const NOW = Math.floor(Date.now() / 1000) - 60;

const SITES = ['shop.example.com', 'blog.example.com', 'api.example.com', 'new.example.com'];
const IPS = ['203.0.113.45', '198.51.100.23', '192.0.2.77', '203.0.113.9', '198.51.100.140'];
const RULES: [string, string, string][] = [
  ['942100', 'SQL Injection Attack Detected via libinjection', 'SQL injection'],
  ['941100', 'XSS Attack Detected via libinjection', 'XSS'],
  ['930120', 'OS File Access Attempt', 'Local file inclusion'],
  ['913100', 'Found User-Agent associated with security scanner', 'Scanner'],
  ['4104001', 'Rate limit exceeded [Login brute force]', 'Rate limit'],
];

function event(n: number) {
  const [ruleId, msg, category] = RULES[n % RULES.length] ?? ['', '', ''];
  const action = n % 7 === 3 ? 'monitored' : n % 11 === 5 ? 'counted' : 'blocked';
  const uris = [
    '/search?q=1%27%20UNION%20SELECT%20password',
    '/?s=<script>alert(1)</script>',
    '/../../etc/passwd',
    '/',
    '/wp-login.php',
  ];
  return {
    id: 5000 - n,
    ts: NOW - n * 97,
    time: new Date((NOW - n * 97) * 1000).toISOString().slice(0, 19).replace('T', ' '),
    site: SITES[n % SITES.length],
    ip: IPS[n % IPS.length],
    country: ['DE', 'US', 'NL', 'FR', 'SG'][n % 5],
    method: n % 5 === 4 ? 'POST' : 'GET',
    uri: uris[n % uris.length],
    status: action === 'blocked' ? 403 : 200,
    action,
    category,
    rule_id: ruleId,
    rule_msg: msg,
    score: n % 5 === 4 ? 0 : 10,
    ua: n % 4 === 3 ? 'Nikto/2.5.0' : 'Mozilla/5.0 (X11; Linux x86_64)',
    unique_id: `aZk${(1000 + n).toString(36)}Qx7`,
    network: n % 6 === 1 ? 'datacenter' : n % 9 === 2 ? 'tor' : '',
    tags: n % 6 === 1 ? ['datacenter'] : n % 9 === 2 ? ['tor', 'country'] : [],
  };
}

const EVENTS = Array.from({ length: 40 }, (_, n) => event(n));

function series(hours: number) {
  const bucket = hours <= 6 ? 300 : hours <= 168 ? 3600 : 86400;
  const out = [];
  for (let ts = Math.floor((NOW - hours * 3600) / bucket) * bucket; ts <= NOW; ts += bucket) {
    const wave = Math.round(18 + 14 * Math.sin(ts / 9000) + ((ts / bucket) % 7));
    out.push({
      ts,
      blocked: wave,
      monitored: Math.round(wave / 4),
      counted: (ts / bucket) % 5 === 0 ? 6 : 1,
      logged: 0,
    });
  }
  return { bucket, series: out };
}

const CONFIG = {
  mode: 'block',
  paranoia: 1,
  inbound_threshold: 5,
  deny_status: 403,
  block_direct_ip: true,
  ip_allow: ['198.51.100.7'],
  ip_block: ['203.0.113.0/24', '192.0.2.66'],
  network_exempt_paths: ['/.well-known/'],
  access_rules: [],
  url_allow: [{ path: '/healthz', match: 'exact', site: '' }],
  countries: {
    mode: 'block',
    list: ['XX', 'YY'],
    database: 'user',
    sites: {},
  },
  anon: {
    tor: 'block',
    vpn: 'monitor',
    datacenter: 'off',
    allow_crawlers: true,
    allow_relay: true,
    paths: [],
    exempt_sites: [],
    status: 403,
  },
  exclusions: [
    {
      rules: ['942100'],
      site: 'shop.example.com',
      path: '/search',
      match: 'exact',
      target: 'ARGS:q',
      comment: 'product search',
    },
    {
      rules: ['tag:attack-xss'],
      site: 'blog.example.com',
      path: '/wp-admin/post.php',
      match: 'exact',
      target: 'ARGS:content',
      comment: 'editor',
    },
  ],
  custom_rules:
    '# block a bad bot\nSecRule REQUEST_HEADERS:User-Agent "@contains badbot" "id:10001,phase:1,deny,status:403,log,msg:\'bad bot\'"\n',
  sites: {
    'shop.example.com': {
      mode: 'block',
      paranoia: 2,
      inbound_threshold: 0,
      aliases: ['www.shop.example.com'],
    },
    'new.example.com': { mode: 'monitor', paranoia: 0, inbound_threshold: 0, aliases: [] },
    'legacy.example.com': { mode: 'off', paranoia: 0, inbound_threshold: 0, aliases: [] },
  },
  rate_limits: [
    {
      name: 'Login brute force',
      enabled: true,
      site: '',
      path: '^/(?:wp-login\\.php|.*log-?in.*)',
      match: 'regex',
      methods: ['POST'],
      count_static: false,
      limit: 20,
      window: 300,
      action: 'block',
      penalty: 900,
      status: 429,
    },
    {
      name: 'API',
      enabled: true,
      site: 'api.example.com',
      path: '/api/',
      match: 'prefix',
      methods: [],
      count_static: true,
      limit: 300,
      window: 60,
      action: 'block',
      penalty: 0,
      status: 429,
    },
  ],
  labels: { allowed: true, stricter_only: true, exclude_rules: ['913100'] },
  logs: { days: 30, max_mb: 1024, low_score: false },
};

const LIST = (entries: number, title: string, credit: string, license: string) => ({
  available: true,
  updated: NOW - 5 * 3600,
  entries,
  error: '',
  source_info: { title, credit, license, link: 'https://example.com' },
});

const STATUS = {
  engine: { result: 'reloaded', time: NOW - 300, checksum: 'x', message: 'config test ok' },
  config_file: '/data/openwaf.yml',
  config_error: '',
  collector: { last_run: NOW - 4, events: 18234, blocked_24h: 812 },
  lists: {
    geo: {
      available: true,
      updated: NOW - 5 * 3600,
      source: 'user',
      version: '2026-12-10',
      error: '',
      source_info: {
        title: 'ip-location-db user-country (daily)',
        credit: 'ip-location-db (user-country)',
        license: 'public domain (PDDL)',
        link: 'https://example.com',
      },
    },
    tor: LIST(760, 'Tor exit nodes', 'Tor Project', 'public'),
    vpn: LIST(12011, 'VPN networks', 'X4BNet lists_vpn', 'MIT'),
    datacenter: {
      available: false,
      source_info: {
        title: 'Datacenter networks',
        credit: 'X4BNet lists_vpn',
        license: 'MIT',
        link: 'https://example.com',
      },
    },
    crawlers: LIST(88, 'Search engine crawlers', 'Google / Bing', 'public'),
    relay: LIST(14012, 'iCloud Private Relay', 'Apple', 'public'),
  },
  lists_auto: {
    enabled: true,
    interval: 86400,
    jitter: 3600,
    last_run: NOW - 5 * 3600,
    next_run: NOW + 19 * 3600,
    ok: true,
    error: '',
    lists: ['geo', 'tor', 'vpn'],
    changed: ['tor'],
  },
  warnings: [],
  mode: 'block',
  paranoia: 1,
  inbound_threshold: 5,
  sites: { 'shop.example.com': 'block', 'new.example.com': 'monitor', 'legacy.example.com': 'off' },
  counts: { ip_allow: 1, ip_block: 2, exclusions: 2, access_rules: 0, url_allow: 1, custom_rules: true },
  rules_in_sync: true,
  engine_key: true,
};

const NO_LABELS = {
  inspected_by: 'openwaf@file',
  settings_from: [],
  requested: {},
  applied: {},
  ignored: [],
};

function router(name: string, entrypoint: string, extra: Record<string, unknown> = {}) {
  return {
    name,
    provider: 'docker',
    entrypoints: [entrypoint],
    status: 'enabled',
    middlewares: ['openwaf@file'],
    inspected: true,
    inspected_by: 'openwaf@file',
    mode: 'block',
    labels: NO_LABELS,
    ...extra,
  };
}

function site(host: string, routers: ReturnType<typeof router>[], extra: Record<string, unknown> = {}) {
  const modes: Record<string, number> = {};
  for (const r of routers) if (r.inspected) modes[r.mode] = (modes[r.mode] ?? 0) + 1;
  const uninspected = routers.filter((r) => !r.inspected).map((r) => r.name);
  const names = Object.keys(modes);
  return {
    host,
    auto_domain: host.endsWith('.sslip.io'),
    config_mode: 'block',
    inspected: uninspected.length === routers.length ? 'no' : uninspected.length ? 'partial' : 'yes',
    uninspected_routers: uninspected,
    uninspected_catch_all: [],
    mode: names.length === 0 ? 'none' : names.length === 1 ? names[0] : 'mixed',
    modes,
    routers,
    ...extra,
  };
}

const DISCOVERED = [
  site('api.example.com', [
    router('api-p0q7ws-web@docker', 'web'),
    router('api-p0q7ws-websecure@docker', 'websecure', {
      middlewares: ['api-waf@docker', 'openwaf@file'],
      labels: {
        inspected_by: 'openwaf@file',
        settings_from: ['api-waf@docker'],
        requested: { paranoia: 3, exclude_rules: ['913100'] },
        applied: { paranoia: 3, exclude_rules: ['913100'] },
        ignored: [],
      },
    }),
  ]),
  site('blog.example.com', [
    router('blog-x81mzq-web@docker', 'web', { mode: 'monitor' }),
    router('blog-x81mzq-websecure@docker', 'websecure', {
      middlewares: ['openwaf@file', 'blog-waf@docker'],
      labels: {
        inspected_by: 'openwaf@file',
        settings_from: [],
        requested: {},
        applied: {},
        ignored: [
          {
            setting: 'blog-waf@docker',
            value: { mode: 'monitor', paranoia: 2 },
            reason:
              "request already inspected by openwaf@file (earlier in the chain, e.g. the entrypoint): set this app's settings in openwaf.yml `sites:` or use a settingsOnly instance before an inspecting one",
            kind: 'order',
          },
        ],
      },
    }),
  ]),
  site('legacy.example.com', [
    router('legacy-v2a1@docker', 'internal', {
      middlewares: [],
      inspected: false,
      inspected_by: '',
      mode: 'none',
      labels: undefined,
    }),
    router('legacy-v2a1-websecure@docker', 'websecure', { mode: 'off' }),
  ]),
  site('shop.example.com', [
    router('shop-k3j9d2-web@docker', 'web'),
    router('shop-k3j9d2-websecure@docker', 'websecure'),
  ]),
  site('shop-k3j9d2-203-0-113-10.sslip.io', [router('shop-k3j9d2-sslip-web@docker', 'web')]),
];

const MIDDLEWARES = {
  'openwaf@file': {
    provider: 'file',
    settings_only: false,
    waf_url: 'http://openwaf-engine:8080',
    fail_open: true,
    error_status: 502,
    timeout_millis: 2000,
    max_body_bytes: 10485760,
    skip_static_files: false,
    engine_key_file: '/etc/dokploy/traefik/dynamic/openwaf/engine-key',
    inline_engine_key: false,
    settings: { fail_open: true },
    routers: 8,
  },
  'api-waf@docker': {
    provider: 'docker',
    settings_only: true,
    settings: { paranoia: 3, exclude_rules: ['913100'] },
    routers: 1,
  },
  'blog-waf@docker': {
    provider: 'docker',
    settings_only: true,
    settings: { mode: 'monitor', paranoia: 2 },
    routers: 1,
  },
};

const EXPLAIN = {
  ...EVENTS[0],
  type: 'event',
  messages: [
    {
      id: '942100',
      msg: 'SQL Injection Attack Detected via libinjection',
      data: "Matched Data: s&sos found within ARGS:q: 1' UNION SELECT password",
      severity: 'CRITICAL',
      tags: ['attack-sqli'],
      file: '',
      match: '',
      pl: '1',
    },
    {
      id: '949110',
      msg: 'Inbound Anomaly Score Exceeded (Total Score: 10)',
      data: '',
      severity: 'EMERGENCY',
      tags: [],
      file: '',
      match: '',
      pl: '',
    },
  ],
  request: {
    request_line: "GET /search?q=1'%20UNION%20SELECT%20password HTTP/1.1",
    headers: { Host: 'shop.example.com', 'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64)' },
  },
  suggested_exclusions: [
    {
      rules: ['942100'],
      site: 'shop.example.com',
      path: '/search',
      match: 'exact',
      target: 'ARGS:q',
      command:
        'openwaf exclusion add --rule 942100 --site shop.example.com --path /search --match exact --target ARGS:q',
      note: 'only if this request was legitimate (a false positive): add the exclusion(s) below - they switch these rules off just for this variable on this exact path of this site',
    },
  ],
};

const AUDIT = [
  ['cli', 'admin', 'apply', true],
  ['api', '192.0.2.10', 'ip block add', true],
  ['mcp', '', 'exclusion add', true],
  ['api', '192.0.2.10', 'custom-rules set', false],
  ['api', '192.0.2.10', 'rate add', true],
  ['serve', 'lists auto-update', 'lists update', true],
].map(([iface, actor, command, ok], n) => ({
  time: new Date((NOW - (6 - n) * 3600) * 1000).toISOString().slice(0, 19),
  ts: NOW - (6 - n) * 3600,
  interface: iface,
  actor,
  command,
  arguments: command === 'ip block add' ? { ip: '192.0.2.66' } : {},
  result: ok
    ? { ok: true }
    : { ok: false, error: 'engine rejected the new rules (invalid) - previous rules and config restored' },
}));

const DIFF =
  '--- openwaf.yml\n+++ openwaf.yml (new)\n@@ -5,6 +5,7 @@\n ip_allow:\n - 198.51.100.7\n ip_block:\n - 203.0.113.0/24\n - 192.0.2.66\n+- 198.51.100.140\n access_rules: []\n';

function top<T extends string>(key: T, values: string[]) {
  return values.map((v, i) => ({ [key]: v, count: 300 - i * 47 }));
}

async function mockApi(page: Page) {
  await page.route('**/api/**', async (route: Route) => {
    const url = new URL(route.request().url());
    const method = route.request().method();
    const path = url.pathname;
    const json = (body: unknown) => route.fulfill({ json: body });
    if (path === '/api/status') return json(STATUS);
    if (path === '/api/config') return json(CONFIG);
    if (path === '/api/stats') {
      const hours = Number(url.searchParams.get('hours') ?? 24);
      const { bucket, series: s } = series(hours);
      return json({
        since: NOW - hours * 3600,
        until: NOW,
        bucket,
        totals: { blocked: 812, monitored: 190, counted: 41, logged: 0 },
        series: s,
        top_rules: RULES.map(([rule_id, rule_msg], i) => ({ rule_id, rule_msg, count: 320 - i * 55 })),
        top_ips: IPS.map((ip, i) => ({
          ip,
          country: ['DE', 'US', 'NL', 'FR', 'SG'][i],
          count: 210 - i * 33,
        })),
        top_countries: top('country', ['US', 'DE', 'NL', 'SG', 'FR']),
        top_sites: top('site', SITES),
        top_categories: top('category', [
          'SQL injection',
          'Scanner',
          'XSS',
          'Local file inclusion',
          'Rate limit',
        ]),
        top_networks: [
          { network: 'datacenter', count: 260 },
          { network: 'tor', count: 74 },
          { network: 'vpn', count: 31 },
        ],
      });
    }
    if (path === '/api/sites') {
      return json({
        global_mode: 'block',
        configured: CONFIG.sites,
        discovered: DISCOVERED,
        discovery: 'ok',
        middlewares: MIDDLEWARES,
        unhosted_routers: [
          {
            name: 'acme-http@internal',
            provider: 'internal',
            rule: 'PathPrefix(`/.well-known/acme-challenge/`)',
            kind: 'path',
            entrypoints: ['web'],
            status: 'enabled',
            middlewares: [],
            inspected: false,
            inspected_by: '',
            mode: 'none',
            internal: true,
          },
        ],
        tcp_routers: [
          {
            name: 'postgres-db@docker',
            provider: 'docker',
            rule: 'HostSNI(`*`)',
            entrypoints: ['postgres'],
            status: 'enabled',
          },
        ],
        labels_policy: CONFIG.labels,
      });
    }
    if (path === '/api/logs') return json({ events: EVENTS.slice(0, 25) });
    if (path.startsWith('/api/explain/')) return json(EXPLAIN);
    if (path === '/api/audit') return json({ entries: AUDIT });
    if (path === '/api/rate-limits' && method === 'GET') {
      return json({ rules: CONFIG.rate_limits.map((r, index) => ({ index, ...r })) });
    }
    if (url.searchParams.get('dry_run'))
      return json({ ok: true, dry_run: true, config_hash: 'h', change: {}, diff: DIFF, files: {} });
    return json({ ok: true });
  });
}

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
