// SPDX-License-Identifier: Apache-2.0
// A mocked REST API with made-up data for screenshot and layout runs (no backend): documentation addresses
// (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and example.com / sslip.io hosts only.
//   docs   the data of the screenshots in docs/img/ui
//   rich   what a busy server shows: 1,200 events with long hosts and paths, network tags, long warnings
//   empty  a fresh install: no events, nothing discovered
import type { Page, Route } from '@playwright/test';

export type Variant = 'docs' | 'rich' | 'empty';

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

// ---------------------------------------------------------------- rich: a busy Dokploy server
const LONG_HOST = 'n8n-workflows-k3j9d2xq-203-0-113-10.traefik.sslip.io'; // 52 characters, like Dokploy's
const RICH_SITES = [LONG_HOST, ...SITES, 'customer-portal.staging.example.com'];
const RICH_URIS = [
  '/wp-content/plugins/elementor/assets/lib/font-awesome/css/all.min.css?ver=5.15.3&x=%27%20OR%201%3D1--',
  '/api/v1/workflows/8f14e45f-ceea-467f-a0e6-4f4b2a3b1c9d/executions?filter[status]=error&limit=250',
  '/backup.sql.gz',
  '/.env',
  '/index.php?rest_route=/wp/v2/users&context=edit&per_page=100&_fields=id,name,slug,email,roles',
  '/',
];
const NETWORKS = ['datacenter', 'tor', 'vpn', '', '', ''];
const RICH_EVENTS = Array.from({ length: 1200 }, (_, n) => {
  const base = event(n);
  const network = NETWORKS[n % NETWORKS.length] ?? '';
  return {
    ...base,
    site: RICH_SITES[n % RICH_SITES.length],
    uri: RICH_URIS[n % RICH_URIS.length],
    network,
    tags: network ? (n % 4 === 0 ? [network, 'country'] : [network]) : [],
  };
});
const RICH_STATUS = {
  ...STATUS,
  update: {
    enabled: true,
    current: '0.1.4',
    latest: '0.1.5',
    update_available: true,
    release_url: 'https://github.com/zeeemughal/openwaf-traefik/releases/tag/v0.1.5',
    checked_at: NOW - 3600,
    ok: true,
    error: '',
  },
  collector: { last_run: NOW - 4, events: 1_284_311, blocked_24h: 48_920 },
  warnings: [
    "Let's Encrypt renewals will fail: Datacenter = block can deny /.well-known/acme-challenge/ (Traefik's HTTP-01 " +
      'challenge router is behind the WAF) and no entry of network_exempt_paths (openwaf.yml) covers it - add /.well-known/',
    `per-app settings of web-${LONG_HOST}@docker, websecure-${LONG_HOST}@docker: no engine key yet: the engine refuses every request - \`openwaf apply\` creates it`,
  ],
};
const EMPTY_STATUS = { ...STATUS, collector: { last_run: NOW - 4, events: 0, blocked_24h: 0 }, warnings: [] };

function top<T extends string>(key: T, values: string[]) {
  return values.map((v, i) => ({ [key]: v, count: Math.max(7, 300 - i * 41) }));
}

export async function mockApi(page: Page, variant: Variant = 'docs') {
  await page.route('**/api/**', async (route: Route) => {
    const url = new URL(route.request().url());
    const method = route.request().method();
    const path = url.pathname;
    const json = (body: unknown) => route.fulfill({ json: body });
    const rich = variant === 'rich';
    const empty = variant === 'empty';
    if (path === '/api/status') return json(rich ? RICH_STATUS : empty ? EMPTY_STATUS : STATUS);
    if (path === '/api/config') return json(CONFIG);
    if (path === '/api/stats') {
      const hours = Number(url.searchParams.get('hours') ?? 24);
      const { bucket, series: s } = series(hours);
      if (empty) {
        const zeros = s.map((b) => ({ ...b, blocked: 0, monitored: 0, counted: 0 }));
        return json({
          since: NOW - hours * 3600,
          until: NOW,
          bucket,
          totals: { blocked: 0, monitored: 0, counted: 0, logged: 0 },
          series: zeros,
          top_rules: [],
          top_ips: [],
          top_countries: [],
          top_sites: [],
          top_categories: [],
          top_networks: [],
        });
      }
      if (rich) {
        return json({
          since: NOW - hours * 3600,
          until: NOW,
          bucket,
          totals: { blocked: 48_920, monitored: 3_118, counted: 977, logged: 0 },
          series: s.map((b) => ({ ...b, blocked: b.blocked * 120, monitored: b.monitored * 30 })),
          top_rules: [
            ['930130', 'Restricted File Access Attempt'],
            ['942100', 'SQL Injection Attack Detected via libinjection'],
            ['920350', 'Host header is a numeric IP address'],
            ['4107053', 'Anonymous network: Datacenter / hosting network'],
            ['913100', 'Found User-Agent associated with security scanner'],
            ['941100', 'XSS Attack Detected via libinjection'],
            ['932100', 'Remote Command Execution: Unix Command Injection'],
          ].map(([rule_id, rule_msg], i) => ({ rule_id, rule_msg, count: 12_400 - i * 1_350 })),
          top_ips: [...IPS, '2001:db8:85a3::8a2e:370:7334'].map((ip, i) => ({
            ip,
            country: ['DE', 'US', 'NL', 'FR', 'SG', 'BR'][i],
            count: 9_210 - i * 1_033,
          })),
          top_countries: top('country', ['US', 'DE', 'NL', 'SG', 'FR', 'BR', 'CN', 'RU']),
          top_sites: top('site', RICH_SITES),
          top_categories: top('category', [
            'Local file inclusion',
            'SQL injection',
            'Protocol violation',
            'Datacenter',
            'Scanner',
            'Remote code execution',
            'XSS',
          ]),
          top_networks: [
            { network: 'datacenter', count: 26_000 },
            { network: 'tor', count: 7_400 },
            { network: 'vpn', count: 3_100 },
          ],
        });
      }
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
        discovered: empty
          ? []
          : rich
            ? [...DISCOVERED, site(LONG_HOST, [router(`${LONG_HOST}-websecure@docker`, 'websecure')])]
            : DISCOVERED,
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
    if (path === '/api/apps') {
      const settings = { mode: 'block', paranoia: 1, inbound_threshold: 5, body_bytes: 131072, args: 1000 };
      const member = (route: string, via: string, why: string, routers: string[]) => ({
        route,
        host: route.split('/')[0],
        path: route.includes('/') ? route.slice(route.indexOf('/')) : '',
        status: 'member',
        app: 'shop',
        via,
        why: [why],
        routers,
        own: settings,
        settings,
        pending: [],
      });
      return json({
        enforced: true,
        note: '',
        plan: {
          source: 'traefik',
          hosts: empty
            ? []
            : [
                {
                  host: 'shop.example.com',
                  ambiguous: '',
                  base: settings,
                  prefixes: [
                    { path: '', settings },
                    { path: '/v2', settings: { ...settings, paranoia: 3 } },
                  ],
                  unclean: { ...settings, paranoia: 3 },
                },
                ...(rich
                  ? [
                      {
                        host: LONG_HOST,
                        ambiguous: `router ${LONG_HOST}-1-web@docker has an explicit priority`,
                        base: settings,
                        prefixes: [],
                        unclean: settings,
                      },
                    ]
                  : []),
              ],
        },
        discovery: 'ok',
        dokploy: true,
        grace_seconds: 600,
        apps: empty
          ? []
          : [
              {
                name: 'shop',
                auto_join: true,
                anchors: ['shop.example.com'],
                routes: ['api.example.com/v2', 'shop.example.com', ...(rich ? [LONG_HOST] : [])],
                settings,
                possible_members: rich
                  ? [{ route: 'new.example.com', backend: '198.51.100.4:80', router: 'new@docker' }]
                  : [],
              },
            ],
        routes: empty
          ? []
          : [
              member('api.example.com/v2', 'automatic', 'same Traefik service shop-websecure@docker', [
                'shop-api@docker',
              ]),
              member('shop.example.com', 'anchor', 'anchor (openwaf.yml)', [
                'shop-web@docker',
                'shop-websecure@docker',
              ]),
              ...(rich
                ? [
                    member(LONG_HOST, 'automatic', `same Dokploy app ${LONG_HOST}`, [
                      `${LONG_HOST}-1-web@docker`,
                    ]),
                  ]
                : []),
              {
                route: 'blog.example.com',
                host: 'blog.example.com',
                path: '',
                status: 'none',
                why: [],
                routers: [],
              },
            ],
        conflicts: [],
        suggestions: empty
          ? []
          : [
              {
                id: '3f2a9c1d0b7e',
                name: 'blog',
                routes: ['blog.example.com', 'www.blog.example.com'],
                why: ['same backend URL http://blog:80'],
                command: 'openwaf app configure 3f2a9c1d0b7e --name blog',
              },
            ],
        unsupported: [],
      });
    }
    if (path === '/api/logs') {
      const limit = Number(url.searchParams.get('limit') ?? 25);
      return json({ events: empty ? [] : (rich ? RICH_EVENTS : EVENTS).slice(0, rich ? limit : 25) });
    }
    if (path.startsWith('/api/explain/')) return json(EXPLAIN);
    if (path === '/api/audit') return json({ entries: empty ? [] : AUDIT });
    if (path === '/api/rate-limits' && method === 'GET') {
      return json({ rules: CONFIG.rate_limits.map((r, index) => ({ index, ...r })) });
    }
    if (url.searchParams.get('dry_run'))
      return json({ ok: true, dry_run: true, config_hash: 'h', change: {}, diff: DIFF, files: {} });
    return json({ ok: true });
  });
}
