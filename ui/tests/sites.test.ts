// SPDX-License-Identifier: Apache-2.0
// Sites page: one row per discovered host, routers on demand, a warning for hosts not fully inspected, and the
// OpenWAF middlewares' own options once (not as per-app settings of every router).
import { fireEvent, render, screen, within } from '@testing-library/svelte';
import { describe, expect, it } from 'vitest';
import type { DiscoveredRouter, DiscoveredSite, Sites as SitesData } from '../src/lib/api/types';
import Sites from '../src/pages/Sites.svelte';
import { fakeBackend, XSS, xssRan } from './helpers';

function router(name: string, extra: Partial<DiscoveredRouter> = {}): DiscoveredRouter {
  return {
    name,
    provider: 'docker',
    entrypoints: [name.includes('websecure') ? 'websecure' : 'web'],
    status: 'enabled',
    middlewares: ['openwaf@file'],
    inspected: true,
    inspected_by: 'openwaf@file',
    mode: 'block',
    labels: { inspected_by: 'openwaf@file', settings_from: [], requested: {}, applied: {}, ignored: [] },
    ...extra,
  };
}

function site(
  host: string,
  routers: DiscoveredRouter[],
  extra: Partial<DiscoveredSite> = {},
): DiscoveredSite {
  const uninspected = routers.filter((r) => !r.inspected).map((r) => r.name);
  return {
    host,
    auto_domain: false,
    config_mode: 'block',
    inspected: uninspected.length === routers.length ? 'no' : uninspected.length ? 'partial' : 'yes',
    uninspected_routers: uninspected,
    uninspected_catch_all: [],
    mode: 'block',
    modes: { block: routers.length - uninspected.length },
    routers,
    ...extra,
  };
}

const UNINSPECTED = { inspected: false, inspected_by: '', mode: 'none', middlewares: [], labels: undefined };

function data(discovered: DiscoveredSite[], middlewares: SitesData['middlewares'] = {}): SitesData {
  return {
    global_mode: 'block',
    configured: {},
    discovered,
    discovery: 'ok',
    middlewares,
    unhosted_routers: [],
    tcp_routers: [],
    labels_policy: { allowed: true, stricter_only: false, exclude_rules: [] },
  } as SitesData;
}

const DISCOVERED = [
  site('both.example.com', [router('both-web@docker'), router('both-websecure@docker')]),
  site('half.example.com', [router('half-web@docker'), router('half-bare@docker', UNINSPECTED)], {
    modes: { block: 1 },
  }),
  site(
    'modes.example.com',
    [
      router('modes-a@docker', {
        mode: 'monitor',
        labels: {
          inspected_by: 'openwaf@file',
          settings_from: ['monitor@docker'],
          requested: { mode: 'monitor' },
          applied: { mode: 'monitor' },
          ignored: [],
        },
      }),
      router('modes-b@docker'),
    ],
    { mode: 'mixed', modes: { monitor: 1, block: 1 } },
  ),
  site('app-k3j9d2-203-0-113-10.sslip.io', [router('auto@docker')], { auto_domain: true }),
];

const MIDDLEWARES = {
  'openwaf@file': {
    provider: 'file',
    settings_only: false,
    waf_url: 'http://openwaf-engine:8080',
    fail_open: true,
    error_status: 503,
    timeout_millis: 1500,
    engine_key_file: '/k',
    inline_engine_key: false,
    settings: { fail_open: true },
    routers: 7,
  },
  'monitor@docker': { provider: 'docker', settings_only: true, settings: { mode: 'monitor' }, routers: 1 },
  'own@file': {
    provider: 'file',
    settings_only: false,
    engine_key_file: '/k',
    settings: { paranoia: 1 },
    routers: 0,
    ignored: [{ setting: 'paranoia', value: 1, reason: 'labels.stricter_only: only a higher level' }],
  },
};

function hostRow(host: string) {
  const cell = screen.getByRole('link', { name: host });
  return cell.closest('tr') as HTMLTableRowElement;
}

describe('Sites: discovered hosts', () => {
  it('one row per host with a worst-case inspection summary', async () => {
    fakeBackend({ 'GET /api/sites': data(DISCOVERED, MIDDLEWARES) });
    render(Sites);
    expect(await screen.findByRole('link', { name: 'both.example.com' })).toBeTruthy();
    expect(screen.getAllByRole('link', { name: 'both.example.com' })).toHaveLength(1); // not one per router
    expect(within(hostRow('both.example.com')).getByText('all 2 routers')).toBeTruthy();
    const half = hostRow('half.example.com');
    expect(within(half).getByText('partial: 1 router not inspected')).toBeTruthy();
    expect(within(half).getByText('not inspected: half-bare@docker')).toBeTruthy();
    const warning = screen.getByText('1 host not fully inspected:').parentElement as HTMLElement;
    expect(warning.textContent).toContain('half.example.com');
    expect(warning.textContent).not.toContain('both.example.com');
    const modes = hostRow('modes.example.com');
    expect(within(modes).getByText('mixed')).toBeTruthy();
    expect(within(modes).getByText('monitor 1 · block 1')).toBeTruthy();
    expect(within(modes).getByText('mode=monitor')).toBeTruthy();
    // the auto domain is listed like any host, with a neutral note
    expect(within(hostRow('app-k3j9d2-203-0-113-10.sslip.io')).getByText('auto domain')).toBeTruthy();
  });

  it('the entrypoint middleware failOpen is shown once as its option, not as a per-app label', async () => {
    fakeBackend({ 'GET /api/sites': data(DISCOVERED, MIDDLEWARES) });
    render(Sites);
    await screen.findByRole('link', { name: 'both.example.com' });
    expect(within(hostRow('both.example.com')).queryByText(/fail_open/)).toBeNull();
    expect(within(hostRow('both.example.com')).getByText('none')).toBeTruthy();
    const middlewares = screen.getByRole('heading', { name: 'OpenWAF middlewares in Traefik' })
      .parentElement as HTMLElement;
    const entry = within(middlewares).getByText('openwaf@file').closest('tr') as HTMLElement;
    expect(within(entry).getByText('failOpen=true')).toBeTruthy();
    expect(within(entry).getByText('errorStatus=503')).toBeTruthy();
    expect(within(entry).getByText('inspects')).toBeTruthy();
    const settings = within(middlewares).getByText('monitor@docker').closest('tr') as HTMLElement;
    expect(within(settings).getByText('settings only')).toBeTruthy();
    expect(screen.getAllByText('failOpen=true')).toHaveLength(1);
    // the instance's own settings the policy ignores: listed with the middleware, not on every router
    const own = within(middlewares).getByText('own@file').closest('tr') as HTMLElement;
    expect(within(own).getByText('paranoia=1', { selector: 'code' })).toBeTruthy();
    expect(within(own).getByText('labels.stricter_only: only a higher level')).toBeTruthy();
  });

  it('routers open on demand', async () => {
    fakeBackend({ 'GET /api/sites': data(DISCOVERED, MIDDLEWARES) });
    render(Sites);
    await screen.findByRole('link', { name: 'half.example.com' });
    expect(screen.queryByRole('table', { name: 'Routers of half.example.com' })).toBeNull();
    const toggle = within(hostRow('half.example.com')).getByRole('button', { name: '2 routers' });
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    await fireEvent.click(toggle);
    expect(toggle.getAttribute('aria-expanded')).toBe('true');
    const routers = screen.getByRole('table', { name: 'Routers of half.example.com' });
    const bare = within(routers).getByText('half-bare@docker').closest('tr') as HTMLElement;
    expect(within(bare).getByText('not inspected')).toBeTruthy();
    expect(within(bare).getAllByText('none')).toHaveLength(2); // mode none, no labels
    expect(within(bare).getByText('enabled')).toBeTruthy(); // the router's status
    expect(within(routers).getByText('half-web@docker')).toBeTruthy();
    await fireEvent.click(toggle);
    expect(screen.queryByRole('table', { name: 'Routers of half.example.com' })).toBeNull();
  });

  it('router and middleware names render as text', async () => {
    const hostile = router(XSS.img, { middlewares: [XSS.script], inspected_by: XSS.svg });
    fakeBackend({
      'GET /api/sites': data([site('x.example.com', [hostile])], {
        [XSS.script]: { provider: 'docker', settings_only: true, settings: { mode: XSS.img }, routers: 1 },
      }),
    });
    const { container } = render(Sites);
    await screen.findByRole('link', { name: 'x.example.com' });
    await fireEvent.click(screen.getByRole('button', { name: '1 router' }));
    expect(container.textContent).toContain(XSS.img);
    expect(container.textContent).toContain(XSS.script);
    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('img')).toBeNull();
    expect(container.querySelector('svg')).toBeNull();
    expect(container.querySelector('[onerror],[onload]')).toBeNull();
    expect(xssRan()).toBe(false);
  });

  it('routers without a fixed host and TCP routers: listed, an uninspected catch-all raises the warning', async () => {
    const catchAll = router('catchall@docker', {
      ...UNINSPECTED,
      entrypoints: ['web'],
      rule: 'PathPrefix(`/`)',
      kind: 'catch-all',
      internal: false,
    });
    const acme = router('acme-http@internal', {
      ...UNINSPECTED,
      provider: 'internal',
      entrypoints: ['web'],
      rule: 'PathPrefix(`/.well-known/acme-challenge/`)',
      kind: 'path',
      internal: true,
    });
    const a = site('a.example.com', [router('a@docker')], {
      inspected: 'partial',
      uninspected_catch_all: [
        { router: 'catchall@docker', entrypoint: 'web', reason: 'no router on the entrypoint' },
      ],
    });
    fakeBackend({
      'GET /api/sites': {
        ...data([a], MIDDLEWARES),
        unhosted_routers: [acme, catchAll],
        tcp_routers: [
          {
            name: 'db@docker',
            provider: 'docker',
            rule: 'HostSNI(`*`)',
            entrypoints: ['pg'],
            status: 'enabled',
          },
        ],
      },
    });
    render(Sites);
    await screen.findByRole('link', { name: 'a.example.com' });
    expect(
      within(hostRow('a.example.com')).getByText(
        'not inspected: catchall@docker (web: no router on the entrypoint)',
      ),
    ).toBeTruthy();
    const banner = screen.getByText('1 router without a fixed host not inspected:')
      .parentElement as HTMLElement;
    expect(banner.textContent).toContain('catchall@docker (web)');
    expect(banner.textContent).not.toContain('acme-http@internal'); // Traefik's own router does not count
    const unhosted = screen.getByRole('table', { name: 'Routers without a fixed host' });
    const row = within(unhosted).getByText('catchall@docker').closest('tr') as HTMLElement;
    expect(within(row).getByText('catch-all')).toBeTruthy();
    expect(within(row).getByText('not inspected')).toBeTruthy();
    expect(within(unhosted).getByText('Traefik internal')).toBeTruthy();
    const tcp = screen.getByRole('table', { name: 'TCP routers' });
    expect(within(tcp).getByText('db@docker')).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'TCP routers (not inspected by OpenWAF)' })).toBeTruthy();
  });

  it('unknown inspection when the middlewares could not be read: hosts still listed', async () => {
    const u = site(
      'u.example.com',
      [router('u@docker', { inspected: null, inspected_by: '', mode: 'unknown', labels: undefined })],
      {
        inspected: 'unknown',
        mode: 'unknown',
        modes: {},
      },
    );
    fakeBackend({
      'GET /api/sites': {
        ...data([u]),
        discovery: 'error: OpenWAF middlewares not readable, inspection unknown: reset',
      },
    });
    render(Sites);
    await screen.findByRole('link', { name: 'u.example.com' });
    expect(screen.getByRole('alert').textContent).toContain('OpenWAF middlewares not readable');
    expect(within(hostRow('u.example.com')).getAllByText('unknown')).toHaveLength(2);
    expect(screen.queryByText(/not fully inspected/)).toBeNull();
  });
});
