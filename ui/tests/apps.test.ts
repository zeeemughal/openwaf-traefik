// SPDX-License-Identifier: Apache-2.0
// Apps page (read-only): apps with their routes and why each one is a member, pending loosenings with the confirm
// command, conflicts, suggested apps with their configure command, and the "not enforced yet" notice.
import { render, screen } from '@testing-library/svelte';
import { describe, expect, it } from 'vitest';
import type { AppRoute, Apps as AppsData } from '../src/lib/api/types';
import Apps from '../src/pages/Apps.svelte';
import { fakeBackend, XSS, xssRan } from './helpers';

const SETTINGS = { mode: 'block', paranoia: 1, inbound_threshold: 5, body_bytes: 131072, args: 1000 };

function route(key: string, extra: Partial<AppRoute> = {}): AppRoute {
  return {
    route: key,
    host: key.split('/')[0] ?? key,
    path: '',
    status: 'member',
    why: [],
    routers: [],
    ...extra,
  };
}

function data(extra: Partial<AppsData> = {}): AppsData {
  return {
    enforced: true,
    note: '',
    plan: {
      source: 'traefik',
      hosts: [
        {
          host: 'shop.example.com',
          ambiguous: '',
          base: SETTINGS,
          prefixes: [{ path: '/v2', settings: { ...SETTINGS, paranoia: 3 } }],
          unclean: SETTINGS,
        },
        {
          host: 'amb.example.com',
          ambiguous: 'router x has an explicit priority',
          base: SETTINGS,
          prefixes: [],
          unclean: SETTINGS,
        },
      ],
    },
    discovery: 'ok',
    dokploy: true,
    grace_seconds: 600,
    apps: [
      {
        name: 'shop',
        auto_join: true,
        anchors: ['shop.example.com'],
        routes: ['shop.example.com', 'api.example.com/v2'],
        settings: SETTINGS,
        possible_members: [{ route: 'ip.example.com', backend: '198.51.100.4:80', router: 'ip@docker' }],
      },
    ],
    routes: [
      route('shop.example.com', {
        app: 'shop',
        via: 'anchor',
        why: ['anchor (openwaf.yml)'],
        routers: ['shop@file'],
      }),
      route('api.example.com/v2', {
        app: 'shop',
        via: 'automatic',
        why: ['same Traefik service shop@file'],
        pending: ['mode'],
      }),
      route('both.example.com', {
        status: 'conflict',
        claimants: ['blog', 'shop'],
        why: ['same backend URL x'],
      }),
      route('free.example.com', {
        status: 'none',
        why: ['app option blog on l@docker ignored: blog has auto_join off'],
      }),
    ],
    conflicts: [
      route('both.example.com', {
        status: 'conflict',
        claimants: ['blog', 'shop'],
        why: ['same backend URL x'],
      }),
    ],
    suggestions: [
      {
        id: 'abcdef012345',
        name: 'blog',
        routes: ['blog.example.com', 'www.blog.example.com'],
        why: ['same Dokploy app blog'],
        label_only: ['www.blog.example.com'],
        command: 'openwaf app configure abcdef012345 --name blog',
      },
    ],
    unsupported: [{ router: 'rx@file', rule: 'Host(`rx.example.com`) && PathRegexp(`^/a`)' }],
    ...extra,
  };
}

describe('Apps', () => {
  it('shows members, why, pending loosenings, conflicts and suggestions - with commands, no buttons', async () => {
    fakeBackend({ 'GET /api/apps': data() });
    render(Apps);
    expect(await screen.findByRole('heading', { name: 'Where the settings apply' })).toBeTruthy();
    expect(screen.getByText(/explicit priority/)).toBeTruthy();
    expect(screen.queryByText('Not enforced yet.')).toBeNull();
    expect(screen.getByRole('heading', { name: 'shop' })).toBeTruthy();
    expect(screen.getByText(/same Traefik service shop@file/)).toBeTruthy();
    expect(screen.getByText('openwaf app confirm shop api.example.com/v2')).toBeTruthy();
    expect(screen.getByText('openwaf app configure abcdef012345 --name blog')).toBeTruthy();
    expect(screen.getByText('openwaf app set shop --route ip.example.com')).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Conflicts' })).toBeTruthy();
    expect(screen.getByRole('heading', { name: 'Routes in no app' })).toBeTruthy();
    expect(screen.getByText(/blog has auto_join off/)).toBeTruthy();
    expect(screen.getByText(/Linked only by a Docker \/ Swarm router name/)).toBeTruthy();
    // read-only: the only button is Refresh
    expect(screen.getAllByRole('button').map((b) => b.textContent?.trim())).toEqual(['Refresh']);
  });

  it('says when Traefik could not be read (last-known membership)', async () => {
    fakeBackend({ 'GET /api/apps': data({ discovery: 'unverified: connection refused' }) });
    render(Apps);
    expect(await screen.findByText(/showing the last-known membership/)).toBeTruthy();
  });

  it('renders names from Traefik as text', async () => {
    fakeBackend({
      'GET /api/apps': data({
        suggestions: [{ id: 'x', name: XSS.script, routes: [XSS.img], why: [XSS.svg], command: XSS.img }],
        unsupported: [{ router: XSS.svg, rule: XSS.script }],
      }),
    });
    const { container } = render(Apps);
    await screen.findByRole('heading', { name: 'Where the settings apply' });
    expect(container.textContent).toContain(XSS.img);
    expect(xssRan()).toBe(false);
  });
});
