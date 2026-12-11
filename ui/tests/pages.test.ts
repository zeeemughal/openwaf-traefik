// SPDX-License-Identifier: Apache-2.0
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { describe, expect, it } from 'vitest';
import App from '../src/App.svelte';
import { session } from '../src/lib/session.svelte';
import IpLists from '../src/pages/IpLists.svelte';
import Login from '../src/pages/Login.svelte';
import RateLimits from '../src/pages/RateLimits.svelte';
import { fakeBackend, Reply } from './helpers';

const CONFIG = { ip_allow: ['198.51.100.7'], ip_block: ['203.0.113.0/24'], exclusions: [] };

describe('Login', () => {
  it('rejects a wrong token and stores a right one in the session', async () => {
    fakeBackend({
      'GET /api/status': (call: { headers: Record<string, string> }) =>
        call.headers.Authorization === 'Bearer right-token-0123456789'
          ? { engine: { result: 'reloaded' } }
          : new Reply(401, { detail: 'unauthorized' }),
    });
    render(Login);
    const input = screen.getByLabelText('API token');
    await fireEvent.input(input, { target: { value: 'wrong-token-0123456789' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    expect(await screen.findByText('not signed in (wrong or expired token)')).toBeTruthy();
    expect(session.signedIn).toBe(false);
    await fireEvent.input(input, { target: { value: 'right-token-0123456789' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    await waitFor(() => expect(session.signedIn).toBe(true));
    expect(sessionStorage.getItem('openwaf.token')).toBe('right-token-0123456789');
    session.signOut();
  });
});

describe('IP lists', () => {
  it('adds a block entry: dry run first, then the change', async () => {
    const { calls } = fakeBackend({
      'GET /api/config': CONFIG,
      'POST /api/ip/block': (call: { query: URLSearchParams }) =>
        call.query.get('dry_run')
          ? { ok: true, dry_run: true, config_hash: 'h', diff: '+- 192.0.2.1\n', change: {} }
          : { ok: true },
    });
    render(IpLists);
    expect(await screen.findByText('203.0.113.0/24')).toBeTruthy();
    await fireEvent.input(screen.getByLabelText('IP or CIDR'), { target: { value: '192.0.2.1' } });
    await fireEvent.click(screen.getByRole('button', { name: 'Preview change' }));
    const dialog = await screen.findByRole('dialog');
    expect(await within(dialog).findByText('+- 192.0.2.1')).toBeTruthy();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Apply change' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    const posts = calls.filter((c) => c.method === 'POST');
    expect(posts.map((c) => c.url)).toEqual(['/api/ip/block?dry_run=true', '/api/ip/block?expect=h']); // bound
    expect(posts[1]?.body).toEqual({ ip: '192.0.2.1' });
  });

  it('removing an entry asks first (in-page) and sends the encoded CIDR', async () => {
    const { calls } = fakeBackend({
      'GET /api/config': CONFIG,
      'DELETE /api/ip/block/203.0.113.0/24': {
        ok: true,
        dry_run: true,
        config_hash: 'h',
        diff: '-- 203.0.113.0/24\n',
        change: {},
      },
    });
    render(IpLists);
    await fireEvent.click(await screen.findByRole('button', { name: 'Remove 203.0.113.0/24' }));
    const dialog = await screen.findByRole('dialog');
    await fireEvent.click(await within(dialog).findByRole('button', { name: 'Remove' }));
    await waitFor(() => expect(calls.filter((c) => c.method === 'DELETE')).toHaveLength(2));
    expect(calls.filter((c) => c.method === 'DELETE')[1]?.url).toBe(
      '/api/ip/block/203.0.113.0%2F24?expect=h',
    );
  });
});

describe('App', () => {
  it('a 401 from any page returns to the sign-in form', async () => {
    fakeBackend({
      'GET /api/status': new Reply(401, { detail: 'unauthorized' }),
      'GET /api/stats': new Reply(401, { detail: 'unauthorized' }),
    });
    session.signIn('stale-token-0123456789');
    render(App);
    expect(await screen.findByLabelText('API token')).toBeTruthy();
    expect(screen.getByText(/session ended/)).toBeTruthy();
    expect(sessionStorage.getItem('openwaf.token')).toBeNull();
  });
});

describe('Rate limits', () => {
  it('editing a rule sends only rule fields (no list index) with replace', async () => {
    const rule = {
      index: 0,
      name: 'API',
      enabled: true,
      site: '',
      path: '/api/',
      match: 'prefix',
      methods: [],
      count_static: true,
      limit: 300,
      window: 60,
      action: 'block',
      penalty: 0,
      status: 429,
      collection: 'session',
    };
    const { calls } = fakeBackend({
      'GET /api/rate-limits': { rules: [rule] },
      'POST /api/rate-limits': { ok: true, dry_run: true, config_hash: 'h', diff: '', change: {} },
    });
    render(RateLimits);
    await fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Preview change' }));
    await waitFor(() => expect(calls.some((c) => c.method === 'POST')).toBe(true));
    const body = calls.find((c) => c.method === 'POST')?.body as Record<string, unknown>;
    expect(body).not.toHaveProperty('index');
    expect(body).not.toHaveProperty('collection'); // assigned by OpenWAF (the API rejects it)
    expect(body).toMatchObject({ name: 'API', limit: 300, replace: true });
  });
});
