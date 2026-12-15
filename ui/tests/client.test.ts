// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it, vi } from 'vitest';
import { ApiError, apiPath, createApi, errorMessage } from '../src/lib/api/client';
import { fakeBackend, Reply } from './helpers';

function client(token: string | null = 'secret-token-0123456789') {
  const onUnauthorized = vi.fn();
  const api = createApi({ getToken: () => token, onUnauthorized });
  return { api, onUnauthorized };
}

describe('API client', () => {
  it('gives up on a read that never answers (the page is not left loading), not on a change', async () => {
    vi.useFakeTimers();
    try {
      const pending: { init: RequestInit }[] = [];
      const fetch = ((_url: RequestInfo | URL, init: RequestInit = {}) =>
        new Promise<Response>((_resolve, reject) => {
          pending.push({ init });
          init.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
        })) as typeof globalThis.fetch;
      const api = createApi({ getToken: () => 't', onUnauthorized: vi.fn(), fetch, readTimeoutMs: 5_000 });
      const read = api.status().catch((e: unknown) => e);
      const change = api.apply();
      await vi.advanceTimersByTimeAsync(60_000);
      const error = await read;
      expect(error).toBeInstanceOf(ApiError);
      expect((error as ApiError).message).toBe('no answer from the backend within 5 s - try again');
      expect(pending[1]?.init.signal?.aborted).toBe(false); // the change still waits
      void change;
    } finally {
      vi.useRealTimers();
    }
  });

  it('sends the bearer token, never caches, no cookies, same origin', async () => {
    const { calls } = fakeBackend({ 'GET /api/status': { engine: { result: 'reloaded' } } });
    const { api } = client();
    await api.status();
    const [call] = calls;
    expect(call?.url).toBe('/api/status');
    expect(call?.headers.Authorization).toBe('Bearer secret-token-0123456789');
    expect(call?.init.cache).toBe('no-store');
    expect(call?.init.credentials).toBe('omit');
    expect(call?.init.redirect).toBe('error');
  });

  it('never puts a "/" of a value into the path: CIDRs and rate limit names go in the query string', async () => {
    const { calls } = fakeBackend({
      'DELETE /api/ip/block': { ok: true },
      'DELETE /api/rate-limits': { ok: true },
      'PUT /api/sites/*.example.com': { ok: true },
    });
    const { api } = client();
    await api.removeIp('block', '203.0.113.0/24');
    await api.removeRateLimit('a/b c', { dryRun: true });
    await api.setSite('*.example.com', { mode: 'monitor' });
    expect(calls.map((c) => c.url)).toEqual([
      '/api/ip/block?ip=203.0.113.0%2F24',
      '/api/rate-limits?name=a%2Fb+c&dry_run=true',
      '/api/sites/*.example.com',
    ]);
    expect(calls.every((c) => !c.path.includes('%2F'))).toBe(true);
    expect(apiPath('explain', '../status')).toBe('/api/explain/..%2Fstatus');
  });

  it('previews changes with ?dry_run=true and sends the body as JSON', async () => {
    const { calls } = fakeBackend({ 'POST /api/ip/block': { ok: true, dry_run: true, diff: '+x' } });
    const { api } = client();
    const preview = await api.addIp('block', '203.0.113.7', { dryRun: true });
    expect(preview.diff).toBe('+x');
    await api.addIp('block', '203.0.113.7');
    expect(calls[0]?.query.get('dry_run')).toBe('true');
    expect(calls[1]?.query.has('dry_run')).toBe(false);
    expect(calls[0]?.body).toEqual({ ip: '203.0.113.7' });
    expect(calls[0]?.headers['Content-Type']).toBe('application/json');
  });

  it('sends the preview hash with the real change (?expect=)', async () => {
    const { calls } = fakeBackend({
      'DELETE /api/exclusions/0': { ok: true, change: {} },
      'POST /api/apply': { ok: true },
    });
    const { api } = client();
    await api.removeExclusion(0, { expect: 'a'.repeat(64) }, { rules: ['942100'], site: 'a.example.com' });
    await api.apply({ expect: 'b'.repeat(64) });
    await api.removeExclusion(0);
    expect(calls[0]?.query.get('expect')).toBe('a'.repeat(64));
    expect(calls[0]?.query.has('dry_run')).toBe(false);
    expect(calls[0]?.body).toEqual({ rules: ['942100'], site: 'a.example.com' }); // the exclusion shown
    expect(calls[1]?.query.get('expect')).toBe('b'.repeat(64));
    expect(calls[2]?.url).toBe('/api/exclusions/0');
    expect('request' in api).toBe(false); // no raw request: every change goes through a typed, previewed call
  });

  it('builds log queries without empty filters', async () => {
    const { calls } = fakeBackend({ 'GET /api/logs': { events: [] } });
    await client().api.logs({ site: 'shop.example.com', ip: '', action: 'blocked', hours: 24 });
    expect(calls[0]?.url).toBe('/api/logs?site=shop.example.com&action=blocked&hours=24');
  });

  it('a 401 ends the session, except while checking a new token', async () => {
    fakeBackend({ 'GET /api/status': new Reply(401, { detail: 'unauthorized' }) });
    const { api, onUnauthorized } = client();
    await expect(api.checkToken('wrong-token-000000')).rejects.toBeInstanceOf(ApiError);
    expect(onUnauthorized).not.toHaveBeenCalled();
    await expect(api.status()).rejects.toMatchObject({ status: 401 });
    expect(onUnauthorized).toHaveBeenCalledOnce();
  });

  it('checkToken uses the given token, not the stored one', async () => {
    const { calls } = fakeBackend({ 'GET /api/status': {} });
    await client(null).api.checkToken('new-token-0123456789');
    expect(calls[0]?.headers.Authorization).toBe('Bearer new-token-0123456789');
  });

  it('turns error answers into readable errors with the details', async () => {
    fakeBackend({
      'PUT /api/custom-rules': new Reply(409, {
        ok: false,
        error: 'engine rejected the new rules',
        apply: { rolled_back: true, result: 'invalid', message: 'AH00526' },
      }),
      'POST /api/exclusions': new Reply(422, {
        detail: [{ loc: ['body', 'match'], msg: 'Input should be prefix' }],
      }),
    });
    const { api } = client();
    const rejected = await api.setCustomRules('x').catch((e: ApiError) => e);
    expect(rejected).toBeInstanceOf(ApiError);
    expect((rejected as ApiError).message).toBe('engine rejected the new rules');
    expect((rejected as ApiError).body.apply?.rolled_back).toBe(true);
    await expect(api.addExclusion({ rules: ['1'] })).rejects.toThrow('match: Input should be prefix');
  });

  it('reports network failures and non-JSON answers', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('Failed to fetch')));
    await expect(client().api.status()).rejects.toThrow('network error');
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue(new Response('<html>bad gateway</html>', { status: 502 })),
    );
    await expect(client().api.status()).rejects.toMatchObject({ status: 502 });
  });

  it('never puts the token into error messages', () => {
    expect(errorMessage(401, {})).not.toContain('Bearer');
    expect(errorMessage(503, {})).toBe('the backend is not reachable');
    expect(errorMessage(500, {})).toBe('request failed (HTTP 500)');
  });
});
