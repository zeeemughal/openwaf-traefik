// SPDX-License-Identifier: Apache-2.0
// A fake backend for component tests: routes "METHOD /api/path" (query ignored) to JSON answers.
import { vi } from 'vitest';

export interface Call {
  method: string;
  url: string;
  path: string;
  query: URLSearchParams;
  headers: Record<string, string>;
  body: unknown;
  init: RequestInit;
}

type Answer = unknown | ((call: Call) => unknown);

export class Reply {
  constructor(
    readonly status: number,
    readonly body: unknown,
  ) {}
}

export function fakeBackend(routes: Record<string, Answer>) {
  const calls: Call[] = [];
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = String(input);
    const parsed = new URL(url, 'http://ui.test');
    const call: Call = {
      method: init.method ?? 'GET',
      url,
      path: parsed.pathname,
      query: parsed.searchParams,
      headers: (init.headers ?? {}) as Record<string, string>,
      body: typeof init.body === 'string' ? JSON.parse(init.body) : undefined,
      init,
    };
    calls.push(call);
    const key = `${call.method} ${decodeURIComponent(call.path)}`;
    if (!(key in routes)) return new Response(JSON.stringify({ detail: 'Not Found' }), { status: 404 });
    const route = routes[key];
    let answer = typeof route === 'function' ? (route as (c: Call) => unknown)(call) : route;
    let status = 200;
    if (answer instanceof Reply) {
      status = answer.status;
      answer = answer.body;
    }
    return new Response(JSON.stringify(answer), { status, headers: { 'Content-Type': 'application/json' } });
  });
  vi.stubGlobal('fetch', fetchMock);
  return { calls, fetchMock };
}

/** Text that would run script if it were ever rendered as HTML. */
export const XSS = {
  script: '<script>window.__xss = "script"</script>',
  img: '<img src=x onerror="window.__xss = \'img\'">',
  svg: '<svg onload="window.__xss = \'svg\'"></svg>',
};

export function xssRan(): boolean {
  return (window as unknown as { __xss?: string }).__xss !== undefined;
}
