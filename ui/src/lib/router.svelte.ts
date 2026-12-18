// SPDX-License-Identifier: Apache-2.0
// Hash routes (#/logs, #/explain/<key>): no server-side routing needed, the static server only serves index.html.

export interface Route {
  path: string;
  title: string;
}

export const ROUTES: Route[] = [
  { path: 'overview', title: 'Overview' },
  { path: 'sites', title: 'Sites' },
  { path: 'apps', title: 'Apps' },
  { path: 'logs', title: 'Logs' },
  { path: 'ip-lists', title: 'IP lists' },
  { path: 'exclusions', title: 'Exclusions' },
  { path: 'countries', title: 'Countries & networks' },
  { path: 'custom-rules', title: 'Custom rules' },
  { path: 'rate-limits', title: 'Rate limits' },
  { path: 'settings', title: 'Settings' },
  { path: 'audit', title: 'Audit log' },
];

export interface Location {
  path: string; // first segment, e.g. "logs"
  param: string; // the rest, decoded (e.g. the event id of #/explain/<id>)
  query: URLSearchParams;
}

export function parseHash(hash: string): Location {
  const raw = hash.replace(/^#\/?/, '');
  const [pathPart = '', queryPart = ''] = raw.split('?', 2);
  const [first = '', ...rest] = pathPart.split('/');
  let param = rest.join('/');
  try {
    param = decodeURIComponent(param);
  } catch {
    // keep it as it is
  }
  const known = first === 'explain' || ROUTES.some((r) => r.path === first);
  // eslint-disable-next-line svelte/prefer-svelte-reactivity -- a new Location replaces it; never mutated
  return { path: known ? first : 'overview', param, query: new URLSearchParams(queryPart) };
}

export function href(path: string, param = '', query?: Record<string, string>): string {
  let out = `#/${path}`;
  if (param) out += `/${encodeURIComponent(param)}`;
  if (query) {
    // eslint-disable-next-line svelte/prefer-svelte-reactivity -- local, not state
    const params = new URLSearchParams(Object.entries(query).filter(([, v]) => v !== ''));
    if (params.size) out += `?${params}`;
  }
  return out;
}

class Router {
  location = $state<Location>(parseHash(typeof window === 'undefined' ? '' : window.location.hash));

  constructor() {
    if (typeof window !== 'undefined') {
      window.addEventListener('hashchange', () => {
        this.location = parseHash(window.location.hash);
      });
    }
  }

  go(path: string, param = '', query?: Record<string, string>): void {
    window.location.hash = href(path, param, query);
  }
}

export const router = new Router();
