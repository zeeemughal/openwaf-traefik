// SPDX-License-Identifier: Apache-2.0
// The one place that talks to the backend's REST API. Same origin only (`/api/...`, proxied by the UI container's
// nginx), bearer token from the session, never cached, never logged. A 401 ends the session.
import type {
  ApplyOutcome,
  ApplyPreview,
  AuditEntry,
  CanaryResult,
  ChangeResult,
  Config,
  ExclusionInput,
  Explain,
  GlobalMode,
  IpListName,
  LabelsInput,
  ListName,
  ListsUpdateResult,
  LogEvent,
  LogFilter,
  RateLimit,
  RateLimitInput,
  RatePreset,
  SiteInput,
  Sites,
  Stats,
  Status,
  ValidateResult,
} from './types';

/** What the backend answers on errors: OpError results, invalid config, FastAPI validation (422). */
export interface ErrorBody {
  ok?: boolean;
  error?: string;
  errors?: string[];
  detail?: unknown;
  apply?: Partial<ApplyOutcome>;
  [key: string]: unknown;
}

export class ApiError extends Error {
  readonly status: number;
  readonly body: ErrorBody;

  constructor(status: number, body: ErrorBody) {
    super(errorMessage(status, body));
    this.name = 'ApiError';
    this.status = status;
    this.body = body;
  }
}

/** A readable message for an error answer (never includes the request or its token). */
export function errorMessage(status: number, body: ErrorBody): string {
  if (status === 401) return 'not signed in (wrong or expired token)';
  if (typeof body.error === 'string' && body.error) return body.error;
  if (Array.isArray(body.detail)) {
    const parts = body.detail.map((item) => {
      const entry = item as { loc?: unknown[]; msg?: string };
      const where = Array.isArray(entry.loc) ? entry.loc.filter((x) => x !== 'body').join('.') : '';
      return where ? `${where}: ${entry.msg ?? 'invalid'}` : (entry.msg ?? 'invalid');
    });
    return parts.join('; ');
  }
  if (typeof body.detail === 'string') return body.detail;
  if (status === 502 || status === 503 || status === 504) return 'the backend is not reachable';
  return `request failed (HTTP ${status})`;
}

export interface ApiOptions {
  getToken: () => string | null;
  onUnauthorized: () => void;
  fetch?: typeof fetch;
}

type Query = Record<string, string | number | boolean | undefined | null>;

interface RequestOptions {
  query?: Query;
  body?: unknown;
  token?: string; // sign-in check with a token that is not stored yet
}

/** `/api/a/b` with every dynamic segment encoded (hosts, IPs with a /prefix, rate limit names with "/"). */
export function apiPath(...segments: (string | number)[]): string {
  return '/api/' + segments.map((s) => encodeURIComponent(String(s))).join('/');
}

function withQuery(path: string, query?: Query): string {
  if (!query) return path;
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined && value !== null && value !== '') params.set(key, String(value));
  }
  const text = params.toString();
  return text ? `${path}?${text}` : path;
}

const dry = (dryRun: boolean): Query | undefined => (dryRun ? { dry_run: true } : undefined);

export function createApi(options: ApiOptions) {
  const doFetch = options.fetch ?? ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));

  async function request<T>(method: string, path: string, opts: RequestOptions = {}): Promise<T> {
    const token = opts.token ?? options.getToken();
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (token) headers.Authorization = `Bearer ${token}`;
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    let response: Response;
    try {
      response = await doFetch(withQuery(path, opts.query), {
        method,
        headers,
        body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
        cache: 'no-store',
        credentials: 'omit',
        redirect: 'error',
        referrerPolicy: 'no-referrer',
      });
    } catch {
      throw new ApiError(0, { error: 'network error: the UI container or the backend is not reachable' });
    }
    let body: unknown = null;
    const text = await response.text();
    if (text) {
      try {
        body = JSON.parse(text);
      } catch {
        body = { error: `unexpected answer (HTTP ${response.status})` };
      }
    }
    if (!response.ok) {
      if (response.status === 401 && opts.token === undefined) options.onUnauthorized();
      throw new ApiError(response.status, (body as ErrorBody | null) ?? {});
    }
    return body as T;
  }

  const get = <T>(path: string, query?: Query) => request<T>('GET', path, { query });

  return {
    request,

    /** Checks a token before it is stored (sign-in). */
    checkToken: (token: string) => request<Status>('GET', '/api/status', { token }),

    // ---------------------------------------------------------------- read
    status: () => get<Status>('/api/status'),
    config: () => get<Config>('/api/config'),
    sites: () => get<Sites>('/api/sites'),
    logs: async (filter: LogFilter = {}) =>
      (await get<{ events: LogEvent[] }>('/api/logs', { ...filter })).events,
    explain: (key: string) => get<Explain>(apiPath('explain', key)),
    stats: (hours: number) => get<Stats>('/api/stats', { hours }),
    audit: async (n = 200) => (await get<{ entries: AuditEntry[] }>('/api/audit', { n })).entries,
    rateLimits: async () =>
      (await get<{ rules: (RateLimit & { index: number })[] }>('/api/rate-limits')).rules,
    validate: (yaml?: string) =>
      request<ValidateResult>('POST', '/api/validate', yaml === undefined ? {} : { body: { yaml } }),
    test: (url = '', host = '') => request<CanaryResult>('POST', '/api/test', { body: { url, host } }),

    // ---------------------------------------------------------------- changes (dryRun = preview only)
    applyPreview: () => request<ApplyPreview>('POST', '/api/apply', { query: { dry_run: true } }),
    apply: () => request<ApplyOutcome>('POST', '/api/apply'),
    setMode: (mode: GlobalMode, dryRun = false) =>
      request<ChangeResult>('PUT', '/api/mode', { body: { mode }, query: dry(dryRun) }),
    setSite: (host: string, site: SiteInput, dryRun = false) =>
      request<ChangeResult>('PUT', apiPath('sites', host), { body: site, query: dry(dryRun) }),
    removeSite: (host: string, dryRun = false) =>
      request<ChangeResult>('DELETE', apiPath('sites', host), { query: dry(dryRun) }),
    addIp: (list: IpListName, ip: string, dryRun = false) =>
      request<ChangeResult>('POST', apiPath('ip', list), { body: { ip }, query: dry(dryRun) }),
    removeIp: (list: IpListName, ip: string, dryRun = false) =>
      request<ChangeResult>('DELETE', apiPath('ip', list, ip), { query: dry(dryRun) }),
    addExclusion: (exclusion: ExclusionInput, dryRun = false) =>
      request<ChangeResult>('POST', '/api/exclusions', { body: exclusion, query: dry(dryRun) }),
    removeExclusion: (index: number, dryRun = false) =>
      request<ChangeResult>('DELETE', apiPath('exclusions', index), { query: dry(dryRun) }),
    setCustomRules: (rules: string, dryRun = false) =>
      request<ChangeResult>('PUT', '/api/custom-rules', { body: { rules }, query: dry(dryRun) }),
    addRateLimit: (rule: RateLimitInput, dryRun = false) =>
      request<ChangeResult>('POST', '/api/rate-limits', { body: rule, query: dry(dryRun) }),
    addRatePreset: (preset: RatePreset, site = '', dryRun = false) =>
      request<ChangeResult>('POST', apiPath('rate-limits', 'presets', preset), {
        body: { site },
        query: dry(dryRun),
      }),
    removeRateLimit: (name: string, dryRun = false) =>
      request<ChangeResult>('DELETE', apiPath('rate-limits', name), { query: dry(dryRun) }),
    setLabels: (labels: LabelsInput, dryRun = false) =>
      request<ChangeResult>('PUT', '/api/labels', { body: labels, query: dry(dryRun) }),
    updateLists: (names?: ListName[], force = false) =>
      request<ListsUpdateResult>('POST', '/api/lists/update', { body: { names: names ?? null, force } }),
  };
}

export type Api = ReturnType<typeof createApi>;
