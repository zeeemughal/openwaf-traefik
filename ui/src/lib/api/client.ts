// SPDX-License-Identifier: Apache-2.0
// The one place that talks to the backend's REST API. Same origin only (`/api/...`, proxied by the UI container's
// nginx), bearer token from the session, never cached, never logged. A 401 ends the session.
import type {
  ApplyOutcome,
  Apps,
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
  UpdateCheckResult,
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
  /** Reads (GET) give up after this long, so a stalled backend or proxy cannot leave a page loading for ever.
   * Changes have no limit: apply and list downloads can take a while, and giving up would not undo them. */
  readTimeoutMs?: number;
}

export const READ_TIMEOUT_MS = 30_000;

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

/**
 * How a change is sent: `dryRun` previews it (nothing saved); `expect` is the preview's `config_hash` - the backend
 * then refuses the real change (409, `stale_preview`) if openwaf.yml changed since that preview.
 */
export interface ChangeOptions {
  dryRun?: boolean;
  expect?: string;
}

const changeQuery = ({ dryRun = false, expect }: ChangeOptions = {}): Query =>
  dryRun ? { dry_run: true } : { expect };

export function createApi(options: ApiOptions) {
  const doFetch = options.fetch ?? ((input: RequestInfo | URL, init?: RequestInit) => fetch(input, init));

  async function request<T>(method: string, path: string, opts: RequestOptions = {}): Promise<T> {
    const token = opts.token ?? options.getToken();
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (token) headers.Authorization = `Bearer ${token}`;
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    const timeout = method === 'GET' ? (options.readTimeoutMs ?? READ_TIMEOUT_MS) : 0;
    const abort = new AbortController();
    const timer = timeout ? setTimeout(() => abort.abort(), timeout) : undefined;
    const timedOut = () =>
      new ApiError(0, {
        error: `no answer from the backend within ${Math.round(timeout / 1000)} s - try again`,
      });
    let response: Response;
    let text: string;
    try {
      try {
        response = await doFetch(withQuery(path, opts.query), {
          method,
          headers,
          body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
          cache: 'no-store',
          credentials: 'omit',
          redirect: 'error',
          referrerPolicy: 'no-referrer',
          signal: abort.signal,
        });
      } catch {
        if (abort.signal.aborted) throw timedOut();
        throw new ApiError(0, { error: 'network error: the UI container or the backend is not reachable' });
      }
      try {
        text = await response.text(); // the body can stall too
      } catch {
        if (abort.signal.aborted) throw timedOut();
        throw new ApiError(0, { error: 'network error: the answer was cut off' });
      }
    } finally {
      clearTimeout(timer);
    }
    let body: unknown = null;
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
    /** Checks a token before it is stored (sign-in). */
    checkToken: (token: string) => request<Status>('GET', '/api/status', { token }),

    // ---------------------------------------------------------------- read
    status: () => get<Status>('/api/status'),
    config: () => get<Config>('/api/config'),
    sites: () => get<Sites>('/api/sites'),
    apps: () => get<Apps>('/api/apps'),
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
    /** "Check now": asks GitHub for the latest release (at most once a minute; nothing is installed). */
    checkUpdate: () => request<UpdateCheckResult>('POST', '/api/update/check'),

    // ---------------------------------------------------------------- changes (dryRun = preview only)
    applyPreview: () => request<ApplyPreview>('POST', '/api/apply', { query: { dry_run: true } }),
    apply: (opts: ChangeOptions = {}) =>
      request<ApplyOutcome>('POST', '/api/apply', { query: changeQuery(opts) }),
    setMode: (mode: GlobalMode, opts: ChangeOptions = {}) =>
      request<ChangeResult>('PUT', '/api/mode', { body: { mode }, query: changeQuery(opts) }),
    setSite: (host: string, site: SiteInput, opts: ChangeOptions = {}) =>
      request<ChangeResult>('PUT', apiPath('sites', host), { body: site, query: changeQuery(opts) }),
    removeSite: (host: string, opts: ChangeOptions = {}) =>
      request<ChangeResult>('DELETE', apiPath('sites', host), { query: changeQuery(opts) }),
    addIp: (list: IpListName, ip: string, opts: ChangeOptions = {}) =>
      request<ChangeResult>('POST', apiPath('ip', list), { body: { ip }, query: changeQuery(opts) }),
    // what is removed goes in the query string: a CIDR's or a name's "/" would be %2F in the path, which the WAF
    // engine refuses (404) - the dashboard may be behind it
    removeIp: (list: IpListName, ip: string, opts: ChangeOptions = {}) =>
      request<ChangeResult>('DELETE', apiPath('ip', list), { query: { ip, ...changeQuery(opts) } }),
    addExclusion: (exclusion: ExclusionInput, opts: ChangeOptions = {}) =>
      request<ChangeResult>('POST', '/api/exclusions', { body: exclusion, query: changeQuery(opts) }),
    /** `expected`: the exclusion shown at `index` - refused if another one is there now. */
    removeExclusion: (index: number, opts: ChangeOptions = {}, expected?: ExclusionInput) =>
      request<ChangeResult>('DELETE', apiPath('exclusions', index), {
        query: changeQuery(opts),
        body: expected,
      }),
    setCustomRules: (rules: string, opts: ChangeOptions = {}) =>
      request<ChangeResult>('PUT', '/api/custom-rules', { body: { rules }, query: changeQuery(opts) }),
    addRateLimit: (rule: RateLimitInput, opts: ChangeOptions = {}) =>
      request<ChangeResult>('POST', '/api/rate-limits', { body: rule, query: changeQuery(opts) }),
    addRatePreset: (preset: RatePreset, site = '', opts: ChangeOptions = {}) =>
      request<ChangeResult>('POST', apiPath('rate-limits', 'presets', preset), {
        body: { site },
        query: changeQuery(opts),
      }),
    removeRateLimit: (name: string, opts: ChangeOptions = {}) =>
      request<ChangeResult>('DELETE', '/api/rate-limits', { query: { name, ...changeQuery(opts) } }),
    setLabels: (labels: LabelsInput, opts: ChangeOptions = {}) =>
      request<ChangeResult>('PUT', '/api/labels', { body: labels, query: changeQuery(opts) }),
    /**
     * `force` downloads again even when unchanged; `acceptLargeChange` applies the named lists the safety check
     * refused (only on an explicit admin decision - never to make an error go away).
     */
    /** An accept applies only the held list with `expectedSha256` (the one the admin reviewed). */
    updateLists: (
      names?: ListName[],
      force = false,
      acceptLargeChange = false,
      beyondHardCap = false,
      expectedSha256 = '',
    ) =>
      request<ListsUpdateResult>('POST', '/api/lists/update', {
        body: {
          names: names ?? null,
          force,
          accept_large_change: acceptLargeChange,
          beyond_hard_cap: beyondHardCap,
          expected_sha256: expectedSha256,
        },
      }),
  };
}

export type Api = ReturnType<typeof createApi>;
