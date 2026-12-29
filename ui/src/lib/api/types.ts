// SPDX-License-Identifier: Apache-2.0
// Response and request shapes of the backend's REST API (backend/src/openwaf/api.py, service.py, collector.py).
// Every string in here that comes from a log (uri, ua, rule_msg, site, ...) is attacker-controlled: render as text.

export type GlobalMode = 'block' | 'monitor';
export type SiteMode = 'inherit' | 'monitor' | 'block' | 'off';
export type MatchType = 'prefix' | 'exact' | 'regex';
export type IpListName = 'allow' | 'block';
export type LogAction = 'attacks' | 'blocked' | 'monitored' | 'counted' | 'logged' | 'all';
export type StoredAction = 'blocked' | 'monitored' | 'counted' | 'logged';
export type ListName = 'geo' | 'tor' | 'vpn' | 'datacenter' | 'crawlers' | 'relay';
export type RatePreset = 'login' | 'api';
export type RateAction = 'block' | 'count';

export const GLOBAL_MODES: GlobalMode[] = ['block', 'monitor'];
export const SITE_MODES: SiteMode[] = ['inherit', 'monitor', 'block', 'off'];
export const MATCH_TYPES: MatchType[] = ['prefix', 'exact', 'regex'];
export const LOG_ACTIONS: LogAction[] = ['attacks', 'blocked', 'monitored', 'counted', 'logged', 'all'];
/** events.network: the Tor / VPN / datacenter lists (collector.NETWORKS) */
export const LOG_NETWORKS = ['tor', 'vpn', 'datacenter'] as const;
export type LogNetwork = (typeof LOG_NETWORKS)[number];
/** every event category (collector.CATEGORIES; backend/tests/test_event_categories.py compares the two) */
export const EVENT_CATEGORIES = [
  'Rate limit',
  'IP block list',
  'Country block',
  'Direct IP access',
  'Tor',
  'VPN',
  'Datacenter',
  'Access rule',
  'Body limit',
  'Too many fields',
  'Not fully inspected',
  'SQL injection',
  'XSS',
  'Remote code execution',
  'Local file inclusion',
  'Remote file inclusion',
  'PHP injection',
  'Java attack',
  'Session fixation',
  'SSRF',
  'Generic injection',
  'Protocol attack',
  'Scanner',
  'Data leakage',
  'Protocol violation',
  'Other',
] as const;
export const STORED_ACTIONS: StoredAction[] = ['blocked', 'monitored', 'counted', 'logged'];
export const RATE_WINDOWS = [10, 30, 60, 120, 300, 600] as const;
export const RATE_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'] as const;

export interface EngineStatus {
  result: string; // started | reloaded | invalid | error | unknown
  time?: number;
  checksum?: string;
  message?: string;
}

export interface ListState {
  available?: boolean;
  updated?: number; // unix time of the last successful download
  entries?: number;
  error?: string;
  /**
   * The last update changed the list too much: it is held, the list in use is kept and the next download is checked
   * again (a normal one applies by itself).
   */
  refused?: {
    time: number;
    /** first held (unix time; a hold ends when an update applies) */
    since?: number;
    reason: string;
    /** SHA-256 of the held list (the country database: of its held download) - an accept is bound to it */
    sha256?: string;
    /** why it is held, readable ("IPv4: added /8, more than the limit of ...") */
    problem?: string;
    /** what it changes, readable ("IPv6: added ~1.1 x /29 (0.065% of the list), ...; entries: ...") */
    summary?: string;
    /** tor / vpn / datacenter in monitor mode use the held list (it only logs); block mode never does */
    used_by_monitor?: boolean;
    /** monitor mode may use it (it passed the entry rule) */
    monitor?: boolean;
    /** age of the list in use (seconds) the check used, frozen while held */
    age?: number;
    /** it adds more than the hard limit (four /8s / a /20): accepting it needs an explicit extra confirmation */
    beyond_hard_cap?: boolean;
  };
  source?: string;
  version?: string;
  source_info?: { title: string; credit: string; license: string; link: string } | null;
}

export interface ListsAuto {
  enabled: boolean;
  interval: number;
  jitter: number;
  last_run?: number;
  next_run?: number;
  ok?: boolean;
  error?: string;
  lists?: string[];
  changed?: string[];
  applied?: boolean;
}

/** The update notice (`openwaf serve` asks GitHub once a day, "Check now" on demand; the backend installs nothing:
 * the admin runs deploy/upgrade.sh on the host). */
export interface UpdateStatus {
  /** openwaf.yml `update_check` (false: no request is made, nothing else is reported) */
  enabled: boolean;
  /** why it is not checking although not switched off: "config_invalid" (openwaf.yml could not be read) */
  reason?: string;
  /** the running version ("0+unknown" for a development build) */
  current: string;
  latest?: string;
  update_available?: boolean;
  release_url?: string;
  published_at?: string;
  checked_at?: number;
  next_check?: number;
  /** the last check got an answer */
  ok?: boolean;
  /** why the last check could not check (rate limit, offline, ...) */
  error?: string;
  note?: string;
  /** the host command that upgrades (the UI builds its own from `latest`) */
  upgrade_command?: string;
}

/** POST /api/update/check ("Check now"): `checked` false = no request (off, or `retry_after` s of cooldown). */
export interface UpdateCheckResult {
  checked: boolean;
  retry_after?: number;
  update: UpdateStatus;
}

export interface Status {
  engine: EngineStatus;
  config_file: string;
  config_error: string;
  collector: { last_run?: number; events?: number; blocked_24h?: number };
  lists: Record<string, ListState>;
  lists_auto: ListsAuto;
  update?: UpdateStatus;
  warnings: string[];
  mode?: GlobalMode;
  paranoia?: number;
  inbound_threshold?: number;
  sites?: Record<string, SiteMode>;
  counts?: {
    ip_allow: number;
    ip_block: number;
    exclusions: number;
    access_rules: number;
    url_allow: number;
    custom_rules: boolean;
  };
  rules_in_sync?: boolean;
  /** An engine key is set (per-app label settings can apply); never the key itself. */
  engine_key?: boolean;
}

export interface SiteConfig {
  mode: SiteMode;
  paranoia: number;
  inbound_threshold: number;
  aliases: string[];
}

export interface Exclusion {
  rules: string[];
  target: string;
  site: string;
  path: string;
  match: MatchType;
  comment: string;
}

export interface RateLimit {
  name: string;
  enabled: boolean;
  site: string;
  path: string;
  match: MatchType;
  methods: string[];
  count_static: boolean;
  limit: number;
  window: number;
  action: RateAction;
  penalty: number;
  status: number;
  /** The engine collection of the rule's counters (assigned by OpenWAF). */
  collection?: string;
}

export interface LabelsPolicy {
  allowed: boolean;
  stricter_only: boolean;
  exclude_rules: string[];
}

export interface Config {
  mode: GlobalMode;
  paranoia: number;
  inbound_threshold: number;
  deny_status: number;
  block_direct_ip: boolean;
  ip_allow: string[];
  ip_block: string[];
  network_exempt_paths: string[];
  access_rules: Record<string, unknown>[];
  url_allow: Record<string, unknown>[];
  countries: {
    mode: 'off' | 'block' | 'allow';
    list: string[];
    database: string;
    sites: Record<string, Record<string, unknown>>;
  };
  anon: {
    tor: string;
    vpn: string;
    datacenter: string;
    allow_crawlers: boolean;
    allow_relay: boolean;
    paths: string[];
    exempt_sites: string[];
    status: number;
  };
  exclusions: Exclusion[];
  custom_rules: string;
  sites: Record<string, SiteConfig>;
  rate_limits: RateLimit[];
  labels: LabelsPolicy;
  logs: { days: number; max_mb: number; low_score: boolean };
}

export interface LabelSettings {
  mode?: string;
  paranoia?: number;
  exclude_rules?: string[];
  fail_open?: boolean;
  skip_static_files?: boolean;
}

export interface ChainLabels {
  inspected_by: string;
  settings_from: string[];
  requested: LabelSettings;
  applied: LabelSettings;
  ignored: { setting: string; value: unknown; reason: string }[];
}

/** One Traefik router of a discovered host (Traefik reports one per entrypoint, e.g. web + websecure). */
export interface DiscoveredRouter {
  name: string;
  provider?: string;
  entrypoints: string[];
  status?: string;
  middlewares: string[];
  inspected: boolean | null; // null: the OpenWAF middlewares could not be read
  inspected_by: string;
  mode: string; // block | monitor | off, "none" when not inspected, "unknown"
  labels?: ChainLabels; // per-app settings from the router's own settingsOnly middlewares
  priority?: number; // Traefik's: explicit, else the rule's length
  covers_host?: boolean; // a plain Host() rule: matches every request for its hosts
  rule?: string; // routers without a fixed host only
  kind?: string; // HostRegexp | path | catch-all | other
  internal?: boolean; // Traefik's own router: does not count
}

export interface TcpRouter {
  name: string;
  provider: string;
  rule: string;
  entrypoints: string[];
  status: string;
}

/** An uninspected router without a fixed host that can take a host's requests on an entrypoint. */
export interface CatchAll {
  router: string;
  entrypoint: string;
  reason: string; // "no router on the entrypoint" | "higher priority than <router>"
}

/** A discovered host with all its routers and a worst-case summary. */
export interface DiscoveredSite {
  host: string;
  auto_domain: boolean; // *.sslip.io / *.traefik.me / *.nip.io (Dokploy's generated domains)
  config_mode: string; // the mode openwaf.yml gives the host
  inspected: 'yes' | 'partial' | 'no' | 'unknown';
  uninspected_routers: string[];
  uninspected_catch_all: CatchAll[]; // uninspected routers without a fixed host that can take its requests
  mode: string; // the inspected routers' mode, "mixed" or "none"
  modes: Record<string, number>;
  routers: DiscoveredRouter[];
}

/** An OpenWAF middleware in Traefik with its own options (reported once, not per router). */
export interface OpenWafMiddleware {
  provider: string;
  settings_only: boolean;
  waf_url?: string;
  fail_open?: boolean;
  error_status?: number;
  timeout_millis?: number;
  max_body_bytes?: number;
  skip_static_files?: boolean;
  engine_key_file?: string;
  inline_engine_key?: boolean;
  settings: LabelSettings;
  routers: number;
  ignored?: { setting: string; value: unknown; reason: string }[]; // its own settings the engine ignores
}

export interface Sites {
  global_mode: GlobalMode;
  configured: Record<string, SiteConfig>;
  discovered: DiscoveredSite[];
  discovery: string; // off | ok | error: ...
  middlewares: Record<string, OpenWafMiddleware>;
  unhosted_routers: DiscoveredRouter[];
  tcp_routers: TcpRouter[];
  labels_policy: LabelsPolicy;
}

// ---------------------------------------------------------------- apps (membership only: not enforced yet)
export interface AppRouteSettings {
  mode: string;
  paranoia: number;
  inbound_threshold: number;
  body_bytes: number;
  args: number;
}

export interface AppRoute {
  route: string; // host or host/path
  host: string;
  path: string;
  status: 'member' | 'conflict' | 'none';
  app?: string;
  via?: string; // anchor | file option | automatic
  why: string[];
  claimants?: string[];
  routers: string[];
  stale?: boolean;
  own?: AppRouteSettings;
  settings?: AppRouteSettings;
  pending?: string[];
}

export interface AppEntry {
  name: string;
  auto_join: boolean;
  anchors: string[];
  routes: string[];
  settings: AppRouteSettings;
  possible_members: { route: string; backend: string; router: string }[];
}

export interface AppSuggestion {
  id: string;
  name: string;
  routes: string[];
  why: string[];
  route_reasons?: Record<string, string[]>;
  label_only?: string[];
  command: string;
}

export interface AppHostPlan {
  host: string;
  ambiguous: string;
  base: AppRouteSettings;
  prefixes: { path: string; settings: AppRouteSettings }[];
  unclean: AppRouteSettings;
}

export interface Apps {
  plan?: { source: string; hosts: AppHostPlan[] };
  enforced: boolean;
  note: string;
  discovery: string;
  dokploy: boolean;
  grace_seconds: number;
  apps: AppEntry[];
  routes: AppRoute[];
  conflicts: AppRoute[];
  suggestions: AppSuggestion[];
  unsupported: { router: string; rule: string }[];
}

export interface LogEvent {
  id: number;
  time: string;
  ts: number;
  site: string;
  ip: string;
  country: string;
  method: string;
  uri: string;
  /** The engine's answer: the visitor's status when `action` is blocked; for other actions usually 200 = passed
   * on to the app, whose own answer is not logged (a 4xx here means the request never reached the app). */
  status: number;
  action: StoredAction;
  category: string;
  rule_id: string;
  rule_msg: string;
  score: number;
  ua: string;
  unique_id: string;
  /** tor | vpn | datacenter (comma-separated if several), "" = none */
  network: string;
  /** network, country or IP list rules the request also hit: the category is the attack when there was one */
  tags: string[];
}

export interface RuleMessage {
  id: string;
  msg: string;
  data: string;
  severity: string;
  tags: string[];
  file: string;
  match: string;
  pl: string;
}

export interface Suggestion {
  rules: string[];
  site: string;
  path: string;
  match: MatchType;
  target: string;
  command: string;
  note: string;
}

export interface EventExplain extends LogEvent {
  type: 'event';
  rule_ids?: string;
  request?: Record<string, unknown>; // as ModSecurity logged it (request_line, headers, body)
  messages?: RuleMessage[];
  targets?: string[];
  suggested_exclusions: Suggestion[];
}

export interface IpExplain {
  type: 'ip';
  ip: string;
  country: string;
  in_ip_allow: string[];
  in_ip_block: string[];
  events: LogEvent[];
}

export type Explain = EventExplain | IpExplain;

export interface StatsBucket {
  ts: number;
  blocked: number;
  monitored: number;
  counted: number;
  logged: number;
}

export interface Stats {
  since: number;
  until: number;
  bucket: number;
  totals: Record<StoredAction, number>;
  series: StatsBucket[];
  top_rules: { rule_id: string; rule_msg: string; count: number }[];
  top_ips: { ip: string; country: string; count: number }[];
  top_countries: { country: string; count: number }[];
  top_sites: { site: string; count: number }[];
  top_categories: { category: string; count: number }[];
  top_networks: { network: string; count: number }[];
}

export interface AuditEntry {
  time: string;
  ts: number;
  interface: string;
  actor: string;
  command: string;
  arguments: Record<string, unknown>;
  result: Record<string, unknown>;
}

export interface ApplyOutcome {
  ok: boolean;
  result: string;
  message: string;
  checksum: string;
  changed: string[];
  rolled_back: boolean;
  rollback_result: string;
  rate_state_saved: boolean;
}

/** The answer to a change: a preview (`dry_run`) or the applied change. */
export interface ChangeResult {
  ok: boolean;
  change: unknown;
  dry_run?: boolean;
  diff?: string;
  files?: Record<string, number>;
  apply?: Partial<ApplyOutcome>;
  warnings?: string[];
  /** Dry run: openwaf.yml as previewed - sent back as `expect` with the real change. */
  config_hash?: string;
}

export interface ApplyPreview {
  ok: boolean;
  dry_run: true;
  changed: string[];
  config_hash: string;
}

export interface ValidateResult {
  ok: boolean;
  files?: Record<string, number>;
  errors?: string[];
  error?: string;
}

export interface CanaryResult {
  ok: boolean;
  status?: number;
  message?: string;
  error?: string;
  url?: string;
  host?: string;
  host_source?: string;
  host_mode?: string;
}

export interface ListsUpdateResult {
  ok: boolean;
  lists: Record<string, { updated?: boolean | number; entries?: number; error?: string }>;
  apply?: Record<string, unknown>;
}

export interface ExclusionInput {
  rules: string[] | string;
  site?: string;
  path?: string;
  match?: MatchType;
  target?: string;
  comment?: string;
}

export interface SiteInput {
  mode?: SiteMode;
  paranoia?: number;
  inbound_threshold?: number;
}

export type RateLimitInput = Partial<RateLimit> & { name: string; limit: number; replace?: boolean };

export interface LabelsInput {
  allowed?: boolean;
  stricter_only?: boolean;
  exclude_rules?: string[];
}

export interface LogFilter {
  site?: string;
  ip?: string;
  action?: LogAction;
  rule_id?: string;
  category?: string;
  network?: LogNetwork | '';
  hours?: number;
  limit?: number;
}
