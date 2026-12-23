<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import {
    SITE_MODES,
    type DiscoveredRouter,
    type DiscoveredSite,
    type LabelSettings,
    type OpenWafMiddleware,
    type SiteMode,
  } from '../lib/api/types';
  import type { PendingChange } from '../lib/change';
  import Badge from '../lib/components/Badge.svelte';
  import Breakable from '../lib/components/Breakable.svelte';
  import ChangeHost from '../lib/components/ChangeHost.svelte';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import LabelChain from '../lib/components/LabelChain.svelte';
  import Notice from '../lib/components/Notice.svelte';
  import PageHeader from '../lib/components/PageHeader.svelte';
  import RefreshButton from '../lib/components/RefreshButton.svelte';
  import { Resource } from '../lib/resource.svelte';
  import { href } from '../lib/router.svelte';

  const sites = new Resource(() => api.sites());
  let change = $state<PendingChange | null>(null);
  let form = $state({ host: '', mode: 'inherit' as SiteMode, paranoia: 0, inbound_threshold: 0 });

  onMount(() => sites.reload());

  function edit(host: string) {
    const current = sites.data?.configured[host];
    form = {
      host,
      mode: current?.mode ?? 'inherit',
      paranoia: current?.paranoia ?? 0,
      inbound_threshold: current?.inbound_threshold ?? 0,
    };
    document.getElementById('site-form')?.scrollIntoView?.({ block: 'nearest' });
  }

  function save(event: SubmitEvent) {
    event.preventDefault();
    const host = form.host.trim();
    const body = { mode: form.mode, paranoia: form.paranoia, inbound_threshold: form.inbound_threshold };
    change = {
      title: `Settings for ${host}`,
      preview: () => api.setSite(host, body, { dryRun: true }),
      commit: (expect) => api.setSite(host, body, { expect }),
      successText: `${host} saved and applied`,
    };
  }

  function remove(host: string) {
    change = {
      title: `Remove the settings of ${host}`,
      description: `${host} then follows the global settings.`,
      preview: () => api.removeSite(host, { dryRun: true }),
      commit: (expect) => api.removeSite(host, { expect }),
      destructive: true,
      confirmLabel: 'Remove',
      successText: `${host} now follows the global settings`,
    };
  }

  function modeTone(mode: string | undefined) {
    return mode === 'block'
      ? 'ok'
      : mode === 'off' || mode === 'none'
        ? 'danger'
        : mode === 'monitor'
          ? 'warn'
          : 'neutral';
  }

  // hosts whose routers are shown (one row per host; its routers on demand)
  let expanded = $state<Record<string, boolean>>({});

  const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? '' : 's'}`;

  function showSetting(value: unknown): string {
    return Array.isArray(value) ? value.join(',') : String(value);
  }

  /** Per-app settings applied on any router of the host (deduplicated) and how many were ignored. */
  function labelSummary(site: DiscoveredSite): { applied: string[]; ignored: number } {
    const applied: string[] = [];
    let ignored = 0;
    for (const router of site.routers) {
      if (!router.labels) continue;
      for (const [key, value] of Object.entries(router.labels.applied as LabelSettings)) {
        const item = `${key}=${showSetting(value)}`;
        if (!applied.includes(item)) applied.push(item);
      }
      ignored += router.labels.ignored.length;
    }
    return { applied, ignored };
  }

  const unprotected = $derived(
    (sites.data?.discovered ?? []).filter((site) => site.inspected === 'partial' || site.inspected === 'no'),
  );
  const unchecked = $derived(uncheckedUnhosted(sites.data?.unhosted_routers ?? []));

  /** Routers without a fixed host that take requests unchecked (not Traefik's own, not disabled). */
  function uncheckedUnhosted(routers: DiscoveredRouter[]): DiscoveredRouter[] {
    return routers.filter((r) => r.inspected === false && !r.internal && r.status !== 'disabled');
  }

  function modeDetail(site: DiscoveredSite): string {
    return Object.entries(site.modes)
      .map(([mode, count]) => `${mode} ${count}`)
      .join(' · ');
  }

  function middlewareOptions(info: OpenWafMiddleware): string[] {
    if (info.settings_only) {
      return Object.entries(info.settings).map(([key, value]) => `${key}=${showSetting(value)}`);
    }
    const out = [`failOpen=${info.fail_open ? 'true' : 'false'}`];
    if (info.error_status !== undefined) out.push(`errorStatus=${info.error_status}`);
    if (info.timeout_millis !== undefined) out.push(`timeoutMillis=${info.timeout_millis}`);
    if (info.max_body_bytes !== undefined) out.push(`maxBodyBytes=${info.max_body_bytes}`);
    if (info.skip_static_files) out.push('skipStaticFiles=true');
    for (const key of ['mode', 'paranoia', 'exclude_rules'] as const) {
      const value = info.settings[key];
      if (value !== undefined) out.push(`${key}=${showSetting(value)}`);
    }
    return out;
  }
</script>

<PageHeader title="Sites" description="Mode and paranoia per host, and what the per-app label settings do.">
  {#snippet actions()}<RefreshButton resources={[sites]} />{/snippet}
</PageHeader>

{#if sites.error}<ErrorNote message={sites.error} />{/if}

{#if sites.data}
  {const data = $derived(sites.data)}
  <section class="card">
    <h2>Configured sites</h2>
    <p class="muted">
      Global mode: <Badge text={data.global_mode} tone={modeTone(data.global_mode)} />. Hosts not listed here
      use the global settings.
    </p>
    {#if Object.keys(data.configured).length}
      <div class="table-scroll">
        <table>
          <thead>
            <tr><th>Host</th><th>Mode</th><th>Paranoia</th><th>Threshold</th><th>Aliases</th><th></th></tr>
          </thead>
          <tbody>
            {#each Object.entries(data.configured) as [host, site] (host)}
              <tr>
                <td><Breakable text={host} /></td>
                <td><Badge text={site.mode} tone={modeTone(site.mode)} /></td>
                <td>{site.paranoia || 'inherit'}</td>
                <td>{site.inbound_threshold || 'inherit'}</td>
                <td class="wrap">{site.aliases.join(', ')}</td>
                <td class="actions">
                  <button type="button" onclick={() => edit(host)}>Edit</button>
                  <button type="button" onclick={() => remove(host)}>Remove</button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {:else}
      <p class="empty">No per-site settings.</p>
    {/if}
  </section>

  <section class="card" id="site-form">
    <h2>Set a site</h2>
    <form class="form" onsubmit={save}>
      <label>Host <input bind:value={form.host} placeholder="shop.example.com" required /></label>
      <label>
        Mode
        <select bind:value={form.mode}>
          {#each SITE_MODES as m (m)}<option value={m}>{m}</option>{/each}
        </select>
      </label>
      <label>
        Paranoia (0 = inherit)
        <input type="number" min="0" max="4" bind:value={form.paranoia} />
      </label>
      <label>
        Inbound threshold (0 = inherit)
        <input type="number" min="0" max="10000" bind:value={form.inbound_threshold} />
      </label>
      <button class="primary" type="submit" disabled={!form.host.trim()}>Preview change</button>
    </form>
  </section>

  <section class="card">
    <h2>Discovered from Traefik</h2>
    {#if data.discovery === 'off'}
      <p class="muted">Discovery is off (set <code>OPENWAF_TRAEFIK_API</code> on the backend).</p>
    {:else if data.discovery !== 'ok'}
      <ErrorNote message="Traefik discovery: {data.discovery}" />
    {/if}
    {#if unprotected.length || unchecked.length}
      <Notice tone="warn">
        {#if unprotected.length}
          <div>
            <strong>{plural(unprotected.length, 'host')} not fully inspected:</strong>
            {unprotected.map((site) => site.host).join(', ')} – Traefik routers without an OpenWAF middleware can
            take
            {unprotected.length === 1 ? 'its' : 'their'} requests, which are then not checked.
          </div>
        {/if}
        {#if unchecked.length}
          <div>
            <strong>{plural(unchecked.length, 'router')} without a fixed host not inspected:</strong>
            {unchecked.map((r) => `${r.name} (${r.entrypoints.join(', ')})`).join(', ')} – they can take requests
            for any host on their entrypoints.
          </div>
        {/if}
      </Notice>
    {/if}
    {#if data.discovered.length}
      <div class="table-scroll">
        <table class="discovered">
          <thead>
            <tr>
              <th>Host</th><th>Inspected</th><th>Mode</th><th>Per-app settings (labels)</th><th></th>
            </tr>
          </thead>
          <tbody>
            {#each data.discovered as site (site.host)}
              {const labels = $derived(labelSummary(site))}
              {const open = $derived(expanded[site.host] ?? false)}
              <tr class={{ partial: site.inspected !== 'yes' }}>
                <td>
                  <a href={href('logs', '', { site: site.host })}><Breakable text={site.host} /></a>
                  {#if site.auto_domain}<Badge text="auto domain" />{/if}
                </td>
                <td>
                  {#if site.inspected === 'yes'}
                    <Badge
                      text={site.routers.length === 1 ? 'yes' : `all ${site.routers.length} routers`}
                      tone="ok"
                    />
                  {:else if site.inspected === 'partial'}
                    {const names = $derived([
                      ...site.uninspected_routers,
                      ...(site.uninspected_catch_all ?? []).map(
                        (c) => `${c.router} (${c.entrypoint}: ${c.reason})`,
                      ),
                    ])}
                    <Badge text="partial: {plural(names.length, 'router')} not inspected" tone="danger" />
                    <div class="muted small wrap">not inspected: {names.join(', ')}</div>
                  {:else if site.inspected === 'unknown'}
                    <Badge text="unknown" />
                  {:else}
                    <Badge text="not inspected" tone="danger" />
                  {/if}
                </td>
                <td>
                  <Badge text={site.mode} tone={modeTone(site.mode)} />
                  {#if site.mode === 'mixed'}<div class="muted small">{modeDetail(site)}</div>{/if}
                </td>
                <td>
                  {#if labels.applied.length || labels.ignored}
                    <div class="row">
                      {#each labels.applied as item (item)}<Badge text={item} tone="ok" />{/each}
                      {#if labels.ignored}<Badge text="{labels.ignored} ignored" tone="warn" />{/if}
                    </div>
                  {:else}
                    <span class="muted">none</span>
                  {/if}
                </td>
                <td class="actions">
                  <button
                    type="button"
                    aria-expanded={open}
                    aria-controls="routers-{site.host}"
                    onclick={() => (expanded[site.host] = !open)}
                  >
                    {plural(site.routers.length, 'router')}
                  </button>
                  <button type="button" onclick={() => edit(site.host)}>Configure</button>
                </td>
              </tr>
              {#if open}
                <tr class="routers" id="routers-{site.host}">
                  <td colspan="5">
                    <table aria-label="Routers of {site.host}">
                      <thead>
                        <tr>
                          <th>Router</th><th>Entrypoints</th><th>Status</th><th>Inspected</th><th>
                            Mode
                          </th><th>Labels</th>
                        </tr>
                      </thead>
                      <tbody>
                        {#each site.routers as router (router.name)}
                          <tr>
                            <td class="wrap">
                              <code>{router.name}</code>
                              <div class="muted small wrap">
                                {router.middlewares.join(' → ') || 'no middlewares'}
                              </div>
                            </td>
                            <td>{router.entrypoints.join(', ')}</td>
                            <td>{@render status(router.status)}</td>
                            <td>{@render inspection(router)}</td>
                            <td><Badge text={router.mode} tone={modeTone(router.mode)} /></td>
                            <td>
                              {#if router.labels && (router.labels.settings_from.length || router.labels.ignored.length)}
                                <LabelChain chain={router.labels} />
                              {:else}<span class="muted">none</span>{/if}
                            </td>
                          </tr>
                        {/each}
                      </tbody>
                    </table>
                  </td>
                </tr>
              {/if}
            {/each}
          </tbody>
        </table>
      </div>
    {/if}
    <p class="muted small">
      Label policy: {data.labels_policy.allowed ? 'allowed' : 'not allowed'}{data.labels_policy.stricter_only
        ? ', stricter only'
        : ''}{data.labels_policy.exclude_rules.length
        ? `, apps may exclude ${data.labels_policy.exclude_rules.join(', ')}`
        : ''} – change it in <a href={href('settings')}>Settings</a>.
    </p>
  </section>

  {#if (data.unhosted_routers ?? []).length}
    <section class="card">
      <h2>Routers without a fixed host</h2>
      <p class="muted">
        HostRegexp, path-only and catch-all rules, and rules with a negation (<code>!Host(a)</code> serves every
        host but a): they can take requests for any host on their entrypoints (Traefik picks a router by rule
        priority). Traefik's own routers (provider internal) are listed for
        completeness.
      </p>
      <div class="table-scroll">
        <table aria-label="Routers without a fixed host">
          <thead>
            <tr>
              <th>Router</th><th>Kind</th><th>Entrypoints</th><th>Status</th><th>Inspected</th><th>Mode</th>
            </tr>
          </thead>
          <tbody>
            {#each data.unhosted_routers as router (router.name)}
              <tr>
                <td class="wrap">
                  <code>{router.name}</code>
                  <div class="muted small wrap">{router.rule || 'no rule'}</div>
                </td>
                <td>{router.internal ? 'Traefik internal' : router.kind}</td>
                <td>{router.entrypoints.join(', ')}</td>
                <td>{@render status(router.status)}</td>
                <td>{@render inspection(router)}</td>
                <td>
                  <Badge text={router.mode} tone={router.internal ? 'neutral' : modeTone(router.mode)} />
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>
  {/if}

  {#if (data.tcp_routers ?? []).length}
    <section class="card">
      <h2>TCP routers (not inspected by OpenWAF)</h2>
      <p class="muted">
        The plugin sees HTTP requests only: traffic through these routers is never inspected.
      </p>
      <div class="table-scroll">
        <table aria-label="TCP routers">
          <thead><tr><th>Router</th><th>Rule</th><th>Entrypoints</th><th>Status</th></tr></thead>
          <tbody>
            {#each data.tcp_routers as router (router.name)}
              <tr>
                <td class="wrap"><code>{router.name}</code></td>
                <td class="wrap">{router.rule || '-'}</td>
                <td>{router.entrypoints.join(', ')}</td>
                <td>{@render status(router.status)}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>
  {/if}

  {#if Object.keys(data.middlewares ?? {}).length}
    <section class="card">
      <h2>OpenWAF middlewares in Traefik</h2>
      <p class="muted">
        Their own options (e.g. failOpen of the entrypoint middleware) apply to every router they are on –
        they are not per-app settings.
      </p>
      <div class="table-scroll">
        <table>
          <thead><tr><th>Middleware</th><th>Role</th><th>Options</th><th>Routers</th></tr></thead>
          <tbody>
            {#each Object.entries(data.middlewares) as [name, info] (name)}
              <tr>
                <td class="wrap"><code>{name}</code></td>
                <td>{info.settings_only ? 'settings only' : 'inspects'}</td>
                <td>
                  <div class="row">
                    {#each middlewareOptions(info) as option (option)}
                      <Badge text={option} tone={option === 'failOpen=true' ? 'warn' : 'neutral'} />
                    {/each}
                    {#if info.inline_engine_key}<Badge
                        text="inline engineKey (refused)"
                        tone="danger"
                      />{:else if !info.settings_only && !info.engine_key_file}<Badge
                        text="no engineKeyFile"
                        tone="danger"
                      />{/if}
                  </div>
                  {#each info.ignored ?? [] as ignored, i (i)}
                    <div class="ignored">
                      <Badge text="ignored" tone="warn" />
                      <code>{ignored.setting}={showSetting(ignored.value)}</code>
                      <span class="muted">{ignored.reason}</span>
                    </div>
                  {/each}
                </td>
                <td>{info.routers}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    </section>
  {/if}
{/if}

{#snippet status(value: string | undefined)}
  <Badge
    text={value || 'unknown'}
    tone={value === 'enabled' ? 'ok' : value === 'disabled' ? 'neutral' : value ? 'warn' : 'neutral'}
  />
{/snippet}

{#snippet inspection(router: DiscoveredRouter)}
  {#if router.inspected === null}<Badge text="unknown" />{:else if router.inspected}<code>
      {router.inspected_by}
    </code>{:else}<Badge text="not inspected" tone={router.internal ? 'neutral' : 'danger'} />{/if}
{/snippet}

<ChangeHost
  {change}
  ondone={(changed) => {
    change = null;
    if (changed) sites.reload();
  }}
/>

<style>
  /* the row's buttons sit side by side, and stack when the table is narrow (no clipped button) */
  .actions {
    text-align: right;
  }

  .actions button {
    white-space: nowrap;
    margin: 0 0 var(--space-1) var(--space-1);
  }

  .small {
    font-size: 12px;
  }

  .ignored {
    margin-top: 4px;
    font-size: 13px;
  }

  tr.partial > td:first-child {
    box-shadow: inset 3px 0 0 var(--danger);
  }

  tr.routers > td {
    background: var(--surface-2);
    padding: 4px 8px 10px 24px;
  }

  tr.routers table th,
  tr.routers table td {
    border-bottom-color: var(--border);
  }
</style>
