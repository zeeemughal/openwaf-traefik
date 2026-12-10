<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import { SITE_MODES, type SiteMode } from '../lib/api/types';
  import type { PendingChange } from '../lib/change';
  import Badge from '../lib/components/Badge.svelte';
  import ChangeHost from '../lib/components/ChangeHost.svelte';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import LabelChain from '../lib/components/LabelChain.svelte';
  import PageHeader from '../lib/components/PageHeader.svelte';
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
    return mode === 'block' ? 'ok' : mode === 'off' ? 'danger' : mode === 'monitor' ? 'warn' : 'neutral';
  }
</script>

<PageHeader title="Sites" description="Mode and paranoia per host, and what the per-app label settings do.">
  {#snippet actions()}<button type="button" onclick={() => sites.reload()}>Refresh</button>{/snippet}
</PageHeader>

{#if sites.error}<ErrorNote message={sites.error} />{/if}

{#if sites.data}
  {@const data = sites.data}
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
                <td class="wrap">{host}</td>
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
    {#if data.discovered.length}
      <div class="table-scroll">
        <table>
          <thead>
            <tr><th>Host</th><th>Router</th><th>Mode</th><th>Per-app settings (labels)</th><th></th></tr>
          </thead>
          <tbody>
            {#each data.discovered as found, i (i)}
              <tr>
                <td class="wrap"><a href={href('logs', '', { site: found.host })}>{found.host}</a></td>
                <td class="wrap">
                  <code>{found.router ?? ''}</code>
                  <div class="muted small">{(found.entrypoints ?? []).join(', ')}</div>
                </td>
                <td><Badge text={found.mode ?? '-'} tone={modeTone(found.mode)} /></td>
                <td>
                  {#if found.labels}<LabelChain chain={found.labels} />{:else}<span class="muted">
                      none
                    </span>{/if}
                </td>
                <td class="actions">
                  <button type="button" onclick={() => edit(found.host)}>Configure</button>
                </td>
              </tr>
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
{/if}

<ChangeHost
  {change}
  ondone={(changed) => {
    change = null;
    if (changed) sites.reload();
  }}
/>

<style>
  .actions {
    white-space: nowrap;
    text-align: right;
  }

  .small {
    font-size: 12px;
  }
</style>
