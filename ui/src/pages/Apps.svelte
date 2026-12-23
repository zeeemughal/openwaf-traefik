<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import type { AppRoute, AppRouteSettings } from '../lib/api/types';
  import Badge from '../lib/components/Badge.svelte';
  import Breakable from '../lib/components/Breakable.svelte';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import Notice from '../lib/components/Notice.svelte';
  import PageHeader from '../lib/components/PageHeader.svelte';
  import RefreshButton from '../lib/components/RefreshButton.svelte';
  import { Resource } from '../lib/resource.svelte';

  // Read-only: apps are created and changed with the CLI, the REST API or MCP (commands shown on the page).
  const apps = new Resource(() => api.apps());

  onMount(() => apps.reload());

  const routesByKey = $derived(new Map((apps.data?.routes ?? []).map((r) => [r.route, r])));
  const others = $derived((apps.data?.routes ?? []).filter((r) => r.status === 'none'));

  function viaTone(route: AppRoute | undefined) {
    if (!route) return 'neutral';
    if (route.stale) return 'warn';
    return route.via === 'anchor' ? 'ok' : 'info';
  }

  function settingsText(settings: AppRouteSettings | undefined): string {
    if (!settings) return '';
    return Object.entries(settings)
      .map(([key, value]) => `${key}=${value}`)
      .join(' · ');
  }
</script>

<PageHeader
  title="Apps"
  description="Groups of routes (host or host + path) that share one configuration, and why each route belongs to its app."
>
  {#snippet actions()}<RefreshButton resources={[apps]} />{/snippet}
</PageHeader>

{#if apps.error}<ErrorNote message={apps.error} />{/if}

{#if apps.data}
  {const data = $derived(apps.data)}
  {#if !data.enforced}
    <Notice tone="warn">
      <strong>Not enforced yet.</strong>
      {data.note} This page is read-only: change apps with <code>openwaf app ...</code>, the REST API or MCP.
    </Notice>
  {/if}
  {#if data.discovery === 'off'}
    <p class="muted">
      Discovery is off (set <code>OPENWAF_TRAEFIK_API</code> on the backend): only the anchors from openwaf.yml
      are listed.
    </p>
  {:else if data.discovery !== 'ok'}
    <Notice tone="warn">Traefik's API: {data.discovery} - showing the last-known membership.</Notice>
  {/if}

  {#if data.plan?.hosts.length}
    <section class="card">
      <h2>Where the settings apply</h2>
      <p class="muted">
        Per host, path by path, the way Traefik routes: the longest route prefix, an unclean path (encoded
        characters, <code>//</code>, dot segments, <code>;</code>) the host's strictest.
        {#if data.plan.source === 'anchors'}
          No fresh routing information from Traefik: every app host gets its strictest settings.
        {/if}
      </p>
      <div class="table-scroll">
        <table>
          <thead><tr><th>Host</th><th>Path</th><th>Settings</th></tr></thead>
          <tbody>
            {#each data.plan.hosts as hp (hp.host)}
              {#if hp.ambiguous}
                <tr>
                  <td><Breakable text={hp.host} /></td>
                  <td><Badge text="all (strictest)" tone="warn" /></td>
                  <td class="wrap">{settingsText(hp.base)} <span class="muted">({hp.ambiguous})</span></td>
                </tr>
              {:else}
                {#each hp.prefixes as prefix (prefix.path)}
                  <tr>
                    <td><Breakable text={hp.host} /></td>
                    <td><code>{prefix.path || '/'}</code></td>
                    <td class="wrap">{settingsText(prefix.settings)}</td>
                  </tr>
                {/each}
              {/if}
            {/each}
          </tbody>
        </table>
      </div>
    </section>
  {/if}

  {#if data.conflicts.length}
    <section class="card">
      <h2>Conflicts</h2>
      <p class="muted">
        Two apps claim these routes: they join neither and get, per setting, the strictest of the apps and
        their own settings. Make one app's claim explicit (an anchor) to resolve it.
      </p>
      <ul class="plain">
        {#each data.conflicts as route (route.route)}
          <li>
            <Breakable text={route.route} /> - claimed by
            {#each route.claimants ?? [] as name, i (name)}{i ? ', ' : ''}<Badge
                text={name}
                tone="warn"
              />{/each}
            <span class="muted">({route.why.join('; ')})</span>
          </li>
        {/each}
      </ul>
    </section>
  {/if}

  {#each data.apps as app (app.name)}
    <section class="card">
      <h2>{app.name}</h2>
      <p class="muted">
        {app.auto_join ? 'Routes on the same backend join automatically' : 'Anchors only'} ·
        {data.enforced ? 'settings' : 'settings once enforced'}: {settingsText(app.settings)}
      </p>
      <div class="table-scroll">
        <table>
          <thead><tr><th>Route</th><th>How</th><th>Why</th><th>Routers</th></tr></thead>
          <tbody>
            {#each app.routes as key (key)}
              {const route = $derived(routesByKey.get(key))}
              <tr>
                <td><Breakable text={key} /></td>
                <td>
                  <Badge
                    text={route?.stale ? `${route.via} (stale)` : (route?.via ?? '')}
                    tone={viaTone(route)}
                  />
                </td>
                <td class="wrap">
                  {route?.why.join('; ')}
                  {#if route?.pending?.length}
                    <div class="pending">
                      Keeps its own stricter {route.pending.join(', ')}. To give it the app's settings:
                      <code>openwaf app confirm {app.name} {key}</code>
                    </div>
                  {/if}
                </td>
                <td class="wrap">{route?.routers.join(', ') || '-'}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
      {#if app.possible_members.length}
        <p class="muted">
          Possible members (the same backend IP right now - IPs change and are reused, so never automatic):
        </p>
        <ul class="plain">
          {#each app.possible_members as item (item.route)}
            <li>
              <Breakable text={item.route} /> - <code>openwaf app set {app.name} --route {item.route}</code>
            </li>
          {/each}
        </ul>
      {/if}
    </section>
  {/each}

  {#if data.suggestions.length}
    <section class="card">
      <h2>Suggested apps</h2>
      <p class="muted">Routes in no app that belong together. Create one with the command shown.</p>
      <ul class="plain">
        {#each data.suggestions as item (item.id)}
          <li>
            <strong>{item.name}</strong>: {item.routes.join(', ')}
            <span class="muted">({item.why.join('; ')})</span>
            {#if item.label_only?.length}
              <div class="pending">
                Linked only by a Docker / Swarm router name (labels can set it): {item.label_only.join(', ')} -
                check that they belong to this app before you create it.
              </div>
            {/if}
            <div><code>{item.command}</code></div>
          </li>
        {/each}
      </ul>
    </section>
  {/if}

  {#if others.length}
    <section class="card">
      <h2>Routes in no app</h2>
      <p class="muted">These follow their host's settings (Sites) or the global settings.</p>
      <ul class="plain">
        {#each others as route (route.route)}
          <li>
            <Breakable text={route.route} />
            {#if route.why.length}<span class="muted">({route.why.join('; ')})</span>{/if}
          </li>
        {/each}
      </ul>
    </section>
  {/if}

  {#if data.unsupported.length}
    <section class="card">
      <h2>Rules that give no route</h2>
      <p class="muted">
        Only <code>Host(...)</code>, ORs of hosts and one <code>PathPrefix</code> form a route.
      </p>
      <ul class="plain">
        {#each data.unsupported as item (item.router)}<li>{item.router}: <code>{item.rule}</code></li>{/each}
      </ul>
    </section>
  {/if}

  {#if !data.apps.length && !data.suggestions.length}
    <p class="empty">No apps yet. Create one: <code>openwaf app set shop --route shop.example.com</code></p>
  {/if}
{/if}

<style>
  .plain {
    list-style: none;
    padding: 0;
    margin: 0;
    display: grid;
    gap: var(--space-2);
  }

  .pending {
    margin-top: var(--space-1);
    color: var(--warn);
  }
</style>
