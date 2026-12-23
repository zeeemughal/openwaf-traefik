<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Why a request was blocked (or what an IP did), and the narrowest exclusion if it was a false positive. -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import type { EventExplain, IpListName, Suggestion } from '../lib/api/types';
  import type { PendingChange } from '../lib/change';
  import ActionBadge from '../lib/components/ActionBadge.svelte';
  import ChangeHost from '../lib/components/ChangeHost.svelte';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import EventTable from '../lib/components/EventTable.svelte';
  import Notice from '../lib/components/Notice.svelte';
  import PageHeader from '../lib/components/PageHeader.svelte';
  import { pretty, visible } from '../lib/format';
  import { Resource } from '../lib/resource.svelte';
  import { href, router } from '../lib/router.svelte';
  import { exclusionFromSuggestion } from '../lib/suggestion';

  let { key = router.location.param }: { key?: string } = $props();
  const explained = new Resource(() => api.explain(key));
  let change = $state<PendingChange | null>(null);

  onMount(() => explained.reload());

  function addExclusion(event: EventExplain, suggestion: Suggestion) {
    const body = exclusionFromSuggestion(suggestion, event.unique_id || String(event.id));
    change = {
      title: 'Add exclusion',
      // the path, site and target come from the attacker's request: invisible / bidi characters made visible
      description: visible(
        `Rules ${body.rules.toString()} will no longer apply to ${body.target || 'any variable'} on ${body.path} of ${body.site || 'all sites'}. Only do this if the request was legitimate.`,
      ),
      preview: () => api.addExclusion(body, { dryRun: true }),
      commit: (expect) => api.addExclusion(body, { expect }),
      successText: 'Exclusion added and applied',
    };
  }

  function listIp(list: IpListName, ip: string) {
    change = {
      title: list === 'block' ? `Block ${ip}` : `Allow ${ip}`,
      description:
        list === 'block'
          ? `Every request from ${ip} will be denied.`
          : `${ip} will bypass the WAF completely.`,
      preview: () => api.addIp(list, ip, { dryRun: true }),
      commit: (expect) => api.addIp(list, ip, { expect }),
      destructive: list === 'allow',
      successText: `${ip} added to the ${list} list`,
    };
  }
</script>

<PageHeader title="Explain" description={key}>
  {#snippet actions()}<a href={href('logs')}>Back to logs</a>{/snippet}
</PageHeader>

{#if explained.error}<ErrorNote message={explained.error} />{/if}
{#if explained.loading && !explained.data}<p class="muted">Loading…</p>{/if}

{#if explained.data?.type === 'event'}
  {const ev = $derived(explained.data)}
  <section class="card">
    <h2>Request</h2>
    <dl>
      <dt>Time</dt>
      <dd>{ev.time}</dd>
      <dt>Action</dt>
      <dd>
        <ActionBadge action={ev.action} />
        {#if ev.action === 'blocked' || ev.status >= 400}HTTP {ev.status}{:else}<span
            title="The engine let the request through to the app. The app's own answer is not logged."
          >
            passed to the app
          </span>{/if}
        · score {ev.score} · {ev.category}
      </dd>
      <dt>Site</dt>
      <dd>{ev.site}</dd>
      <dt>Client</dt>
      <dd><a href={href('explain', ev.ip)}>{ev.ip}</a> {ev.country}</dd>
      <dt>Request</dt>
      <dd class="mono wrap">{ev.method} {ev.uri}</dd>
      <dt>User agent</dt>
      <dd class="wrap" data-testid="explain-ua">{ev.ua}</dd>
      <dt>Event id</dt>
      <dd class="mono">{ev.unique_id} (#{ev.id})</dd>
    </dl>
  </section>

  <section class="card">
    <h2>Rules that matched</h2>
    {#if ev.messages?.length}
      <div class="table-scroll">
        <table>
          <thead><tr><th>Rule</th><th>Severity</th><th>Message</th><th>Matched</th></tr></thead>
          <tbody>
            {#each ev.messages as message, i (i)}
              <tr>
                <td><code>{message.id}</code></td>
                <td>{message.severity}</td>
                <td class="wrap">{message.msg}</td>
                <td class="wrap mono">{message.data}</td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {:else}
      <p class="empty">No rule messages stored.</p>
    {/if}
  </section>

  <section class="card">
    <h2>If this was a false positive</h2>
    {#if ev.suggested_exclusions.length}
      {#each ev.suggested_exclusions as suggestion, i (i)}
        <div class="suggestion">
          <p>{suggestion.note}</p>
          <p class="mono wrap">
            rules {suggestion.rules.join(', ')} · site {suggestion.site || 'all'} · {suggestion.match}
            {suggestion.path} · target {suggestion.target || 'all variables'}
          </p>
          <p class="muted mono wrap">{suggestion.command}</p>
          <button type="button" class="primary" onclick={() => addExclusion(ev, suggestion)}>
            Add exclusion…
          </button>
        </div>
      {/each}
    {:else}
      <Notice>
        No exclusion is suggested for this event (only blocked or monitored CRS matches have one).
      </Notice>
    {/if}
  </section>

  {#if ev.request}
    <section class="card">
      <h2>Raw request (as logged)</h2>
      <pre>{pretty(ev.request)}</pre>
    </section>
  {/if}
{:else if explained.data?.type === 'ip'}
  {const info = $derived(explained.data)}
  <section class="card">
    <h2>{info.ip}</h2>
    <p>Country: {info.country || 'unknown'}</p>
    <p>
      Allow list: {info.in_ip_allow.length ? info.in_ip_allow.join(', ') : 'no'} · Block list: {info
        .in_ip_block.length
        ? info.in_ip_block.join(', ')
        : 'no'}
    </p>
    <div class="row">
      <button
        type="button"
        class="danger"
        onclick={() => listIp('block', info.ip)}
        disabled={info.in_ip_block.length > 0}
      >
        Block this IP…
      </button>
      <button type="button" onclick={() => listIp('allow', info.ip)} disabled={info.in_ip_allow.length > 0}>
        Allow this IP…
      </button>
    </div>
  </section>
  <section class="card">
    <h2>Recent events</h2>
    <EventTable events={info.events} />
  </section>
{/if}

<ChangeHost
  {change}
  ondone={(changed) => {
    change = null;
    if (changed) explained.reload();
  }}
/>

<style>
  dl {
    display: grid;
    grid-template-columns: max-content minmax(0, 1fr);
    gap: 4px 16px;
    margin: 0;
  }

  dt {
    color: var(--muted);
  }

  dd {
    margin: 0;
  }

  .wrap {
    overflow-wrap: anywhere;
  }

  .suggestion {
    border-top: 1px solid var(--border);
    padding: 10px 0;
  }

  .suggestion p {
    margin: 0 0 6px;
  }
</style>
