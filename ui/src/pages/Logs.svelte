<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import {
    EVENT_CATEGORIES,
    LOG_ACTIONS,
    LOG_NETWORKS,
    type LogAction,
    type LogFilter,
    type LogNetwork,
  } from '../lib/api/types';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import EventTable from '../lib/components/EventTable.svelte';
  import PageHeader from '../lib/components/PageHeader.svelte';
  import RefreshButton from '../lib/components/RefreshButton.svelte';
  import { Resource } from '../lib/resource.svelte';
  import { router } from '../lib/router.svelte';

  const q = router.location.query;
  const numberParam = (name: string, fallback: number) => {
    const value = Number(q.get(name) ?? fallback);
    return Number.isFinite(value) && value >= 0 ? value : fallback;
  };
  let filter = $state({
    site: q.get('site') ?? '',
    ip: q.get('ip') ?? '',
    action: (LOG_ACTIONS.includes(q.get('action') as LogAction) ? q.get('action') : 'attacks') as LogAction,
    rule_id: q.get('rule_id') ?? '',
    category: (EVENT_CATEGORIES as readonly string[]).includes(q.get('category') ?? '')
      ? (q.get('category') ?? '')
      : '',
    network: (LOG_NETWORKS.includes(q.get('network') as LogNetwork) ? q.get('network') : '') as
      LogNetwork | '',
    hours: numberParam('hours', 24), // 0 = no time limit
    limit: numberParam('limit', 100) || 100,
  });

  const logs = new Resource(() => api.logs({ ...filter } satisfies LogFilter));
  let explainKey = $state('');

  onMount(() => logs.reload());

  function apply(event: SubmitEvent) {
    event.preventDefault();
    const query: Record<string, string> = {};
    for (const [k, v] of Object.entries(filter)) query[k] = String(v);
    router.go('logs', '', query); // re-opens this page with the filter in the address (shareable)
  }

  function explain(event: SubmitEvent) {
    event.preventDefault();
    if (explainKey.trim()) router.go('explain', explainKey.trim());
  }
</script>

<PageHeader
  title="Logs"
  description="Requests rules matched (newest first). Explain one to see why and how to allow it."
>
  {#snippet actions()}<RefreshButton resources={[logs]} />{/snippet}
</PageHeader>

<section class="card">
  <form class="form" onsubmit={apply} aria-label="Filter">
    <label>Site <input bind:value={filter.site} placeholder="shop.example.com" /></label>
    <label>Client IP <input bind:value={filter.ip} placeholder="203.0.113.7" /></label>
    <label>
      Action
      <select bind:value={filter.action}>
        {#each LOG_ACTIONS as a (a)}<option value={a}>{a}</option>{/each}
      </select>
    </label>
    <label>Rule id <input bind:value={filter.rule_id} placeholder="942100" /></label>
    <label>
      Category
      <select bind:value={filter.category}>
        <option value="">any</option>
        {#each EVENT_CATEGORIES as c (c)}<option value={c}>{c}</option>{/each}
      </select>
    </label>
    <label>
      Network
      <select bind:value={filter.network}>
        <option value="">any</option>
        {#each LOG_NETWORKS as n (n)}<option value={n}>{n}</option>{/each}
      </select>
    </label>
    <label>Hours (0 = all) <input type="number" min="0" bind:value={filter.hours} /></label>
    <label>Limit <input type="number" min="1" max="1000" bind:value={filter.limit} /></label>
    <button class="primary" type="submit">Filter</button>
  </form>
</section>

<section class="card">
  <form class="row" onsubmit={explain}>
    <label class="grow">
      Explain an event id or an IP address
      <input bind:value={explainKey} placeholder="unique id, event number or IP" />
    </label>
    <button type="submit" disabled={!explainKey.trim()}>Explain</button>
  </form>
</section>

{#if logs.error}<ErrorNote message={logs.error} />{/if}
{#if logs.loading && !logs.data}<p class="muted">Loading…</p>{/if}
{#if logs.data}
  <section class="card"><EventTable events={logs.data} /></section>
{/if}

<style>
  .grow {
    flex: 1;
  }

  form.row {
    align-items: end;
  }
</style>
