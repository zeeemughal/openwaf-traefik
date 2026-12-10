<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import {
    MATCH_TYPES,
    RATE_METHODS,
    RATE_WINDOWS,
    type MatchType,
    type RateAction,
    type RateLimit,
    type RateLimitInput,
    type RatePreset,
  } from '../lib/api/types';
  import type { PendingChange } from '../lib/change';
  import Badge from '../lib/components/Badge.svelte';
  import ChangeHost from '../lib/components/ChangeHost.svelte';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import PageHeader from '../lib/components/PageHeader.svelte';
  import { fmtDuration } from '../lib/format';
  import { Resource } from '../lib/resource.svelte';

  const rules = new Resource(() => api.rateLimits());
  let change = $state<PendingChange | null>(null);
  let presetSite = $state('');

  const empty = () => ({
    name: '',
    limit: 60,
    window: 60,
    site: '',
    path: '',
    match: 'prefix' as MatchType,
    methods: [] as string[],
    count_static: false,
    action: 'block' as RateAction,
    penalty: 0,
    status: 429,
    enabled: true,
    replace: false,
  });
  let form = $state(empty());

  onMount(() => rules.reload());

  function add(event: SubmitEvent) {
    event.preventDefault();
    const body: RateLimitInput = { ...form, methods: [...form.methods] };
    change = {
      title: form.replace ? `Replace rate limit ${body.name}` : `Add rate limit ${body.name}`,
      preview: () => api.addRateLimit(body, true),
      commit: () => api.addRateLimit(body),
      successText: `Rate limit ${body.name} saved and applied`,
    };
  }

  function preset(name: RatePreset) {
    const site = presetSite.trim();
    change = {
      title: `Add the ${name} preset${site ? ` for ${site}` : ''}`,
      description:
        name === 'login'
          ? 'Login brute force: 20 POSTs to login pages per 5 minutes and IP, then a 15 minute ban.'
          : 'API budget: 300 requests to /api/ per minute and IP.',
      preview: () => api.addRatePreset(name, site, true),
      commit: () => api.addRatePreset(name, site),
      successText: `Preset ${name} added and applied`,
    };
  }

  function remove(name: string) {
    change = {
      title: `Remove rate limit ${name}`,
      preview: () => api.removeRateLimit(name, true),
      commit: () => api.removeRateLimit(name),
      destructive: true,
      confirmLabel: 'Remove',
      successText: `Rate limit ${name} removed`,
    };
  }

  function edit(rule: RateLimit) {
    // only the rule's own fields: the list's `index` is not part of a rule (the API rejects unknown fields)
    const {
      name,
      limit,
      window,
      site,
      path,
      match,
      methods,
      count_static,
      action,
      penalty,
      status,
      enabled,
    } = rule;
    form = {
      name,
      limit,
      window,
      site,
      path,
      match,
      methods: [...methods],
      count_static,
      action,
      penalty,
      status,
      enabled,
      replace: true,
    };
    document.getElementById('rate-form')?.scrollIntoView?.({ block: 'nearest' });
  }
</script>

<PageHeader
  title="Rate limits"
  description="Requests per client IP in a fixed window; 429 with Retry-After while over."
/>

{#if rules.error}<ErrorNote message={rules.error} />{/if}

{#if rules.data}
  <section class="card">
    <h2>Rules ({rules.data.length})</h2>
    {#if rules.data.length}
      <div class="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Name</th><th>Scope</th><th>Methods</th><th>Limit</th><th>Action</th><th>Status</th><th></th>
            </tr>
          </thead>
          <tbody>
            {#each rules.data as rule (rule.index)}
              <tr>
                <td class="wrap">
                  {rule.name}
                  {#if !rule.enabled}<Badge text="disabled" />{/if}
                </td>
                <td class="wrap mono">
                  {rule.site || 'all sites'} · {rule.path ? `${rule.match} ${rule.path}` : 'all paths'}
                </td>
                <td>
                  {rule.methods.length ? rule.methods.join(', ') : 'all'}{rule.count_static
                    ? ''
                    : ' (no static)'}
                </td>
                <td>{rule.limit} / {fmtDuration(rule.window)}</td>
                <td>
                  <Badge text={rule.action} tone={rule.action === 'block' ? 'danger' : 'info'} />
                  {#if rule.penalty}<span class="muted">ban {fmtDuration(rule.penalty)}</span>{/if}
                </td>
                <td>{rule.status}</td>
                <td class="nowrap">
                  <button type="button" onclick={() => edit(rule)}>Edit</button>
                  <button type="button" onclick={() => remove(rule.name)}>Remove</button>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {:else}
      <p class="empty">No rate limits.</p>
    {/if}
  </section>
{/if}

<section class="card">
  <h2>Presets</h2>
  <div class="row">
    <label>Site (empty = all) <input bind:value={presetSite} placeholder="shop.example.com" /></label>
    <button type="button" onclick={() => preset('login')}>Login brute force…</button>
    <button type="button" onclick={() => preset('api')}>API budget…</button>
  </div>
</section>

<section class="card" id="rate-form">
  <h2>{form.replace ? 'Edit rule' : 'Add a rule'}</h2>
  <form class="form" onsubmit={add}>
    <label>Name <input bind:value={form.name} required maxlength="60" /></label>
    <label>Requests per window <input type="number" min="1" bind:value={form.limit} required /></label>
    <label>
      Window
      <select bind:value={form.window}>
        {#each RATE_WINDOWS as w (w)}<option value={w}>{fmtDuration(w)}</option>{/each}
      </select>
    </label>
    <label>Site (empty = all) <input bind:value={form.site} /></label>
    <label>Path (empty = all) <input bind:value={form.path} placeholder="/api/" /></label>
    <label>
      Match
      <select bind:value={form.match}>
        {#each MATCH_TYPES as m (m)}<option value={m}>{m}</option>{/each}
      </select>
    </label>
    <label>
      Action
      <select bind:value={form.action}>
        <option value="block">block</option>
        <option value="count">count (log only)</option>
      </select>
    </label>
    <label>
      Ban seconds (0 = window end) <input type="number" min="0" max="3600" bind:value={form.penalty} />
    </label>
    <label>Status <input type="number" min="400" max="599" bind:value={form.status} /></label>
    <fieldset>
      <legend>Methods (none = all)</legend>
      {#each RATE_METHODS as m (m)}
        <label class="check"><input type="checkbox" value={m} bind:group={form.methods} /> {m}</label>
      {/each}
    </fieldset>
    <label class="check"><input type="checkbox" bind:checked={form.count_static} /> Count static files</label>
    <label class="check"><input type="checkbox" bind:checked={form.enabled} /> Enabled</label>
    <label class="check">
      <input type="checkbox" bind:checked={form.replace} /> Replace a rule with this name
    </label>
    <div class="row">
      <button class="primary" type="submit" disabled={!form.name.trim()}>Preview change</button>
      {#if form.replace}<button type="button" onclick={() => (form = empty())}>New rule</button>{/if}
    </div>
  </form>
</section>

<ChangeHost
  {change}
  ondone={(changed) => {
    change = null;
    if (changed) {
      form = empty();
      rules.reload();
    }
  }}
/>

<style>
  fieldset {
    border: 1px solid var(--border);
    border-radius: var(--radius);
    display: flex;
    flex-wrap: wrap;
    gap: 4px 12px;
    grid-column: 1 / -1;
  }

  legend {
    color: var(--muted);
    font-size: 12.5px;
  }

  .nowrap {
    white-space: nowrap;
  }
</style>
