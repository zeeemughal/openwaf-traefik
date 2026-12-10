<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import { MATCH_TYPES, type Exclusion, type ExclusionInput, type MatchType } from '../lib/api/types';
  import type { PendingChange } from '../lib/change';
  import ChangeHost from '../lib/components/ChangeHost.svelte';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import PageHeader from '../lib/components/PageHeader.svelte';
  import { splitList } from '../lib/format';
  import { Resource } from '../lib/resource.svelte';

  const config = new Resource(() => api.config());
  let change = $state<PendingChange | null>(null);
  const empty = () => ({
    rules: '',
    site: '',
    path: '',
    match: 'prefix' as MatchType,
    target: '',
    comment: '',
  });
  let form = $state(empty());

  onMount(() => config.reload());

  function add(event: SubmitEvent) {
    event.preventDefault();
    const body: ExclusionInput = { ...form, rules: splitList(form.rules) };
    change = {
      title: 'Add exclusion',
      description: 'Keep exclusions as narrow as possible: one site, one path, one variable.',
      preview: () => api.addExclusion(body, { dryRun: true }),
      commit: (expect) => api.addExclusion(body, { expect }),
      successText: 'Exclusion added and applied',
    };
  }

  function remove(index: number, exclusion: Exclusion) {
    change = {
      title: `Remove exclusion #${index}`,
      description: `Rules ${exclusion.rules.join(', ')} apply again${exclusion.site ? ` on ${exclusion.site}` : ''}.`,
      preview: () => api.removeExclusion(index, { dryRun: true }, exclusion),
      commit: (expect) => api.removeExclusion(index, { expect }, exclusion),
      destructive: true,
      confirmLabel: 'Remove',
      successText: 'Exclusion removed',
    };
  }
</script>

<PageHeader
  title="Exclusions"
  description="Rules switched off for false positives. The Explain page suggests the narrowest one for a blocked request."
/>

{#if config.error}<ErrorNote message={config.error} />{/if}

{#if config.data}
  <section class="card">
    <h2>Exclusions ({config.data.exclusions.length})</h2>
    {#if config.data.exclusions.length}
      <div class="table-scroll">
        <table>
          <thead>
            <tr>
              <th>#</th><th>Rules</th><th>Site</th><th>Path</th><th>Target</th><th>Comment</th><th></th>
            </tr>
          </thead>
          <tbody>
            {#each config.data.exclusions as exclusion, index (index)}
              <tr>
                <td>{index}</td>
                <td class="mono wrap">{exclusion.rules.join(', ')}</td>
                <td class="wrap">{exclusion.site || 'all'}</td>
                <td class="mono wrap">{exclusion.path ? `${exclusion.match} ${exclusion.path}` : 'all'}</td>
                <td class="mono wrap">{exclusion.target || 'all variables'}</td>
                <td class="wrap">{exclusion.comment}</td>
                <td><button type="button" onclick={() => remove(index, exclusion)}>Remove</button></td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {:else}
      <p class="empty">No exclusions.</p>
    {/if}
  </section>
{/if}

<section class="card">
  <h2>Add an exclusion</h2>
  <form class="form" onsubmit={add}>
    <label>
      Rules (ids, ranges, tag:…) <input
        bind:value={form.rules}
        placeholder="942100, tag:attack-sqli"
        required
      />
    </label>
    <label>Site (empty = all) <input bind:value={form.site} placeholder="shop.example.com" /></label>
    <label>Path (empty = all) <input bind:value={form.path} placeholder="/search" /></label>
    <label>
      Match
      <select bind:value={form.match}>
        {#each MATCH_TYPES as m (m)}<option value={m}>{m}</option>{/each}
      </select>
    </label>
    <label>Target variable <input bind:value={form.target} placeholder="ARGS:q" /></label>
    <label>Comment <input bind:value={form.comment} placeholder="why" /></label>
    <button class="primary" type="submit" disabled={!form.rules.trim()}>Preview change</button>
  </form>
</section>

<ChangeHost
  {change}
  ondone={(changed) => {
    change = null;
    if (changed) {
      form = empty();
      config.reload();
    }
  }}
/>
