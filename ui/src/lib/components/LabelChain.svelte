<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Per-app settings from Traefik / Docker labels on one router: applied, and ignored with the reason. -->
<script lang="ts">
  import type { ChainLabels, LabelSettings } from '../api/types';
  import Badge from './Badge.svelte';

  let { chain }: { chain: ChainLabels } = $props();

  function show(value: unknown): string {
    if (Array.isArray(value)) return value.map(show).join(',');
    if (value && typeof value === 'object') return `{${entries(value as LabelSettings).join(' ')}}`;
    return String(value);
  }

  function entries(settings: LabelSettings): string[] {
    return Object.entries(settings).map(([k, v]) => `${k}=${show(v)}`);
  }

  const applied = $derived(entries(chain.applied));
</script>

<div class="chain">
  <div>
    <span class="muted">inspected by</span>
    {#if chain.inspected_by}<code>{chain.inspected_by}</code>{:else}<Badge
        text="not inspected"
        tone="danger"
      />{/if}
    {#if chain.settings_from.length}
      <span class="muted">· settings from</span> <code>{chain.settings_from.join(', ')}</code>
    {/if}
  </div>
  {#if applied.length}
    <div class="row">
      <span class="muted">applied</span>
      {#each applied as item (item)}<Badge text={item} tone="ok" />{/each}
    </div>
  {/if}
  {#each chain.ignored as ignored, i (i)}
    <div class="ignored">
      <Badge text="ignored" tone="warn" />
      <code>
        {ignored.setting}={show(ignored.value)}
      </code>
      <span>{ignored.reason}</span>
    </div>
  {/each}
</div>

<style>
  .chain {
    display: grid;
    gap: 4px;
    font-size: 13px;
  }

  .ignored {
    display: flex;
    gap: 6px;
    align-items: baseline;
    flex-wrap: wrap;
  }
</style>
