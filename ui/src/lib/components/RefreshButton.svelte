<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Reloads every resource of a page: "Refreshing…" while any of them loads, then the time of the last update. -->
<script lang="ts">
  import type { Resource } from '../resource.svelte';

  let { resources }: { resources: Resource<unknown>[] } = $props();

  const loading = $derived(resources.some((r) => r.loading));
  const updated = $derived(Math.min(...resources.map((r) => r.updated)));
  const time = $derived(updated ? new Date(updated).toLocaleTimeString([], { hourCycle: 'h23' }) : '');

  function refresh() {
    for (const resource of resources) void resource.reload();
  }
</script>

<span class="refresh">
  <button type="button" onclick={refresh} disabled={loading} aria-busy={loading}>
    {loading ? 'Refreshing…' : 'Refresh'}
  </button>
  <span class="muted small" aria-live="polite" data-testid="updated">{time ? `updated ${time}` : ''}</span>
</span>

<style>
  .refresh {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
  }

  button {
    min-width: 7.5em; /* "Refresh" and "Refreshing…": the header does not jump */
  }

  .small {
    font-size: 12px;
    white-space: nowrap;
  }
</style>
