<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- A "top N" table with a proportional bar (labels come from logs: text only, links built with href()). -->
<script lang="ts" module>
  import { href } from '../router.svelte';
  import { visible } from '../format';

  export interface TopRow {
    label: string;
    sub?: string;
    count: number;
    /** href() arguments (page, parameter, query): links are built here, never taken as a URL. */
    link?: Parameters<typeof href>;
  }
</script>

<script lang="ts">
  let { title, rows }: { title: string; rows: TopRow[] } = $props();
  const max = $derived(Math.max(1, ...rows.map((r) => r.count)));
  // labels come from logs: invisible / direction-changing characters shown as escapes
  const shown = $derived(rows.map((r) => ({ ...r, label: visible(r.label), sub: r.sub && visible(r.sub) })));
</script>

<section class="card">
  <h2>{title}</h2>
  {#if rows.length}
    <ol>
      {#each shown as row, i (i)}
        <li>
          <div class="text">
            {#if row.link}<a href={href(...row.link)}>{row.label}</a>{:else}<span>{row.label}</span>{/if}
            {#if row.sub}<span class="muted sub">{row.sub}</span>{/if}
          </div>
          <meter min="0" {max} value={row.count} aria-label="{row.count} events"></meter>
          <span class="count">{row.count.toLocaleString('en')}</span>
        </li>
      {/each}
    </ol>
  {:else}
    <p class="empty">No events in this period.</p>
  {/if}
</section>

<style>
  /* one grid for the whole list (rows share it through subgrid): the bars and counts of every row line up; the
     label gets the room, then a short bar, then the widest count */
  ol {
    list-style: none;
    margin: 0;
    padding: 0;
    display: grid;
    grid-template-columns: minmax(0, 1fr) clamp(40px, 22%, 88px) auto;
    gap: var(--space-2);
  }

  li {
    grid-column: 1 / -1;
    display: grid;
    grid-template-columns: subgrid;
    align-items: center;
  }

  .text {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .sub {
    margin-left: 6px;
    font-size: 12px;
  }

  meter {
    width: 100%;
  }

  .count {
    text-align: right;
    font-variant-numeric: tabular-nums;
  }
</style>
