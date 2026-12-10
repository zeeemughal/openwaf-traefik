<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Events over time (stacked bars per label). ECharts is loaded on demand and draws on a canvas. -->
<script lang="ts">
  import { onMount } from 'svelte';
  import type { StatsBucket } from '../api/types';

  let { buckets, bucket }: { buckets: StatsBucket[]; bucket: number } = $props();

  let element: HTMLDivElement | undefined = $state();
  let chart: {
    setOption: (o: unknown, notMerge?: boolean) => void;
    resize: () => void;
    dispose: () => void;
  } | null = null;
  let build: ((b: StatsBucket[], s: number, color: string) => unknown) | null = null;
  let failed = $state(false);

  function textColor(): string {
    return element ? getComputedStyle(element).color || '#5b6472' : '#5b6472';
  }

  onMount(() => {
    let observer: ResizeObserver | undefined;
    let disposed = false;
    import('../charts')
      .then(({ echarts, timeSeriesOption }) => {
        if (disposed || !element) return;
        chart = echarts.init(element, null, { renderer: 'canvas' });
        build = timeSeriesOption;
        chart.setOption(build(buckets, bucket, textColor()), true);
        observer = new ResizeObserver(() => chart?.resize());
        observer.observe(element);
      })
      .catch(() => {
        failed = true;
      });
    return () => {
      disposed = true;
      observer?.disconnect();
      chart?.dispose();
      chart = null;
    };
  });

  $effect(() => {
    const option = build?.(buckets, bucket, textColor());
    if (chart && option) chart.setOption(option, true);
  });
</script>

<div class="chart" bind:this={element} role="img" aria-label="Events over time by label"></div>
{#if failed}<p class="muted">The chart could not be drawn.</p>{/if}

<style>
  .chart {
    width: 100%;
    height: 260px;
    color: var(--muted);
  }
</style>
