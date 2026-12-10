<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import type { Snippet } from 'svelte';

  let { tone = 'info', children }: { tone?: 'info' | 'warn' | 'ok'; children: Snippet } = $props();
</script>

<div class="notice {tone}">{@render children()}</div>

<style>
  .notice {
    border-radius: var(--radius);
    padding: 8px 12px;
    border: 1px solid;
    word-break: break-word;
  }

  .info {
    background: var(--info-bg);
    border-color: var(--info);
  }

  .warn {
    background: var(--warn-bg);
    border-color: var(--warn);
  }

  .ok {
    background: var(--ok-bg);
    border-color: var(--ok);
  }
</style>
