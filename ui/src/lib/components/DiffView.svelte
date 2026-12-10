<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- A unified diff, line by line (text only). -->
<script lang="ts">
  import { visible } from '../format';

  let { diff }: { diff: string } = $props();

  function kind(line: string): string {
    if (line.startsWith('+++') || line.startsWith('---')) return 'file';
    if (line.startsWith('@@')) return 'hunk';
    if (line.startsWith('+')) return 'add';
    if (line.startsWith('-')) return 'del';
    return 'same';
  }

  const lines = $derived(diff.replace(/\n$/, '').split('\n'));
</script>

{#if diff.trim()}
  <div class="diff mono" role="figure" aria-label="Changes to openwaf.yml">
    {#each lines as line, i (i)}<div class="line {kind(line)}">{visible(line) || ' '}</div>{/each}
  </div>
{:else}
  <p class="muted">openwaf.yml does not change.</p>
{/if}

<style>
  .diff {
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 8px 0;
    max-height: 340px;
    overflow: auto;
    white-space: pre;
  }

  .line {
    padding: 0 10px;
    white-space: pre;
  }

  .add {
    background: var(--diff-add);
  }

  .del {
    background: var(--diff-del);
  }

  .hunk,
  .file {
    color: var(--muted);
  }
</style>
