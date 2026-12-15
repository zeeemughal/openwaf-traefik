<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  let {
    label,
    value,
    hint = '',
    tone = 'neutral',
  }: { label: string; value: string; hint?: string; tone?: 'ok' | 'warn' | 'danger' | 'neutral' } = $props();
</script>

<div class="tile {tone}">
  <div class="label">{label}</div>
  <div class="value">{value}</div>
  {#if hint}<div class="hint">{hint}</div>{/if}
</div>

<style>
  .tile {
    background: var(--surface);
    border: 1px solid var(--border);
    border-left-width: 4px;
    border-radius: var(--radius);
    padding: var(--space-3) var(--space-4);
    min-width: 0;
  }

  .ok {
    border-left-color: var(--ok);
  }

  .warn {
    border-left-color: var(--warn);
  }

  .danger {
    border-left-color: var(--danger);
  }

  .label {
    color: var(--muted);
    font-size: 12px;
  }

  .value {
    font-size: 1.35rem;
    font-weight: 600;
    word-break: break-word;
  }

  .hint {
    color: var(--muted);
    font-size: 12px;
    word-break: break-word;
  }
</style>
