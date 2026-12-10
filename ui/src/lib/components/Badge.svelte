<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  let { text, tone = 'neutral' }: { text: string; tone?: 'ok' | 'warn' | 'danger' | 'info' | 'neutral' } =
    $props();
</script>

<span class="badge {tone}">{text}</span>

<style>
  .badge {
    display: inline-block;
    border-radius: 999px;
    padding: 1px 8px;
    font-size: 12px;
    border: 1px solid var(--border);
    white-space: nowrap;
  }

  .ok {
    background: var(--ok-bg);
    border-color: var(--ok);
  }

  .warn {
    background: var(--warn-bg);
    border-color: var(--warn);
  }

  .danger {
    background: var(--danger-bg);
    border-color: var(--danger);
  }

  .info {
    background: var(--info-bg);
    border-color: var(--info);
  }
</style>
