<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import { toasts } from '../toast.svelte';
</script>

<div class="toasts" aria-live="polite">
  {#each toasts.items as toast (toast.id)}
    <div class="toast {toast.kind}" role="status">
      <span>{toast.text}</span>
      <button type="button" class="link" aria-label="Dismiss" onclick={() => toasts.dismiss(toast.id)}>
        ×
      </button>
    </div>
  {/each}
</div>

<style>
  .toasts {
    position: fixed;
    right: 16px;
    bottom: 16px;
    display: grid;
    gap: 8px;
    z-index: 60;
    max-width: min(420px, calc(100vw - 32px));
  }

  .toast {
    display: flex;
    gap: 10px;
    justify-content: space-between;
    align-items: flex-start;
    background: var(--surface);
    border: 1px solid var(--border);
    border-left-width: 4px;
    border-radius: var(--radius);
    padding: 8px 12px;
    word-break: break-word;
  }

  .ok {
    border-left-color: var(--ok);
  }

  .error {
    border-left-color: var(--danger);
  }

  .info {
    border-left-color: var(--warn);
  }
</style>
