<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- In-page modal (no browser dialogs). Escape closes it; focus moves into it when it opens. -->
<script lang="ts">
  import { onMount, type Snippet } from 'svelte';

  interface Props {
    title: string;
    onclose: () => void;
    children: Snippet;
    footer?: Snippet;
    wide?: boolean;
  }

  let { title, onclose, children, footer, wide = false }: Props = $props();
  let box: HTMLDivElement | undefined = $state();
  const id = `modal-${Math.random().toString(36).slice(2)}`;

  onMount(() => {
    const previous = document.activeElement as HTMLElement | null;
    box?.focus();
    return () => previous?.focus?.();
  });

  function onkeydown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.stopPropagation();
      onclose();
    }
  }
</script>

<div class="backdrop" role="presentation">
  <div
    class="modal"
    class:wide
    role="dialog"
    aria-modal="true"
    aria-labelledby={id}
    tabindex="-1"
    bind:this={box}
    {onkeydown}
  >
    <h2 {id}>{title}</h2>
    <div class="body">{@render children()}</div>
    {#if footer}<div class="footer">{@render footer()}</div>{/if}
  </div>
</div>

<style>
  .backdrop {
    position: fixed;
    inset: 0;
    background: rgb(0 0 0 / 45%);
    display: grid;
    place-items: center;
    padding: 16px;
    z-index: 50;
  }

  .modal {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    width: min(560px, 100%);
    max-height: calc(100vh - 32px);
    display: flex;
    flex-direction: column;
    padding: 16px;
  }

  .modal.wide {
    width: min(900px, 100%);
  }

  .modal:focus {
    outline: none;
  }

  .body {
    overflow: auto;
    display: grid;
    gap: 10px;
  }

  .footer {
    display: flex;
    gap: 8px;
    justify-content: flex-end;
    margin-top: 14px;
  }
</style>
