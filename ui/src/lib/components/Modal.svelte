<!-- SPDX-License-Identifier: Apache-2.0 -->
<!--
  In-page modal (no browser dialogs) on the native <dialog> with showModal(): the page behind it is inert (Tab stays
  in the dialog, screen readers see only the dialog), Escape closes it wherever the focus is, focus returns to where
  it was when it closes.
-->
<script lang="ts">
  import { onMount, tick, type Snippet } from 'svelte';

  interface Props {
    title: string;
    onclose: () => void;
    children: Snippet;
    footer?: Snippet;
    wide?: boolean;
  }

  let { title, onclose, children, footer, wide = false }: Props = $props();
  let box: HTMLDialogElement | undefined = $state();
  const id = `modal-${Math.random().toString(36).slice(2)}`;
  let unmounting = false;

  onMount(() => {
    const previous = document.activeElement as HTMLElement | null;
    if (box && typeof box.showModal === 'function') box.showModal();
    else box?.setAttribute('open', ''); // test DOMs without showModal
    box?.focus();
    return () => {
      unmounting = true;
      if (box?.open && typeof box.close === 'function') box.close();
      previous?.focus?.();
    };
  });

  function onkeydown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault(); // the parent decides whether to close (not while a change is being applied)
      event.stopPropagation();
      onclose();
    }
  }

  function oncancel(event: Event) {
    event.preventDefault(); // other close requests (e.g. a platform gesture): same as Escape
    onclose();
  }

  // The browser can also close the dialog itself (a close request it does not let the page cancel): tell the parent,
  // and open it again when the parent keeps it (a change is being applied).
  async function onnativeclose() {
    if (unmounting) return;
    onclose();
    await tick();
    if (!unmounting && box && !box.open && typeof box.showModal === 'function') box.showModal();
  }
</script>

<dialog
  class={['modal', { wide }]}
  aria-modal="true"
  aria-labelledby={id}
  tabindex="-1"
  bind:this={box}
  {onkeydown}
  {oncancel}
  onclose={onnativeclose}
>
  <h2 {id}>{title}</h2>
  <div class="body">{@render children()}</div>
  {#if footer}<div class="footer">{@render footer()}</div>{/if}
</dialog>

<style>
  .modal {
    background: var(--surface);
    color: inherit;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    width: min(560px, calc(100% - 32px));
    max-height: calc(100vh - 32px);
    padding: 16px;
  }

  .modal[open] {
    display: flex;
    flex-direction: column;
  }

  .modal::backdrop {
    background: rgb(0 0 0 / 45%);
  }

  .modal.wide {
    width: min(900px, calc(100% - 32px));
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
