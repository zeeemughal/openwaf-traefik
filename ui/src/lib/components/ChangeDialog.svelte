<!-- SPDX-License-Identifier: Apache-2.0 -->
<!--
  Every change goes through here: preview (dry run: validated + generated, the openwaf.yml diff), the user confirms,
  then the real change (saved + applied; the engine may still reject it and the backend rolls it back). The real
  change carries the preview's config_hash: if openwaf.yml changed in between, the backend refuses it (409, stale_preview) and the
  user previews again - what is confirmed is exactly what was shown.
-->
<script lang="ts">
  import { onMount } from 'svelte';
  import { ApiError } from '../api';
  import type { ApplyPreview, ChangeResult } from '../api/types';
  import { isStalePreview, warningsOf, type PendingChange } from '../change';
  import { messageOf } from '../resource.svelte';
  import { toasts } from '../toast.svelte';
  import DiffView from './DiffView.svelte';
  import ErrorNote from './ErrorNote.svelte';
  import Modal from './Modal.svelte';
  import Notice from './Notice.svelte';

  interface Props extends PendingChange {
    onclose: (changed: boolean) => void;
  }

  let {
    title,
    description = '',
    preview,
    commit,
    confirmLabel = 'Apply change',
    destructive = false,
    successText = 'Change applied',
    onclose,
  }: Props = $props();

  type Phase = 'previewing' | 'ready' | 'invalid' | 'committing' | 'failed' | 'stale';
  let phase = $state<Phase>('ready');
  let result = $state<ChangeResult | ApplyPreview | null>(null);
  let errorText = $state('');
  let errorList = $state<string[]>([]);
  let rollback = $state('');

  function showError(error: unknown) {
    errorText = messageOf(error);
    errorList = [];
    rollback = '';
    if (error instanceof ApiError) {
      errorList = (error.body.errors ?? []).map(String);
      const outcome = error.body.apply;
      if (outcome?.rolled_back) {
        rollback = `The engine rejected the new rules (${outcome.result ?? 'invalid'}): ${outcome.message ?? ''}. The previous rules and openwaf.yml were restored.`;
      }
    }
  }

  async function runPreview() {
    if (!preview) return;
    phase = 'previewing';
    result = null;
    try {
      result = await preview();
      if (!result.config_hash) {
        // the commit would not be bound to what was shown: refuse rather than apply unbound
        errorText = 'the preview did not return a config hash, so this change cannot be confirmed';
        errorList = [];
        rollback = '';
        phase = 'invalid';
        return;
      }
      phase = 'ready';
    } catch (error) {
      showError(error);
      phase = 'invalid';
    }
  }

  onMount(runPreview);

  async function confirm() {
    phase = 'committing';
    try {
      const done = await commit(result?.config_hash);
      toasts.show('ok', successText);
      for (const warning of warningsOf(done)) toasts.show('info', warning);
      onclose(true);
    } catch (error) {
      showError(error);
      phase = isStalePreview(error) ? 'stale' : 'failed';
    }
  }

  const diff = $derived(result && 'diff' in result ? (result.diff ?? '') : null);
  const changedFiles = $derived(result && 'changed' in result ? result.changed : null);
  const warnings = $derived(warningsOf(result));
</script>

<Modal {title} wide={Boolean(preview)} onclose={() => phase !== 'committing' && onclose(false)}>
  {#if description}<p>{description}</p>{/if}

  {#if phase === 'previewing'}
    <p class="muted" aria-live="polite">Checking the change (dry run)…</p>
  {:else if phase === 'invalid'}
    <ErrorNote message="This change is not valid: {errorText}" errors={errorList} />
  {:else if phase === 'stale'}
    <Notice tone="warn">
      openwaf.yml or the rules generated from it changed since this preview (another tab, the CLI, MCP, a list
      update). Nothing was changed - preview the change again to see what it does now.
    </Notice>
  {:else if phase === 'failed'}
    <ErrorNote message="The change failed: {errorText}" errors={errorList} />
    {#if rollback}<Notice tone="warn">{rollback}</Notice>{/if}
  {:else}
    {#if diff !== null}
      <p class="muted">Validated and generated (dry run). openwaf.yml will change like this:</p>
      <DiffView {diff} />
    {:else if changedFiles !== null}
      {#if changedFiles.length}
        <p class="muted">These rule files will be written and the engine reloaded:</p>
        <ul class="mono">
          {#each changedFiles as file (file)}<li>{file}</li>{/each}
        </ul>
      {:else}
        <p class="muted">The engine already runs these rules; applying reloads nothing new.</p>
      {/if}
    {/if}
    {#each warnings as warning, i (i)}<Notice tone="warn">{warning}</Notice>{/each}
  {/if}

  {#snippet footer()}
    {#if phase === 'stale'}
      <button type="button" onclick={() => onclose(false)}>Cancel</button>
      <button type="button" class="primary" onclick={runPreview}>Preview again</button>
    {:else if phase === 'failed' || phase === 'invalid'}
      <button type="button" onclick={() => onclose(false)}>Close</button>
    {:else}
      <button type="button" disabled={phase === 'committing'} onclick={() => onclose(false)}>Cancel</button>
      <button
        type="button"
        class={destructive ? 'danger' : 'primary'}
        disabled={phase !== 'ready'}
        onclick={confirm}
      >
        {phase === 'committing' ? 'Applying…' : confirmLabel}
      </button>
    {/if}
  {/snippet}
</Modal>
