<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import type { PendingChange } from '../lib/change';
  import ChangeHost from '../lib/components/ChangeHost.svelte';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import PageHeader from '../lib/components/PageHeader.svelte';
  import { Resource } from '../lib/resource.svelte';

  const config = new Resource(() => api.config());
  let change = $state<PendingChange | null>(null);
  let text = $state('');
  let saved = $state('');

  onMount(async () => {
    await config.reload();
    saved = config.data?.custom_rules ?? '';
    text = saved;
  });

  function save() {
    const rules = text;
    change = {
      title: 'Save custom rules',
      description:
        'The rules are validated now; the engine checks their syntax (httpd -t) when they are applied and the ' +
        'previous rules are restored if it rejects them.',
      preview: () => api.setCustomRules(rules, { dryRun: true }),
      commit: (expect) => api.setCustomRules(rules, { expect }),
      successText: 'Custom rules saved and applied',
    };
  }
</script>

<PageHeader title="Custom rules" description="Your own ModSecurity rules, loaded before the CRS rules." />

{#if config.error}<ErrorNote message={config.error} />{/if}

<section class="card">
  <p class="muted">
    Only <code>SecRule</code>, <code>SecAction</code>, <code>SecMarker</code>, <code>SecRuleRemove*</code> and
    <code>SecRuleUpdate*</code>; rule ids 1-99999 or 1000000-3999999; no <code>exec:</code> or file operators.
  </p>
  <label>
    <span class="sr-only">Custom rules</span>
    <textarea rows="18" spellcheck="false" bind:value={text}></textarea>
  </label>
  <div class="row actions">
    <button type="button" onclick={() => (text = saved)} disabled={text === saved}>Discard edits</button>
    <button type="button" class="primary" onclick={save} disabled={text === saved || !config.data}>
      Preview change
    </button>
  </div>
</section>

<ChangeHost
  {change}
  ondone={(changed) => {
    change = null;
    if (changed) saved = text;
  }}
/>

<style>
  .actions {
    justify-content: flex-end;
    margin-top: 10px;
  }
</style>
