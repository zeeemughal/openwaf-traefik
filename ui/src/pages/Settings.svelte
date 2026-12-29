<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { api, ApiError } from '../lib/api';
  import {
    GLOBAL_MODES,
    type CanaryResult,
    type GlobalMode,
    type UpdateStatus,
    type ValidateResult,
  } from '../lib/api/types';
  import type { PendingChange } from '../lib/change';
  import ChangeHost from '../lib/components/ChangeHost.svelte';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import Notice from '../lib/components/Notice.svelte';
  import PageHeader from '../lib/components/PageHeader.svelte';
  import UpdateCheck from '../lib/components/UpdateCheck.svelte';
  import { fmtAgo, pretty, splitList } from '../lib/format';
  import { Resource, messageOf } from '../lib/resource.svelte';
  import { UPGRADE_DOCS, releaseLink, updateNotice } from '../lib/update';

  const config = new Resource(() => api.config());
  const status = new Resource(() => api.status());
  let change = $state<PendingChange | null>(null);
  let mode = $state<GlobalMode>('block');
  let labels = $state({ allowed: true, stricter_only: true, exclude_rules: '' });
  let validation = $state<ValidateResult | null>(null);
  let validationErrors = $state<string[]>([]);
  let validationError = $state('');
  let yaml = $state('');
  let canary = $state<CanaryResult | null>(null);
  let canaryError = $state('');
  let busy = $state('');
  const update = $derived(status.data?.update);
  const notice = $derived(updateNotice(update));

  function setUpdate(value: UpdateStatus) {
    if (status.data) status.data = { ...status.data, update: value };
  }

  async function load() {
    void status.reload();
    await config.reload();
    if (config.data) {
      mode = config.data.mode;
      labels = {
        allowed: config.data.labels.allowed,
        stricter_only: config.data.labels.stricter_only,
        exclude_rules: config.data.labels.exclude_rules.join(', '),
      };
    }
  }

  onMount(load);

  function saveMode() {
    const value = mode;
    change = {
      title: `Global mode: ${value}`,
      description:
        value === 'monitor'
          ? 'Monitor logs attacks but lets them through (OpenWAF rules such as IP and country blocks still enforce).'
          : 'Block stops requests over the anomaly threshold.',
      preview: () => api.setMode(value, { dryRun: true }),
      commit: (expect) => api.setMode(value, { expect }),
      destructive: value === 'monitor',
      successText: `Global mode set to ${value}`,
    };
  }

  function saveLabels(event: SubmitEvent) {
    event.preventDefault();
    const body = {
      allowed: labels.allowed,
      stricter_only: labels.stricter_only,
      exclude_rules: splitList(labels.exclude_rules),
    };
    change = {
      title: 'Per-app label settings',
      description: body.stricter_only
        ? 'Apps may only make protection stricter.'
        : 'Apps may also relax protection: only if you trust everybody who can set Traefik / Docker labels.',
      preview: () => api.setLabels(body, { dryRun: true }),
      commit: (expect) => api.setLabels(body, { expect }),
      destructive: !body.stricter_only,
      successText: 'Label settings saved and applied',
    };
  }

  function applyNow() {
    change = {
      title: 'Apply openwaf.yml',
      description:
        'Generates the rules from openwaf.yml and reloads the engine (the previous rules are restored if it rejects them).',
      preview: () => api.applyPreview(),
      commit: (expect) => api.apply({ expect }),
      confirmLabel: 'Apply',
      successText: 'Rules applied',
    };
  }

  async function validate(text?: string) {
    busy = 'validate';
    validation = null;
    validationError = '';
    validationErrors = [];
    try {
      validation = await api.validate(text);
    } catch (e) {
      validationError = messageOf(e);
      if (e instanceof ApiError) validationErrors = (e.body.errors ?? []).map(String);
    } finally {
      busy = '';
    }
  }

  async function test() {
    busy = 'test';
    canary = null;
    canaryError = '';
    try {
      canary = await api.test();
    } catch (e) {
      canaryError = messageOf(e);
    } finally {
      busy = '';
    }
  }
</script>

<PageHeader title="Settings" description="Global mode, per-app label policy, and the configuration itself." />

{#if config.error}<ErrorNote message={config.error} />{/if}

<div class="grid">
  <section class="card stack">
    <h2>Global mode</h2>
    <p class="muted">Block attacks, or only log them (monitor) while you tune exclusions.</p>
    <label>
      Mode
      <select bind:value={mode}>
        {#each GLOBAL_MODES as m (m)}<option value={m}>{m}</option>{/each}
      </select>
    </label>
    <div class="card-actions">
      <button
        type="button"
        class="primary"
        onclick={saveMode}
        disabled={!config.data || mode === config.data.mode}
      >
        Preview change
      </button>
    </div>
  </section>

  <section class="card stack">
    <h2>Per-app settings (labels)</h2>
    <p class="muted">What apps may change with their Traefik / Docker labels.</p>
    {#if status.data && !status.data.engine_key}
      <Notice tone="warn">
        No engine key: the engine refuses every request (sites answer the plugin's error status, or pass
        uninspected with failOpen). Run <code>docker exec openwaf-backend openwaf apply</code> - it creates
        the key file that the plugin reads (<code>engineKeyFile</code>).
      </Notice>
    {/if}
    <form onsubmit={saveLabels} class="fields">
      <label class="check">
        <input type="checkbox" bind:checked={labels.allowed} /> Apps may set mode / paranoia with labels
      </label>
      <label class="check">
        <input type="checkbox" bind:checked={labels.stricter_only} /> Stricter only (apps cannot relax protection)
      </label>
      <label>
        Rules apps may exclude (ids or tags)
        <input bind:value={labels.exclude_rules} placeholder="942100, tag:attack-sqli" />
      </label>
      <div class="card-actions">
        <button type="submit" class="primary" disabled={!config.data}>Preview change</button>
      </div>
    </form>
  </section>

  <section class="card stack">
    <h2>Engine</h2>
    <p class="muted">Check openwaf.yml, send a harmless test attack, or apply openwaf.yml to the engine.</p>
    <div class="card-actions">
      <button type="button" onclick={() => validate()} disabled={busy !== ''}>Validate openwaf.yml</button>
      <button type="button" onclick={test} disabled={busy !== ''}>
        {busy === 'test' ? 'Testing…' : 'Test protection'}
      </button>
      <button type="button" class="primary" onclick={applyNow}>Apply…</button>
    </div>
    {#if validation?.ok || validationError || canary || canaryError}
      <div class="results">
        {#if validation?.ok}
          <Notice tone="ok">
            Valid. Rules generated and linted: {Object.keys(validation.files ?? {}).join(', ')}
          </Notice>
        {/if}
        {#if validationError}<ErrorNote message={validationError} errors={validationErrors} />{/if}
        {#if canary}<Notice tone="ok">{canary.message}</Notice>{/if}
        {#if canaryError}<ErrorNote message={canaryError} />{/if}
      </div>
    {/if}
  </section>
</div>

{#if update}
  <section class="card stack" data-testid="update-settings">
    <h2>Updates</h2>
    {#if update.reason === 'config_invalid'}
      <p class="muted">
        Update check skipped: openwaf.yml is invalid (no request is made until it is fixed).
      </p>
    {:else if !update.enabled}
      <p class="muted">
        Update check is off (<code>update_check: false</code> in openwaf.yml): no request is made.
      </p>
    {:else}
      <p class="muted">
        Once a day, and when you click <b>Check now</b>, the backend asks GitHub's API for the latest release
        (GitHub sees this server's IP address). It only tells you - the dashboard downloads and installs
        nothing. Turn it off with <code>update_check: false</code>.
      </p>
      <p class="muted">
        You run {update.current}.
        {#if notice}
          OpenWAF {notice.latest} is available -
          <a href={releaseLink(notice.latest)} target="_blank" rel="noopener noreferrer">release notes</a>.
        {:else if update.latest && releaseLink(update.latest)}
          Latest release: {update.latest}.
        {/if}
        {#if !update.checked_at}
          Not checked yet.
        {:else if update.ok}
          Checked {fmtAgo(update.checked_at)}.
        {:else}
          Could not check {fmtAgo(update.checked_at)}: {update.error}
        {/if}
      </p>
      {#if notice}
        <p class="muted">
          To upgrade, run this on the host in your OpenWAF checkout - see the
          <a href={UPGRADE_DOCS} target="_blank" rel="noopener noreferrer">upgrade guide</a>:
        </p>
        <pre class="command" data-testid="upgrade-command">{notice.command}</pre>
      {/if}
    {/if}
    <div class="card-actions">
      <UpdateCheck {update} onchecked={setUpdate} />
    </div>
  </section>
{/if}

<section class="card stack">
  <h2>Check YAML</h2>
  <p class="muted">Paste an openwaf.yml to check it (nothing is saved).</p>
  <textarea rows="8" spellcheck="false" bind:value={yaml} aria-label="YAML to check"></textarea>
  <div class="card-actions">
    <button type="button" onclick={() => validate(yaml)} disabled={!yaml.trim() || busy !== ''}>Check</button>
  </div>
</section>

{#if config.data}
  <section class="card stack">
    <h2>Effective configuration</h2>
    <p class="muted">openwaf.yml with every default filled in.</p>
    <pre class="config">{pretty(config.data)}</pre>
  </section>
{/if}

<ChangeHost
  {change}
  ondone={(changed) => {
    change = null;
    if (changed) load();
  }}
/>

<style>
  .fields {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    flex: 1;
  }

  .fields > .card-actions {
    margin-top: auto;
  }

  .results {
    display: grid;
    gap: var(--space-2);
  }

  .muted {
    margin: 0;
  }

  .command {
    margin: 0;
    padding: 8px 10px;
    background: var(--surface-2);
    border-radius: var(--radius);
    white-space: pre-wrap;
    word-break: break-all;
  }

  .config {
    margin: 0;
    max-height: 480px;
    overflow: auto;
    background: var(--surface-2);
    padding: 10px;
    border-radius: var(--radius);
  }
</style>
