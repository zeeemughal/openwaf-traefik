<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import type { CanaryResult, UpdateStatus } from '../lib/api/types';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import Notice from '../lib/components/Notice.svelte';
  import PageHeader from '../lib/components/PageHeader.svelte';
  import RefreshButton from '../lib/components/RefreshButton.svelte';
  import StatTile from '../lib/components/StatTile.svelte';
  import TimeChart from '../lib/components/TimeChart.svelte';
  import TopList from '../lib/components/TopList.svelte';
  import UpdateCheck from '../lib/components/UpdateCheck.svelte';
  import { fmtAgo, fmtNumber } from '../lib/format';
  import { Resource, messageOf } from '../lib/resource.svelte';
  import { UPGRADE_DOCS, dismissVersion, dismissedVersion, releaseLink, updateNotice } from '../lib/update';

  const PERIODS = [
    { hours: 1, label: 'Last hour' },
    { hours: 6, label: 'Last 6 hours' },
    { hours: 24, label: 'Last 24 hours' },
    { hours: 168, label: 'Last 7 days' },
    { hours: 720, label: 'Last 30 days' },
  ];

  let hours = $state(24);
  const status = new Resource(() => api.status());
  const stats = new Resource(() => api.stats(hours));
  let canary = $state<CanaryResult | null>(null);
  let canaryError = $state('');
  let testing = $state(false);

  onMount(() => {
    status.reload();
    stats.reload();
  });

  async function runCanary() {
    testing = true;
    canary = null;
    canaryError = '';
    try {
      canary = await api.test();
    } catch (e) {
      canaryError = messageOf(e);
    } finally {
      testing = false;
    }
  }

  const s = $derived(status.data);
  const engineTone = $derived(
    !s
      ? 'neutral'
      : ['reloaded', 'started'].includes(s.engine.result)
        ? 'ok'
        : s.engine.result === 'unknown'
          ? 'warn'
          : 'danger',
  );
  const update = $derived(updateNotice(s?.update));
  let dismissed = $state(dismissedVersion());

  function dismissUpdate(version: string) {
    dismissVersion(version);
    dismissed = version;
  }

  function setUpdate(value: UpdateStatus) {
    if (status.data) status.data = { ...status.data, update: value };
  }

  const attacks = $derived(
    stats.data ? stats.data.totals.blocked + stats.data.totals.monitored + stats.data.totals.counted : 0,
  );
</script>

<PageHeader title="Overview" description="Protection status and what the WAF stopped.">
  {#snippet actions()}
    <button type="button" onclick={runCanary} disabled={testing}>
      {testing ? 'Testing…' : 'Test protection'}
    </button>
    <RefreshButton resources={[status, stats]} />
  {/snippet}
</PageHeader>

{#if canary}
  <Notice tone="ok">Canary: {canary.message}</Notice>
{:else if canaryError}
  <ErrorNote message="Canary: {canaryError}" />
{/if}

{#if status.error}<ErrorNote message={status.error} />{/if}
{#if update && update.latest !== dismissed}
  <Notice tone="info">
    <div class="update" data-testid="update-notice">
      <span>
        OpenWAF {update.latest} is available (you run {update.current}) -
        <a href={releaseLink(update.latest)} target="_blank" rel="noopener noreferrer">release notes</a>
      </span>
      <span class="update-actions">
        {#if s?.update}<UpdateCheck update={s.update} onchecked={setUpdate} />{/if}
        <button type="button" class="link" onclick={() => dismissUpdate(update.latest)}>Dismiss</button>
      </span>
    </div>
    <div class="upgrade">
      Upgrade on the host in your OpenWAF checkout - see the
      <a href={UPGRADE_DOCS} target="_blank" rel="noopener noreferrer">upgrade guide</a>:
      <code data-testid="upgrade-command">{update.command}</code>
    </div>
  </Notice>
{/if}

{#if s}
  {#if s.config_error}<ErrorNote message="openwaf.yml is invalid: {s.config_error}" />{/if}
  {#each s.warnings as warning, i (i)}<Notice tone="warn">{warning}</Notice>{/each}
  <div class="tiles">
    <StatTile
      label="Global mode"
      value={s.mode ?? '-'}
      tone={s.mode === 'block' ? 'ok' : 'warn'}
      hint="paranoia {s.paranoia ?? '-'}, threshold {s.inbound_threshold ?? '-'}"
    />
    <StatTile
      label="Engine"
      value={s.engine.result}
      tone={engineTone}
      hint={s.engine.time ? `${fmtAgo(s.engine.time)} · ${s.engine.message ?? ''}` : (s.engine.message ?? '')}
    />
    <StatTile
      label="Rules in sync"
      value={s.rules_in_sync ? 'yes' : 'no'}
      tone={s.rules_in_sync ? 'ok' : 'warn'}
      hint={s.rules_in_sync ? 'the engine runs openwaf.yml' : 'apply openwaf.yml (Settings)'}
    />
    <StatTile
      label="Blocked (24 h)"
      value={fmtNumber(s.collector.blocked_24h)}
      hint="{fmtNumber(s.collector.events)} events stored · collected {fmtAgo(s.collector.last_run)}"
    />
    <StatTile
      label="Lists"
      value={s.lists_auto.enabled ? 'auto update on' : 'auto update off'}
      tone={s.lists_auto.error ? 'danger' : 'neutral'}
      hint={s.lists_auto.error ? s.lists_auto.error : `last round ${fmtAgo(s.lists_auto.last_run)}`}
    />
  </div>
{/if}

<section class="card">
  <div class="row head">
    <h2>Events over time</h2>
    <label class="period">
      <span class="sr-only">Period</span>
      <select bind:value={hours} onchange={() => stats.reload()}>
        {#each PERIODS as p (p.hours)}<option value={p.hours}>{p.label}</option>{/each}
      </select>
    </label>
  </div>
  {#if stats.error}<ErrorNote message={stats.error} />{/if}
  {#if stats.data}
    <p class="muted">
      {fmtNumber(attacks)} attacks ({fmtNumber(stats.data.totals.blocked)} blocked, {fmtNumber(
        stats.data.totals.monitored,
      )} monitored, {fmtNumber(stats.data.totals.counted)} counted). Only requests a rule matched are recorded;
      allowed clean traffic is not counted.
    </p>
    <TimeChart buckets={stats.data.series} bucket={stats.data.bucket} />
  {/if}
</section>

{#if stats.data}
  <div class="grid lists">
    <TopList
      title="Top rules"
      rows={stats.data.top_rules.map((r) => ({
        label: r.rule_id,
        sub: r.rule_msg,
        count: r.count,
        link: ['logs', '', { rule_id: r.rule_id, hours: String(hours) }],
      }))}
    />
    <TopList
      title="Top client IPs"
      rows={stats.data.top_ips.map((r) => ({
        label: r.ip,
        sub: r.country,
        count: r.count,
        link: ['explain', r.ip],
      }))}
    />
    <TopList
      title="Top countries"
      rows={stats.data.top_countries.map((r) => ({ label: r.country, count: r.count }))}
    />
    <TopList
      title="Top sites"
      rows={stats.data.top_sites.map((r) => ({
        label: r.site,
        count: r.count,
        link: ['logs', '', { site: r.site, hours: String(hours) }],
      }))}
    />
    <TopList
      title="Attack categories"
      rows={stats.data.top_categories.map((r) => ({
        label: r.category,
        count: r.count,
        link: ['logs', '', { category: r.category, hours: String(hours) }],
      }))}
    />
    <TopList
      title="Attacks by network"
      rows={(stats.data.top_networks ?? []).map((r) => ({
        label: r.network,
        count: r.count,
        link: ['logs', '', { network: r.network, hours: String(hours) }],
      }))}
    />
  </div>
{/if}

<style>
  .tiles {
    display: grid;
    gap: var(--space-3);
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 160px), 1fr));
    margin-bottom: var(--space-4);
  }

  .lists {
    --grid-min: 320px;
  }

  .update-actions {
    display: inline-flex;
    gap: var(--space-2);
    align-items: baseline;
  }

  .upgrade {
    margin-top: var(--space-2);
  }

  .upgrade code {
    word-break: break-all;
  }

  .update {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
    justify-content: space-between;
    align-items: baseline;
  }

  .head {
    justify-content: space-between;
  }

  .period {
    margin-left: auto;
  }

  .muted {
    margin-top: 0;
  }
</style>
