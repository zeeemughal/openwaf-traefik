<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Country and anonymous-network settings (read-only here: edit openwaf.yml) and the state of the downloaded lists. -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import type { ListName, ListState } from '../lib/api/types';
  import type { PendingChange } from '../lib/change';
  import Badge from '../lib/components/Badge.svelte';
  import ChangeHost from '../lib/components/ChangeHost.svelte';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import Notice from '../lib/components/Notice.svelte';
  import PageHeader from '../lib/components/PageHeader.svelte';
  import { fmtAgo, fmtDuration, fmtNumber, fmtTime } from '../lib/format';
  import { Resource } from '../lib/resource.svelte';

  const config = new Resource(() => api.config());
  const status = new Resource(() => api.status());
  let change = $state<PendingChange | null>(null);

  onMount(() => {
    config.reload();
    status.reload();
  });

  function updateNow(force: boolean) {
    change = {
      title: force ? 'Download all lists again' : 'Update the lists now',
      description:
        'Downloads the lists the config uses (or all of them if it uses none) from their sources and re-applies the ' +
        'rules if a list changed. A failed download keeps the list in use, and so does a list that changes too ' +
        'much (the safety check holds it; the next download is checked again, or accept it below after checking ' +
        'it). This can take a minute.',
      commit: () => api.updateLists(undefined, force),
      confirmLabel: 'Update now',
      successText: 'Lists updated',
    };
  }

  // the safety check held an update of this list: an admin may accept it (explicitly, for this list only)
  function acceptLarge(name: ListName, refused: ListState['refused']) {
    const beyond = refused?.beyond_hard_cap === true;
    const what = refused?.summary ? `It changes: ${refused.summary}. ` : `${refused?.reason ?? ''} `;
    change = {
      title: beyond ? `Accept the new ${name} list beyond the hard limit` : `Accept the new ${name} list`,
      description:
        what +
        (beyond
          ? 'This EXCEEDS THE HARD LIMIT for accepted updates (four /8s / a /20) - accept it only after a known ' +
            'reorganisation of the source. '
          : '') +
        `Accept it only if the change is expected: only the held list you see here (sha256 ${refused?.sha256 ?? '?'}) ` +
        'is applied - if a newer one was held meanwhile, nothing is applied and you review that one. The entry ' +
        'checks still apply.',
      commit: () => api.updateLists([name], false, true, beyond, refused?.sha256 ?? ''),
      confirmLabel: beyond ? 'Accept beyond the hard limit' : 'Accept and apply',
      destructive: true,
      successText: `The new ${name} list is applied`,
    };
  }

  const NAMES: ListName[] = ['geo', 'tor', 'vpn', 'datacenter', 'crawlers', 'relay'];
</script>

<PageHeader
  title="Countries & networks"
  description="Country rules, Tor / VPN / datacenter networks and their lists."
>
  {#snippet actions()}
    <button type="button" class="primary" onclick={() => updateNow(false)}>Update lists now…</button>
    <button type="button" onclick={() => updateNow(true)}>Force download…</button>
  {/snippet}
</PageHeader>

{#if config.error}<ErrorNote message={config.error} />{/if}
{#if status.error}<ErrorNote message={status.error} />{/if}

<Notice>
  These settings are read-only in the UI for now: edit <code>countries:</code> / <code>anon:</code> in openwaf.yml
  and apply it (Settings).
</Notice>

{#if config.data}
  {const c = $derived(config.data)}
  <div class="grid top">
    <section class="card">
      <h2>Countries</h2>
      <p>
        Mode: <Badge text={c.countries.mode} tone={c.countries.mode === 'off' ? 'neutral' : 'info'} />
        · database <code>{c.countries.database}</code>
      </p>
      <p>Countries: {c.countries.list.length ? c.countries.list.join(', ') : 'none'}</p>
      <p class="muted">
        Paths that skip country, network and bare-IP blocks (plain GET / HEAD only, e.g. Let's Encrypt):
        {c.network_exempt_paths.join(', ') || 'none'}
      </p>
      {#if Object.keys(c.countries.sites).length}
        <p class="muted">Per-site rules: {Object.keys(c.countries.sites).join(', ')}</p>
      {/if}
    </section>
    <section class="card">
      <h2>Anonymous networks</h2>
      <ul class="plain">
        <li>Tor: <Badge text={c.anon.tor} tone={c.anon.tor === 'block' ? 'danger' : 'neutral'} /></li>
        <li>VPN: <Badge text={c.anon.vpn} tone={c.anon.vpn === 'block' ? 'danger' : 'neutral'} /></li>
        <li>
          Datacenter: <Badge
            text={c.anon.datacenter}
            tone={c.anon.datacenter === 'block' ? 'danger' : 'neutral'}
          />
        </li>
        <li>Search engine crawlers always allowed: {c.anon.allow_crawlers ? 'yes' : 'no'}</li>
        <li>iCloud Private Relay always allowed: {c.anon.allow_relay ? 'yes' : 'no'}</li>
      </ul>
    </section>
  </div>
{/if}

{#if status.data}
  {const s = $derived(status.data)}
  <section class="card">
    <h2>Lists</h2>
    <p class="muted">
      Automatic updates: {s.lists_auto.enabled ? `every ${fmtDuration(s.lists_auto.interval)}` : 'off'} · last round
      {fmtAgo(s.lists_auto.last_run)}{s.lists_auto.next_run
        ? ` · next ${fmtTime(s.lists_auto.next_run)}`
        : ''}
    </p>
    {#if s.lists_auto.error}<ErrorNote message="Last automatic update: {s.lists_auto.error}" />{/if}
    <div class="table-scroll">
      <table>
        <thead><tr><th>List</th><th>Status</th><th>Entries</th><th>Updated</th><th>Source</th></tr></thead>
        <tbody>
          {#each NAMES as name (name)}
            {const item = $derived(s.lists[name] ?? {})}
            <tr>
              <td><code>{name}</code></td>
              <td>
                {#if item.refused}
                  <Badge text="update held" tone="warn" />
                  {#if item.refused.used_by_monitor}<Badge
                      text="held list used in monitor mode"
                      tone="info"
                    />{/if}
                  {#if item.refused.problem}
                    <span class="wrap">
                      {item.refused.problem}{item.refused.since
                        ? ` (held since ${fmtTime(item.refused.since)})`
                        : ''}
                    </span>
                    {#if item.refused.summary}<div class="wrap muted">{item.refused.summary}</div>{/if}
                    {#if item.refused.sha256}<div class="wrap muted">
                        sha256 <code title={item.refused.sha256}>{item.refused.sha256.slice(0, 12)}</code>
                        <span>({item.refused.sha256})</span>
                      </div>{/if}
                    <div class="wrap muted">
                      The list in use is kept; the next download is checked again and applies by itself when
                      it is normal.{item.refused.used_by_monitor
                        ? ' Monitor mode uses the held list (it only logs); block mode uses the list in use.'
                        : ''}
                    </div>
                  {:else}<span class="wrap">{item.refused.reason}</span>{/if}
                  <button type="button" onclick={() => acceptLarge(name, item.refused)}>
                    Accept new list…
                  </button>
                {:else if item.error}<Badge text="error" tone="danger" />
                  <span class="wrap">{item.error}</span>
                {:else if item.available}<Badge text="available" tone="ok" />
                {:else}<Badge text="not downloaded" />{/if}
              </td>
              <td>{item.entries !== undefined ? fmtNumber(item.entries) : (item.version ?? '-')}</td>
              <td>{fmtTime(item.updated)}</td>
              <td class="wrap">
                {#if item.source_info}{item.source_info.title} – {item.source_info.credit} ({item.source_info
                    .license}){/if}
              </td>
            </tr>
          {/each}
        </tbody>
      </table>
    </div>
  </section>
{/if}

<ChangeHost
  {change}
  ondone={(changed) => {
    change = null;
    if (changed) status.reload();
  }}
/>

<style>
  .top {
    margin-top: 16px;
  }

  .plain {
    list-style: none;
    padding: 0;
    margin: 0;
    display: grid;
    gap: 4px;
  }

  p {
    margin: 0 0 6px;
  }
</style>
