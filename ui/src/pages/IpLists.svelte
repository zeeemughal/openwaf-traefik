<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import type { IpListName } from '../lib/api/types';
  import type { PendingChange } from '../lib/change';
  import ChangeHost from '../lib/components/ChangeHost.svelte';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import PageHeader from '../lib/components/PageHeader.svelte';
  import { Resource } from '../lib/resource.svelte';
  import { href } from '../lib/router.svelte';

  const config = new Resource(() => api.config());
  let change = $state<PendingChange | null>(null);
  let list = $state<IpListName>('block');
  let ip = $state('');

  onMount(() => config.reload());

  const LISTS: { name: IpListName; title: string; text: string }[] = [
    { name: 'block', title: 'Block list', text: 'Always denied (also in monitor mode).' },
    {
      name: 'allow',
      title: 'Allow list',
      text: 'Bypass the WAF completely – only addresses you fully trust.',
    },
  ];

  function add(event: SubmitEvent) {
    event.preventDefault();
    const value = ip.trim();
    const target = list;
    change = {
      title: target === 'block' ? `Block ${value}` : `Allow ${value}`,
      preview: () => api.addIp(target, value, { dryRun: true }),
      commit: (expect) => api.addIp(target, value, { expect }),
      destructive: target === 'allow',
      successText: `${value} added to the ${target} list`,
    };
  }

  function remove(target: IpListName, value: string) {
    change = {
      title: `Remove ${value} from the ${target} list`,
      preview: () => api.removeIp(target, value, { dryRun: true }),
      commit: (expect) => api.removeIp(target, value, { expect }),
      destructive: true,
      confirmLabel: 'Remove',
      successText: `${value} removed from the ${target} list`,
    };
  }
</script>

<PageHeader title="IP lists" description="Global allow and block lists (IP addresses or CIDR ranges)." />

{#if config.error}<ErrorNote message={config.error} />{/if}

<section class="card">
  <h2>Add an address</h2>
  <form class="form" onsubmit={add}>
    <label>
      List
      <select bind:value={list}>
        <option value="block">block</option>
        <option value="allow">allow</option>
      </select>
    </label>
    <label>IP or CIDR <input bind:value={ip} placeholder="203.0.113.0/24" required /></label>
    <button class="primary" type="submit" disabled={!ip.trim()}>Preview change</button>
  </form>
</section>

{#if config.data}
  {const data = $derived(config.data)}
  <div class="grid">
    {#each LISTS as l (l.name)}
      {const entries = $derived(l.name === 'block' ? data.ip_block : data.ip_allow)}
      <section class="card" aria-label={l.title}>
        <h2>{l.title} ({entries.length})</h2>
        <p class="muted">{l.text}</p>
        {#if entries.length}
          <ul>
            {#each entries as entry (entry)}
              <li>
                <a class="mono" href={href('explain', entry.split('/')[0] ?? entry)}>{entry}</a>
                <button type="button" onclick={() => remove(l.name, entry)} aria-label="Remove {entry}">
                  Remove
                </button>
              </li>
            {/each}
          </ul>
        {:else}
          <p class="empty">Empty.</p>
        {/if}
      </section>
    {/each}
  </div>
{/if}

<ChangeHost
  {change}
  ondone={(changed) => {
    change = null;
    if (changed) {
      ip = '';
      config.reload();
    }
  }}
/>

<style>
  ul {
    list-style: none;
    padding: 0;
    margin: 0;
  }

  li {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 8px;
    padding: 4px 0;
    border-bottom: 1px solid var(--border);
  }
</style>
