<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import { onMount } from 'svelte';
  import { api } from '../lib/api';
  import Badge from '../lib/components/Badge.svelte';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import PageHeader from '../lib/components/PageHeader.svelte';
  import RefreshButton from '../lib/components/RefreshButton.svelte';
  import { pretty } from '../lib/format';
  import { Resource } from '../lib/resource.svelte';

  let count = $state(200);
  const audit = new Resource(async () => (await api.audit(count)).slice().reverse());

  onMount(() => audit.reload());
</script>

<PageHeader
  title="Audit log"
  description="Every change from the CLI, the MCP server, the REST API and this UI – newest first. Changes made here show the UI container's address as actor."
>
  {#snippet actions()}
    <label class="row">
      Entries
      <select bind:value={count} onchange={() => audit.reload()}>
        {#each [50, 200, 1000] as n (n)}<option value={n}>{n}</option>{/each}
      </select>
    </label>
    <RefreshButton resources={[audit]} />
  {/snippet}
</PageHeader>

{#if audit.error}<ErrorNote message={audit.error} />{/if}
{#if audit.data}
  <section class="card">
    {#if audit.data.length}
      <div class="table-scroll">
        <table>
          <thead>
            <tr>
              <th>Time</th><th>Interface</th><th>Actor</th><th>Command</th><th>Result</th><th>Details</th>
            </tr>
          </thead>
          <tbody>
            {#each audit.data as entry, i (i)}
              <tr>
                <td class="nowrap">{entry.time}</td>
                <td>{entry.interface}</td>
                <td class="wrap">{entry.actor}</td>
                <td><code>{entry.command}</code></td>
                <td>
                  {#if entry.result?.ok}<Badge text="ok" tone="ok" />{:else}<Badge
                      text="failed"
                      tone="danger"
                    />{/if}
                  {#if typeof entry.result?.error === 'string'}<div class="wrap small">
                      {entry.result.error}
                    </div>{/if}
                </td>
                <td>
                  <details>
                    <summary>arguments / result</summary>
                    <pre>{pretty({ arguments: entry.arguments, result: entry.result })}</pre>
                  </details>
                </td>
              </tr>
            {/each}
          </tbody>
        </table>
      </div>
    {:else}
      <p class="empty">No changes recorded yet.</p>
    {/if}
  </section>
{/if}

<style>
  .nowrap {
    white-space: nowrap;
  }

  .small {
    font-size: 12px;
  }

  pre {
    max-width: 560px;
    max-height: 300px;
    overflow: auto;
  }
</style>
