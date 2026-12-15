<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Log events. Every field comes from a request an attacker sent: plain text only, links built with href(). -->
<script lang="ts">
  import type { LogEvent } from '../api/types';
  import { href } from '../router.svelte';
  import ActionBadge from './ActionBadge.svelte';
  import Badge from './Badge.svelte';

  let { events }: { events: LogEvent[] } = $props();
</script>

{#if events.length}
  <div class="table-scroll">
    <table class="events">
      <thead>
        <tr>
          <th>Time</th>
          <th>Action</th>
          <th>Site</th>
          <th>Client</th>
          <th>Request</th>
          <th>Rule</th>
          <th>Score</th>
          <th></th>
        </tr>
      </thead>
      <tbody>
        {#each events as event (event.id)}
          <tr>
            <td class="nowrap">{event.time}</td>
            <td><ActionBadge action={event.action} /></td>
            <td class="wrap">{event.site}</td>
            <td class="nowrap">
              <a href={href('explain', event.ip)}>{event.ip}</a>
              {#if event.country}<span class="muted">{event.country}</span>{/if}
            </td>
            <td class="wrap request">
              <span class="mono">{event.method} {event.uri}</span>
              {#if event.ua}<div class="muted ua">{event.ua}</div>{/if}
            </td>
            <td class="wrap rule">
              <code>{event.rule_id}</code>
              <div class="muted">{event.category}{event.rule_msg ? ` · ${event.rule_msg}` : ''}</div>
              {#if event.tags?.length}
                <div class="tags">
                  {#each event.tags as tag (tag)}<Badge text={tag} tone="info" />{/each}
                </div>
              {/if}
            </td>
            <td>{event.score}</td>
            <td><a href={href('explain', event.unique_id || String(event.id))}>Explain</a></td>
          </tr>
        {/each}
      </tbody>
    </table>
  </div>
{:else}
  <p class="empty">No events match.</p>
{/if}

<style>
  .tags {
    display: flex;
    gap: 4px;
    flex-wrap: wrap;
    margin-top: 2px;
  }

  .nowrap {
    white-space: nowrap;
  }

  .request {
    min-width: 240px;
    max-width: 480px;
    overflow-wrap: anywhere;
  }

  .rule {
    min-width: 220px;
  }

  .ua {
    font-size: 12px;
  }
</style>
