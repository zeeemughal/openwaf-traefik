<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- "Check now" for the update notice: one POST /api/update/check (the backend asks GitHub, at most once a minute).
     With update_check: false it only says so - no request. `onchecked` gets the new notice (to refresh the page). -->
<script lang="ts">
  import { api } from '../api';
  import type { UpdateStatus } from '../api/types';
  import { messageOf } from '../resource.svelte';

  let { update, onchecked }: { update: UpdateStatus; onchecked?: (update: UpdateStatus) => void } = $props();
  let busy = $state(false);
  let message = $state('');

  async function checkNow() {
    if (!update.enabled) {
      message =
        update.reason === 'config_invalid'
          ? 'Skipped: openwaf.yml is invalid - no request was made.'
          : 'The update check is off (update_check: false in openwaf.yml) - no request was made.';
      return;
    }
    busy = true;
    message = '';
    try {
      const result = await api.checkUpdate();
      if (result.retry_after) {
        message = `Checked less than a minute ago - try again in ${result.retry_after} s.`;
      } else if (!result.checked) {
        message = 'No request was made (the update check is off).';
      } else if (result.update.ok === false) {
        message = `Could not check: ${result.update.error ?? 'unknown error'}`;
      } else if (result.update.update_available) {
        message = `OpenWAF ${result.update.latest} is available.`;
      } else {
        message = 'Up to date.';
      }
      onchecked?.(result.update);
    } catch (e) {
      message = `Could not check: ${messageOf(e)}`;
    } finally {
      busy = false;
    }
  }
</script>

<span class="check" data-testid="update-check">
  <button type="button" onclick={checkNow} disabled={busy}>{busy ? 'Checking…' : 'Check now'}</button>
  {#if message}<span class="muted" role="status">{message}</span>{/if}
</span>

<style>
  .check {
    display: inline-flex;
    flex-wrap: wrap;
    gap: var(--space-2);
    align-items: baseline;
  }
</style>
