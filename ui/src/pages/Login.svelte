<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Sign in with the backend's API token (OPENWAF_API_TOKEN). There are no user accounts. -->
<script lang="ts">
  import { api } from '../lib/api';
  import ErrorNote from '../lib/components/ErrorNote.svelte';
  import Notice from '../lib/components/Notice.svelte';
  import { messageOf } from '../lib/resource.svelte';
  import { session } from '../lib/session.svelte';

  let token = $state('');
  let error = $state('');
  let busy = $state(false);

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    const value = token.trim();
    if (!value) return;
    busy = true;
    error = '';
    try {
      await api.checkToken(value);
      session.signIn(value);
    } catch (e) {
      error = messageOf(e);
    } finally {
      busy = false;
      token = '';
    }
  }
</script>

<div class="wrap">
  <form class="card" onsubmit={submit}>
    <h1>OpenWAF</h1>
    <p class="muted">Sign in with the API token of the OpenWAF backend (<code>OPENWAF_API_TOKEN</code>).</p>
    {#if session.reason}<Notice tone="warn">{session.reason}</Notice>{/if}
    <label>
      API token
      <input type="password" autocomplete="current-password" bind:value={token} required />
    </label>
    {#if error}<ErrorNote message={error} />{/if}
    <button class="primary" type="submit" disabled={busy || !token.trim()}>
      {busy ? 'Checking…' : 'Sign in'}
    </button>
    <p class="muted small">
      The token is kept in this browser tab only (session storage) and is sent to this site's API.
    </p>
  </form>
</div>

<style>
  .wrap {
    min-height: 100vh;
    display: grid;
    place-items: center;
    padding: 16px;
  }

  form {
    width: min(400px, 100%);
    display: grid;
    gap: 12px;
  }

  .small {
    font-size: 12px;
    margin: 0;
  }
</style>
