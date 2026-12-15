<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- An error message (and the config errors the backend listed). -->
<script lang="ts">
  let { message, errors = [] }: { message: string; errors?: string[] } = $props();
</script>

<div class="error" role="alert">
  <strong>{message}</strong>
  {#if errors.length}
    <ul>
      {#each errors as error, i (i)}<li>{error}</li>{/each}
    </ul>
  {/if}
</div>

<style>
  .error {
    margin-bottom: var(--space-3);
    background: var(--danger-bg);
    border: 1px solid var(--danger);
    border-radius: var(--radius);
    padding: 8px 12px;
    word-break: break-word;
  }

  ul {
    margin: 6px 0 0;
    padding-left: 18px;
  }
</style>
