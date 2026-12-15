<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- A host name, path or router name in a narrow table column. A short one never wraps; a long one (a 52-character
     sslip.io host) may wrap after . - / @ : only, never inside a word. Plain text. -->
<script lang="ts">
  let { text, long = 24 }: { text: string; long?: number } = $props();

  const parts = $derived(text.length > long ? text.split(/(?<=[.\-/@:])/) : []);
</script>

{#if parts.length}{#each parts as part, i (i)}{part}<wbr />{/each}{:else}<span class="whole">
    {text}
  </span>{/if}

<style>
  .whole {
    white-space: nowrap;
  }
</style>
