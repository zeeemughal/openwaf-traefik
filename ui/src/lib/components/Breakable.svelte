<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- A host name, path or router name that may wrap after . - / @ : only, never inside a word (a long sslip.io host
     in a narrow table column). Plain text. -->
<script lang="ts">
  let { text }: { text: string } = $props();

  const parts = $derived(text.split(/(?<=[.\-/@:])/));
</script>

{#each parts as part, i (i)}{part}<wbr />{/each}
