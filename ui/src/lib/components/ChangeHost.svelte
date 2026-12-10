<!-- SPDX-License-Identifier: Apache-2.0 -->
<!-- Renders the pending change of a page (if any) and reports whether it was made. -->
<script lang="ts">
  import type { PendingChange } from '../change';
  import ChangeDialog from './ChangeDialog.svelte';

  let { change, ondone }: { change: PendingChange | null; ondone: (changed: boolean) => void } = $props();
</script>

{#if change}
  <ChangeDialog {...change} onclose={ondone} />
{/if}
