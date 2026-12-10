<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import Badge from './Badge.svelte';

  let { action }: { action: string } = $props();
  const TONES: Record<string, 'danger' | 'warn' | 'info' | 'neutral'> = {
    blocked: 'danger',
    monitored: 'warn',
    counted: 'info',
    logged: 'neutral',
  };
</script>

<Badge text={action} tone={TONES[action] ?? 'neutral'} />
