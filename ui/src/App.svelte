<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import type { Component } from 'svelte';
  import Nav from './lib/components/Nav.svelte';
  import Toasts from './lib/components/Toasts.svelte';
  import { ROUTES, router } from './lib/router.svelte';
  import { session } from './lib/session.svelte';
  import Apps from './pages/Apps.svelte';
  import Audit from './pages/Audit.svelte';
  import Countries from './pages/Countries.svelte';
  import CustomRules from './pages/CustomRules.svelte';
  import Exclusions from './pages/Exclusions.svelte';
  import Explain from './pages/Explain.svelte';
  import IpLists from './pages/IpLists.svelte';
  import Login from './pages/Login.svelte';
  import Logs from './pages/Logs.svelte';
  import Overview from './pages/Overview.svelte';
  import RateLimits from './pages/RateLimits.svelte';
  import Settings from './pages/Settings.svelte';
  import Sites from './pages/Sites.svelte';

  const PAGES: Record<string, Component> = {
    overview: Overview,
    sites: Sites,
    apps: Apps,
    logs: Logs,
    explain: Explain,
    'ip-lists': IpLists,
    exclusions: Exclusions,
    countries: Countries,
    'custom-rules': CustomRules,
    'rate-limits': RateLimits,
    settings: Settings,
    audit: Audit,
  };

  const Page = $derived(PAGES[router.location.path] ?? Overview);
  const title = $derived(
    router.location.path === 'explain'
      ? 'Explain'
      : (ROUTES.find((r) => r.path === router.location.path)?.title ?? 'Overview'),
  );

  $effect(() => {
    document.title = session.signedIn ? `${title} · OpenWAF` : 'Sign in · OpenWAF';
  });
</script>

{#if session.signedIn}
  <div class="layout">
    <Nav onsignout={() => session.signOut()} />
    <main>
      {#key `${router.location.path}/${router.location.param}?${router.location.query}`}
        <Page />
      {/key}
    </main>
  </div>
{:else}
  <Login />
{/if}
<Toasts />

<style>
  .layout {
    display: grid;
    grid-template-columns: 210px minmax(0, 1fr);
    min-height: 100vh;
  }

  main {
    padding: 20px 24px 60px;
    min-width: 0;
    max-width: 1400px;
  }

  @media (width <= 900px) {
    .layout {
      grid-template-columns: 1fr;
    }

    main {
      padding: 16px;
    }
  }
</style>
