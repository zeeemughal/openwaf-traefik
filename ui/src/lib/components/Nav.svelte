<!-- SPDX-License-Identifier: Apache-2.0 -->
<script lang="ts">
  import { href, ROUTES, router } from '../router.svelte';

  let { onsignout }: { onsignout: () => void } = $props();
  const current = $derived(router.location.path === 'explain' ? 'logs' : router.location.path);
</script>

<nav aria-label="Main">
  <div class="brand">OpenWAF</div>
  <ul>
    {#each ROUTES as route (route.path)}
      <li>
        <a href={href(route.path)} aria-current={current === route.path ? 'page' : undefined}>
          {route.title}
        </a>
      </li>
    {/each}
  </ul>
  <button type="button" class="signout" onclick={onsignout}>Sign out</button>
</nav>

<style>
  nav {
    background: var(--surface);
    border-right: 1px solid var(--border);
    padding: 16px 10px;
    display: flex;
    flex-direction: column;
    gap: 12px;
    min-height: 100vh;
    position: sticky;
    top: 0;
  }

  .brand {
    font-weight: 700;
    font-size: 1.1rem;
    padding: 0 8px;
  }

  ul {
    list-style: none;
    margin: 0;
    padding: 0;
    display: grid;
    gap: 2px;
  }

  a {
    display: block;
    padding: 6px 8px;
    border-radius: var(--radius);
    color: var(--text);
    text-decoration: none;
  }

  a:hover {
    background: var(--surface-2);
  }

  a[aria-current='page'] {
    background: var(--info-bg);
    color: var(--accent);
    font-weight: 600;
  }

  .signout {
    margin-top: auto;
  }

  @media (width <= 760px) {
    nav {
      min-height: 0;
      position: static;
      border-right: none;
      border-bottom: 1px solid var(--border);
    }

    ul {
      display: flex;
      flex-wrap: wrap;
    }

    .signout {
      margin-top: 0;
      align-self: flex-start;
    }
  }
</style>
