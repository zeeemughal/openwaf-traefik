// SPDX-License-Identifier: Apache-2.0
/** @type {import('@sveltejs/vite-plugin-svelte').SvelteConfig} */
export default {
  compilerOptions: {
    // styles go to the CSS file (no <style> injected at runtime: CSP style-src 'self')
    css: 'external',
  },
};
