// SPDX-License-Identifier: Apache-2.0
import js from '@eslint/js';
import svelte from 'eslint-plugin-svelte';
import globals from 'globals';
import ts from 'typescript-eslint';
import svelteConfig from './svelte.config.js';

export default ts.config(
  { ignores: ['dist/', 'node_modules/', 'test-results/', 'playwright-report/'] },
  js.configs.recommended,
  ...ts.configs.strict,
  ...svelte.configs.recommended,
  {
    languageOptions: { globals: { ...globals.browser, ...globals.node } },
  },
  {
    files: ['**/*.svelte', '**/*.svelte.ts'],
    languageOptions: {
      parserOptions: {
        projectService: true,
        extraFileExtensions: ['.svelte'],
        parser: ts.parser,
        svelteConfig,
      },
    },
  },
  {
    rules: {
      // everything shown comes from logs an attacker controls: never render HTML
      'svelte/no-at-html-tags': 'error',
      'no-restricted-syntax': [
        'error',
        { selector: "MemberExpression[property.name='innerHTML']", message: 'Never use innerHTML (XSS).' },
        { selector: "MemberExpression[property.name='outerHTML']", message: 'Never use outerHTML (XSS).' },
        {
          selector: "CallExpression[callee.property.name='insertAdjacentHTML']",
          message: 'No HTML strings.',
        },
        { selector: "CallExpression[callee.name='alert']", message: 'Use the in-page dialogs.' },
        { selector: "CallExpression[callee.name='confirm']", message: 'Use ConfirmDialog.' },
        // links from data (e.g. a host from the logs) could be `javascript:` URLs: build every href with href()
        // from lib/router.svelte.ts, which always yields `#/...`, or - the one external link - releaseLink() from
        // lib/update.ts (a fixed GitHub release URL + a strictly checked version, null otherwise)
        {
          selector:
            "SvelteAttribute[key.name='href'] > SvelteMustacheTag:not([expression.callee.name='href']):not([expression.callee.name='releaseLink'])",
          message: 'Build links with href() from lib/router.svelte.ts (never a URL from data).',
        },
        {
          selector: "SvelteShorthandAttribute[key.name='href']",
          message: 'Build links with href() from lib/router.svelte.ts (never a URL from data).',
        },
      ],
      'no-console': ['error', { allow: ['error'] }],
      '@typescript-eslint/no-unused-vars': ['error', { argsIgnorePattern: '^_', ignoreRestSiblings: true }],
    },
  },
);
