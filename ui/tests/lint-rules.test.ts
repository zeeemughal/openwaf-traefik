// SPDX-License-Identifier: Apache-2.0
// The XSS bans in eslint.config.js actually fire (a rule with a wrong selector would silently pass everything).
import { ESLint } from 'eslint';
import { describe, expect, it } from 'vitest';

const PROBE = `<script lang="ts">
  import { href } from '../src/lib/router.svelte';
  let { url, html }: { url: string; html: string } = $props();
</script>

<a href={url}>data</a>
<a href="https://{url}">data in a URL</a>
<a href={href('/logs')}>ok</a>
<a href="#/overview">ok</a>
{@html html}
`;

describe('eslint security rules', () => {
  it('ban data-driven links and {@html}, allow href()', async () => {
    // the probe is not a file in the TypeScript project: no type information (none of these rules needs it)
    const eslint = new ESLint({
      overrideConfig: { languageOptions: { parserOptions: { projectService: false, project: null } } },
    });
    const [result] = await eslint.lintText(PROBE, { filePath: 'tests/probe.svelte' });
    const lines = (result?.messages ?? []).map((m) => `${m.line}:${m.ruleId}`);
    expect(lines).toEqual(
      expect.arrayContaining([
        '6:no-restricted-syntax',
        '7:no-restricted-syntax',
        '10:svelte/no-at-html-tags',
      ]),
    );
    expect(lines.filter((l) => l.startsWith('8:') || l.startsWith('9:'))).toEqual([]);
  }, 60000);
});
