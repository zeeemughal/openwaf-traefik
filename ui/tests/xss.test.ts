// SPDX-License-Identifier: Apache-2.0
// Everything shown from logs is attacker-controlled: it must render as text, never as HTML.
import { render, screen, waitFor } from '@testing-library/svelte';
import { describe, expect, it } from 'vitest';
import EventTable from '../src/lib/components/EventTable.svelte';
import TopList from '../src/lib/components/TopList.svelte';
import Explain from '../src/pages/Explain.svelte';
import { fakeBackend, XSS, xssRan } from './helpers';
import { hostileEvent, hostileExplain } from './fixtures';

function noInjectedElements(container: HTMLElement) {
  expect(container.querySelector('script')).toBeNull();
  expect(container.querySelector('img')).toBeNull();
  expect(container.querySelector('svg')).toBeNull();
  expect(container.querySelector('[onerror],[onload]')).toBeNull();
  expect(xssRan()).toBe(false);
}

describe('XSS: log data renders as text', () => {
  it('event table', () => {
    const { container } = render(EventTable, { props: { events: [hostileEvent(1), hostileEvent(2)] } });
    expect(screen.getAllByText(XSS.img, { exact: true })).toHaveLength(2); // the user agent, verbatim
    expect(container.textContent).toContain(`/search?q=${XSS.script}`);
    expect(container.textContent).toContain(XSS.svg);
    noInjectedElements(container);
  });

  it('top lists (overview)', () => {
    const { container } = render(TopList, {
      title: 'Top rules',
      rows: [{ label: XSS.script, sub: XSS.img, count: 3, link: ['explain', 'javascript:alert(1)'] }],
    });
    expect(container.textContent).toContain(XSS.script);
    noInjectedElements(container);
    // a link from data stays an in-app hash route (TopList builds it with href())
    expect(container.querySelector('a')?.getAttribute('href')).toBe('#/explain/javascript%3Aalert(1)');
  });

  it('explain page (messages, raw request, suggestions)', async () => {
    fakeBackend({ 'GET /api/explain/uid-1': hostileExplain() });
    const { container } = render(Explain, { props: { key: 'uid-1' } });
    await waitFor(() => expect(screen.getByTestId('explain-ua').textContent).toBe(XSS.img));
    expect(container.textContent).toContain(`only if legitimate ${XSS.img}`);
    expect(container.textContent).toContain('GET /search?q=<script>');
    noInjectedElements(container);
  });
});
