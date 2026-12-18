// SPDX-License-Identifier: Apache-2.0
import { render, screen, waitFor } from '@testing-library/svelte';
import { describe, expect, it } from 'vitest';
import Explain from '../src/pages/Explain.svelte';
import { fakeBackend } from './helpers';
import { hostileExplain } from './fixtures';

// The engine never sees the app's answer: an event it let through is stored with the engine's 200 (issue #38).
describe('explain: the answer', () => {
  it('a blocked request shows the status the visitor got', async () => {
    fakeBackend({ 'GET /api/explain/uid-1': hostileExplain() });
    const { container } = render(Explain, { props: { key: 'uid-1' } });
    await waitFor(() => expect(screen.getByTestId('explain-ua')).toBeTruthy());
    expect(container.textContent).toContain('HTTP 403');
    expect(container.textContent).not.toContain('passed to the app');
  });

  it('a request that passed does not show the engine 200 as the app status', async () => {
    fakeBackend({ 'GET /api/explain/uid-1': { ...hostileExplain(), action: 'monitored', status: 200 } });
    const { container } = render(Explain, { props: { key: 'uid-1' } });
    await waitFor(() => expect(screen.getByTestId('explain-ua')).toBeTruthy());
    expect(container.textContent).toContain('passed to the app');
    expect(container.textContent).not.toContain('HTTP 200');
  });

  it('a non-blocked 4xx keeps its number (the request never reached the app)', async () => {
    fakeBackend({ 'GET /api/explain/uid-1': { ...hostileExplain(), action: 'logged', status: 408 } });
    const { container } = render(Explain, { props: { key: 'uid-1' } });
    await waitFor(() => expect(screen.getByTestId('explain-ua')).toBeTruthy());
    expect(container.textContent).toContain('HTTP 408');
    expect(container.textContent).not.toContain('passed to the app');
  });
});
