// SPDX-License-Identifier: Apache-2.0
// Logs: the attack is the category, network / country / list rules are tags; filters for both.
import { fireEvent, render, screen, within } from '@testing-library/svelte';
import { describe, expect, it } from 'vitest';
import { api } from '../src/lib/api';
import EventTable from '../src/lib/components/EventTable.svelte';
import Logs from '../src/pages/Logs.svelte';
import { fakeBackend } from './helpers';
import { hostileEvent } from './fixtures';

describe('Logs', () => {
  it('offers category and network filters; the API client sends them', async () => {
    const { calls } = fakeBackend({ 'GET /api/logs': { events: [] } });
    render(Logs);
    await fireEvent.change(screen.getByLabelText('Category'), { target: { value: 'SQL injection' } });
    await fireEvent.change(screen.getByLabelText('Network'), { target: { value: 'datacenter' } });
    expect((screen.getByLabelText('Network') as HTMLSelectElement).value).toBe('datacenter');
    const options = within(screen.getByLabelText('Network')).getAllByRole('option');
    expect(options.map((o) => o.textContent)).toEqual(['any', 'tor', 'vpn', 'datacenter']);
    expect(calls[0]?.path).toBe('/api/logs');
    await api.logs({ category: 'SQL injection', network: 'tor' });
    expect(calls.at(-1)?.query.get('category')).toBe('SQL injection');
    expect(calls.at(-1)?.query.get('network')).toBe('tor');
  });

  it('shows the tags of an event next to its category', () => {
    const event = { ...hostileEvent(1), category: 'SQL injection', tags: ['datacenter', 'country'] };
    render(EventTable, { props: { events: [event] } });
    expect(screen.getByText('datacenter')).toBeTruthy();
    expect(screen.getByText('country')).toBeTruthy();
    expect(screen.getByText(/^SQL injection/)).toBeTruthy();
  });
});
