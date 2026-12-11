// SPDX-License-Identifier: Apache-2.0
import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { describe, expect, it, vi } from 'vitest';
import { ApiError } from '../src/lib/api/client';
import ChangeDialog from '../src/lib/components/ChangeDialog.svelte';
import { toasts } from '../src/lib/toast.svelte';

const DIFF =
  '--- openwaf.yml\n+++ openwaf.yml (new)\n@@ -1 +1 @@\n-ip_block: []\n+ip_block:\n+- 203.0.113.0/24\n';

describe('ChangeDialog', () => {
  it('shows the dry-run diff, then makes the change only after confirming', async () => {
    const preview = vi
      .fn()
      .mockResolvedValue({ ok: true, dry_run: true, config_hash: 'h', diff: DIFF, change: {} });
    const commit = vi.fn().mockResolvedValue({ ok: true, change: {}, warnings: ['target never seen'] });
    const onclose = vi.fn();
    render(ChangeDialog, { title: 'Block 203.0.113.0/24', preview, commit, onclose });
    expect(await screen.findByText('+- 203.0.113.0/24')).toBeTruthy();
    expect(screen.getByText('-ip_block: []').className).toContain('del');
    expect(commit).not.toHaveBeenCalled();
    await fireEvent.click(screen.getByRole('button', { name: 'Apply change' }));
    await waitFor(() => expect(onclose).toHaveBeenCalledWith(true));
    expect(commit).toHaveBeenCalledOnce();
    expect(toasts.items.map((t) => t.text)).toEqual(['Change applied', 'target never seen']);
  });

  it('commits with the preview hash; a stale preview is previewed again, never applied blindly', async () => {
    const preview = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        dry_run: true,
        diff: DIFF,
        change: {},
        config_hash: 'old',
      })
      .mockResolvedValueOnce({
        ok: true,
        dry_run: true,
        diff: DIFF,
        change: {},
        config_hash: 'new',
      });
    const commit = vi
      .fn()
      .mockRejectedValueOnce(
        new ApiError(409, { error: 'openwaf.yml changed since the preview', stale_preview: true }),
      )
      .mockResolvedValueOnce({ ok: true, change: {} });
    const onclose = vi.fn();
    render(ChangeDialog, { title: 'Remove exclusion #0', preview, commit, onclose });
    await fireEvent.click(await screen.findByRole('button', { name: 'Apply change' }));
    expect(commit).toHaveBeenLastCalledWith('old');
    expect(
      await screen.findByText(/openwaf.yml or the rules generated from it changed since this preview/),
    ).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Apply change' })).toBeNull(); // only "Preview again"
    expect(onclose).not.toHaveBeenCalled();
    await fireEvent.click(screen.getByRole('button', { name: 'Preview again' }));
    expect(preview).toHaveBeenCalledTimes(2);
    await fireEvent.click(await screen.findByRole('button', { name: 'Apply change' }));
    await waitFor(() => expect(onclose).toHaveBeenCalledWith(true));
    expect(commit).toHaveBeenLastCalledWith('new');
  });

  it('a preview without config_hash cannot be confirmed (the commit would not be bound to it)', async () => {
    const commit = vi.fn();
    render(ChangeDialog, {
      title: 't',
      preview: vi.fn().mockResolvedValue({ ok: true, dry_run: true, diff: DIFF, change: {} }),
      commit,
      onclose: vi.fn(),
    });
    expect(await screen.findByText(/did not return a config hash/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Apply change' })).toBeNull();
    expect(commit).not.toHaveBeenCalled();
  });

  it('an invalid change cannot be confirmed', async () => {
    const preview = vi
      .fn()
      .mockRejectedValue(new ApiError(409, { error: 'invalid config', errors: ['ip: bad'] }));
    const commit = vi.fn();
    render(ChangeDialog, { title: 't', preview, commit, onclose: vi.fn() });
    expect(await screen.findByText('This change is not valid: invalid config')).toBeTruthy();
    expect(screen.getByText('ip: bad')).toBeTruthy();
    expect(screen.queryByRole('button', { name: 'Apply change' })).toBeNull();
    expect(commit).not.toHaveBeenCalled();
  });

  it('reports a rollback when the engine rejects the rules', async () => {
    const commit = vi.fn().mockRejectedValue(
      new ApiError(409, {
        error: 'engine rejected the new rules',
        apply: { rolled_back: true, result: 'invalid', message: 'AH00526: Syntax error' },
      }),
    );
    const onclose = vi.fn();
    render(ChangeDialog, {
      title: 't',
      preview: vi
        .fn()
        .mockResolvedValue({ ok: true, dry_run: true, config_hash: 'h', diff: DIFF, change: {} }),
      commit,
      onclose,
    });
    await fireEvent.click(await screen.findByRole('button', { name: 'Apply change' }));
    expect(await screen.findByText(/previous rules and openwaf.yml were restored/)).toBeTruthy();
    expect(onclose).not.toHaveBeenCalled();
  });

  it('Escape and Cancel close without a change; apply previews list the files', async () => {
    const onclose = vi.fn();
    const commit = vi.fn();
    render(ChangeDialog, {
      title: 'Apply',
      preview: vi
        .fn()
        .mockResolvedValue({ ok: true, dry_run: true, config_hash: 'h', changed: ['openwaf-before.conf'] }),
      commit,
      onclose,
    });
    expect(await screen.findByText('openwaf-before.conf')).toBeTruthy();
    await fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
    await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(onclose).toHaveBeenCalledTimes(2);
    expect(onclose).toHaveBeenCalledWith(false);
    expect(commit).not.toHaveBeenCalled();
  });
});
