// SPDX-License-Identifier: Apache-2.0
// A change the user confirms in ChangeDialog: the preview (dry run) first, then the real change.
import type { ApplyPreview, ChangeResult } from './api/types';

export interface PendingChange {
  title: string;
  /** What the change does, in words (shown above the preview). */
  description?: string;
  /** Dry run: shows the openwaf.yml diff (or the rule files that would change). Omitted: confirm only. */
  preview?: () => Promise<ChangeResult | ApplyPreview>;
  /** The real change. `expect` = the preview's config_hash: pass it on (the backend refuses a stale change). */
  commit: (expect?: string) => Promise<unknown>;
  confirmLabel?: string;
  destructive?: boolean;
  successText?: string;
}

/** The backend refused the change because openwaf.yml changed since the preview (409 with `stale_preview`). */
export function isStalePreview(error: unknown): boolean {
  const body = (error as { body?: { stale_preview?: unknown } } | null)?.body;
  return body?.stale_preview === true;
}

/** Notes from a change result worth showing (e.g. an exclusion target never seen in the logs). */
export function warningsOf(result: unknown): string[] {
  const warnings = (result as { warnings?: unknown } | null)?.warnings;
  return Array.isArray(warnings) ? warnings.map(String) : [];
}
