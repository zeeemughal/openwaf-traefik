// SPDX-License-Identifier: Apache-2.0
// A change the user confirms in ChangeDialog: the preview (dry run) first, then the real change.
import type { ApplyPreview, ChangeResult } from './api/types';

export interface PendingChange {
  title: string;
  /** What the change does, in words (shown above the preview). */
  description?: string;
  /** Dry run: shows the openwaf.yml diff (or the rule files that would change). Omitted: confirm only. */
  preview?: () => Promise<ChangeResult | ApplyPreview>;
  commit: () => Promise<unknown>;
  confirmLabel?: string;
  destructive?: boolean;
  successText?: string;
}

/** Notes from a change result worth showing (e.g. an exclusion target never seen in the logs). */
export function warningsOf(result: unknown): string[] {
  const warnings = (result as { warnings?: unknown } | null)?.warnings;
  return Array.isArray(warnings) ? warnings.map(String) : [];
}
