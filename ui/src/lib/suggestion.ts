// SPDX-License-Identifier: Apache-2.0
import type { ExclusionInput, Suggestion } from './api/types';

const MAX_COMMENT = 200;

/** The exclusion body for POST /api/exclusions from an explain suggestion (the API rejects unknown fields, so the
 * display-only `command` and `note` are dropped). */
export function exclusionFromSuggestion(suggestion: Suggestion, eventKey: string): ExclusionInput {
  return {
    rules: [...suggestion.rules],
    site: suggestion.site,
    path: suggestion.path,
    match: suggestion.match,
    target: suggestion.target,
    comment: `false positive (event ${eventKey})`.slice(0, MAX_COMMENT),
  };
}
