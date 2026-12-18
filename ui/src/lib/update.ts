// SPDX-License-Identifier: Apache-2.0
// The update notice (backend: openwaf/updatecheck.py). The release-notes link is built here from a version that
// passes the same strict check as in the backend - never a URL or text from the API. Dismissing hides the banner for
// that one version in this browser (localStorage); a newer release shows it again.
import type { UpdateStatus } from './api/types';

const VERSION_RE = /^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$/;
const RELEASES = 'https://github.com/zeeemughal/openwaf-traefik/releases/tag/v';
const DISMISSED_KEY = 'openwaf.update.dismissed';

export function isVersion(value: unknown): value is string {
  return typeof value === 'string' && VERSION_RE.test(value);
}

export function releaseLink(version: string): string | null {
  return isVersion(version) ? RELEASES + version : null;
}

export interface UpdateNotice {
  latest: string;
  current: string;
  href: string;
}

/** The banner's content, or null when there is nothing (valid) to announce. */
export function updateNotice(update?: UpdateStatus | null): UpdateNotice | null {
  if (!update?.enabled || update.update_available !== true || !isVersion(update.latest)) return null;
  const href = releaseLink(update.latest);
  if (!href) return null;
  return { latest: update.latest, current: isVersion(update.current) ? update.current : 'unknown', href };
}

export function dismissedVersion(): string {
  try {
    return localStorage.getItem(DISMISSED_KEY) ?? '';
  } catch {
    return '';
  }
}

export function dismissVersion(version: string): void {
  try {
    localStorage.setItem(DISMISSED_KEY, version);
  } catch {
    // private window / blocked storage: dismissed for this page view only
  }
}
