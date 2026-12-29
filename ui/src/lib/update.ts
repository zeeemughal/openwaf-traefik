// SPDX-License-Identifier: Apache-2.0
// The update notice (backend: openwaf/updatecheck.py). The release-notes link is built here from a version that
// passes the same strict check as in the backend - never a URL or text from the API. Dismissing hides the banner for
// that one version in this browser (localStorage); a newer release shows it again. The upgrade itself is a command
// the admin runs on the host (deploy/upgrade.sh): the backend has no Docker access and installs nothing.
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

export const UPGRADE_DOCS = 'https://zeeemughal.github.io/openwaf-traefik/operations/upgrade/';

/** The host command that upgrades to `version` (the backend does not know where the checkout is). */
export function upgradeCommand(version: string): string | null {
  return isVersion(version) ? `cd <checkout>/deploy && sudo ./upgrade.sh v${version}` : null;
}

export interface UpdateNotice {
  latest: string;
  current: string;
  href: string;
  command: string;
}

/** The banner's content, or null when there is nothing (valid) to announce. */
export function updateNotice(update?: UpdateStatus | null): UpdateNotice | null {
  if (!update?.enabled || update.update_available !== true || !isVersion(update.latest)) return null;
  const href = releaseLink(update.latest);
  const command = upgradeCommand(update.latest);
  if (!href || !command) return null;
  const current = isVersion(update.current) ? update.current : 'unknown';
  return { latest: update.latest, current, href, command };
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
