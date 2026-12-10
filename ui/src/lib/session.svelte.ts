// SPDX-License-Identifier: Apache-2.0
// The API token for this browser tab: kept in sessionStorage only (gone when the tab closes; never localStorage or
// a cookie), sent as a bearer token by the API client, never logged or shown.
const KEY = 'openwaf.token';

function read(): string | null {
  try {
    return sessionStorage.getItem(KEY);
  } catch {
    return null; // storage blocked: the token lives in memory for this page only
  }
}

class Session {
  token = $state<string | null>(read());
  /** Why the last session ended ("" = signed out by the user or never signed in). */
  reason = $state('');

  get signedIn(): boolean {
    return Boolean(this.token);
  }

  signIn(token: string): void {
    this.token = token;
    this.reason = '';
    try {
      sessionStorage.setItem(KEY, token);
    } catch {
      // in memory only
    }
  }

  signOut(reason = ''): void {
    this.token = null;
    this.reason = reason;
    try {
      sessionStorage.removeItem(KEY);
    } catch {
      // nothing stored
    }
  }
}

export const session = new Session();
