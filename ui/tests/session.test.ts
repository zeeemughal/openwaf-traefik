// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest';
import { session } from '../src/lib/session.svelte';

describe('session', () => {
  it('keeps the token in sessionStorage only', () => {
    session.signIn('token-abcdefghijklmnop');
    expect(session.signedIn).toBe(true);
    expect(sessionStorage.getItem('openwaf.token')).toBe('token-abcdefghijklmnop');
    expect(localStorage.length).toBe(0);
    expect(document.cookie).toBe('');
  });

  it('signing out forgets the token and keeps the reason', () => {
    session.signIn('token-abcdefghijklmnop');
    session.signOut('expired');
    expect(session.signedIn).toBe(false);
    expect(session.reason).toBe('expired');
    expect(sessionStorage.getItem('openwaf.token')).toBeNull();
  });
});
