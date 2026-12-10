// SPDX-License-Identifier: Apache-2.0
import { afterEach } from 'vitest';

afterEach(() => {
  sessionStorage.clear();
  localStorage.clear();
  window.location.hash = '';
});
