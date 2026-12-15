// SPDX-License-Identifier: Apache-2.0
// Loads data for a page: `data`, `error`, `loading`, `reload()`. Errors are shown as text in the page. Only the
// answer to the latest reload() is kept: a slow earlier answer (e.g. 30 days of stats after switching to 1 hour)
// never overwrites a newer one.
import { ApiError } from './api';

export function messageOf(error: unknown): string {
  if (error instanceof ApiError || error instanceof Error) return error.message;
  return String(error);
}

export class Resource<T> {
  data = $state<T | undefined>(undefined);
  error = $state('');
  loading = $state(false);
  /** When the data was last loaded successfully (ms since the epoch, 0 = never). */
  updated = $state(0);
  readonly #load: () => Promise<T>;
  #latest = 0;

  constructor(load: () => Promise<T>) {
    this.#load = load;
  }

  async reload(): Promise<void> {
    const request = ++this.#latest;
    this.loading = true;
    try {
      const data = await this.#load();
      if (request !== this.#latest) return; // a newer reload() started meanwhile: its answer wins
      this.data = data;
      this.error = '';
      this.updated = Date.now();
    } catch (error) {
      if (request === this.#latest) this.error = messageOf(error);
    } finally {
      if (request === this.#latest) this.loading = false;
    }
  }
}
