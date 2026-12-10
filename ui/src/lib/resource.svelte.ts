// SPDX-License-Identifier: Apache-2.0
// Loads data for a page: `data`, `error`, `loading`, `reload()`. Errors are shown as text in the page.
import { ApiError } from './api';

export function messageOf(error: unknown): string {
  if (error instanceof ApiError || error instanceof Error) return error.message;
  return String(error);
}

export class Resource<T> {
  data = $state<T | undefined>(undefined);
  error = $state('');
  loading = $state(false);
  readonly #load: () => Promise<T>;

  constructor(load: () => Promise<T>) {
    this.#load = load;
  }

  async reload(): Promise<void> {
    this.loading = true;
    try {
      this.data = await this.#load();
      this.error = '';
    } catch (error) {
      this.error = messageOf(error);
    } finally {
      this.loading = false;
    }
  }
}
