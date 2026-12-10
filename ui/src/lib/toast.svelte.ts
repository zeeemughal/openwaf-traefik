// SPDX-License-Identifier: Apache-2.0
// Short notices after a change ("IP blocked", "rules applied"). Text only.
export interface Toast {
  id: number;
  kind: 'ok' | 'error' | 'info';
  text: string;
}

const TIMEOUT_MS = 6000;

class Toasts {
  items = $state<Toast[]>([]);
  #next = 1;

  show(kind: Toast['kind'], text: string): void {
    const id = this.#next++;
    this.items.push({ id, kind, text });
    setTimeout(() => this.dismiss(id), TIMEOUT_MS);
  }

  dismiss(id: number): void {
    this.items = this.items.filter((t) => t.id !== id);
  }
}

export const toasts = new Toasts();
