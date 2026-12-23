// SPDX-License-Identifier: Apache-2.0
// Display helpers. They return plain strings; Svelte escapes them when rendering.

export function fmtTime(unix?: number | null): string {
  if (!unix) return '-';
  const d = new Date(unix * 1000);
  const pad = (n: number) => String(n).padStart(2, '0');
  return (
    `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
    `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
  );
}

export function fmtAgo(unix?: number | null, now = Date.now() / 1000): string {
  if (!unix) return 'never';
  const s = Math.max(0, Math.round(now - unix));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}

export function fmtDuration(seconds: number): string {
  if (seconds % 86400 === 0 && seconds >= 86400) return `${seconds / 86400} d`;
  if (seconds % 3600 === 0 && seconds >= 3600) return `${seconds / 3600} h`;
  if (seconds % 60 === 0 && seconds >= 60) return `${seconds / 60} min`;
  return `${seconds} s`;
}

export function fmtNumber(n?: number | null): string {
  return (n ?? 0).toLocaleString('en');
}

/** Comma / space separated input -> trimmed, non-empty items. */
export function splitList(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function pretty(value: unknown): string {
  return JSON.stringify(value, null, 2);
}

// Bidi overrides / isolates / marks, zero-width characters and other invisible or control characters: in text an
// attacker controls (paths, user agents in the logs) they can make a confirmation read differently than it acts.
// Also the soft hyphen, the Arabic letter mark, Hangul fillers, the Mongolian vowel separator, line / paragraph
// separators, interlinear annotation controls and the tag characters (U+E0000-E007F).
// eslint-disable-next-line no-control-regex -- matching control characters is the point
const CONTROLS = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u115f\u1160\u180e]/u;
const FORMATS = /[\u200b-\u200f\u2028-\u202e\u2060-\u2069\u3164\ufeff\uffa0\ufff9-\ufffb\u{e0000}-\u{e007f}]/u;
const INVISIBLE = new RegExp(`${CONTROLS.source}|${FORMATS.source}`, 'gu');

/** `text` with invisible / direction-changing characters shown as \u{...} escapes (for confirm texts). */
export function visible(text: string): string {
  return text.replace(INVISIBLE, (c) => `\\u{${c.codePointAt(0)?.toString(16).padStart(4, '0')}}`);
}
