// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from 'vitest';
import { href, parseHash } from '../src/lib/router.svelte';
import { exclusionFromSuggestion } from '../src/lib/suggestion';
import { fmtDuration, splitList } from '../src/lib/format';

describe('router', () => {
  it('parses pages, parameters and queries', () => {
    expect(parseHash('#/logs?site=a.example.com&action=blocked')).toMatchObject({ path: 'logs', param: '' });
    expect(parseHash('#/logs?site=a.example.com').query.get('site')).toBe('a.example.com');
    expect(parseHash('#/explain/203.0.113.0%2F24').param).toBe('203.0.113.0/24');
    expect(parseHash('#/nonsense').path).toBe('overview');
    expect(parseHash('').path).toBe('overview');
    expect(parseHash('#/explain/%E0%A4%A').param).toBe('%E0%A4%A');
  });

  it('builds encoded links (no javascript: from data)', () => {
    expect(href('explain', 'javascript:alert(1)')).toBe('#/explain/javascript%3Aalert(1)');
    expect(href('logs', '', { site: 'a&b', ip: '' })).toBe('#/logs?site=a%26b');
  });
});

describe('helpers', () => {
  it('an explain suggestion becomes a strict exclusion body', () => {
    const body = exclusionFromSuggestion(
      {
        rules: ['942100'],
        site: 'shop.example.com',
        path: '/search',
        match: 'exact',
        target: 'ARGS:q',
        command: 'openwaf exclusion add ...',
        note: 'only if legitimate',
      },
      'abc',
    );
    expect(body).toEqual({
      rules: ['942100'],
      site: 'shop.example.com',
      path: '/search',
      match: 'exact',
      target: 'ARGS:q',
      comment: 'false positive (event abc)',
    });
  });

  it('formats', () => {
    expect(splitList(' 942100, tag:attack-sqli  913100 ')).toEqual(['942100', 'tag:attack-sqli', '913100']);
    expect(fmtDuration(300)).toBe('5 min');
    expect(fmtDuration(86400)).toBe('1 d');
    expect(fmtDuration(45)).toBe('45 s');
  });
});
