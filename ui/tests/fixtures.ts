// SPDX-License-Identifier: Apache-2.0
import type { EventExplain, LogEvent } from '../src/lib/api/types';
import { XSS } from './helpers';

/** A log event whose every free-text field is an XSS payload (the attacker controls all of them). */
export function hostileEvent(id = 1): LogEvent {
  return {
    id,
    time: '2026-12-10 10:00:00',
    ts: 1796800000,
    site: `shop.example.com${XSS.svg}`,
    ip: '203.0.113.7',
    country: 'ZZ',
    method: 'GET',
    uri: `/search?q=${XSS.script}`,
    status: 403,
    action: 'blocked',
    category: 'XSS',
    rule_id: '941100',
    rule_msg: `XSS Attack Detected ${XSS.img}`,
    score: 10,
    ua: XSS.img,
    unique_id: `uid-${id}`,
    network: 'tor',
    tags: ['tor', XSS.svg], // the backend stores only fixed values; rendered as text anyway
  };
}

export function hostileExplain(): EventExplain {
  return {
    ...hostileEvent(),
    type: 'event',
    messages: [
      {
        id: '941100',
        msg: `XSS ${XSS.img}`,
        data: `Matched Data: ${XSS.script} found within ARGS:q`,
        severity: 'CRITICAL',
        tags: ['attack-xss'],
        file: '',
        match: '',
        pl: '1',
      },
    ],
    request: { request_line: `GET /search?q=${XSS.script} HTTP/1.1`, headers: { 'User-Agent': XSS.img } },
    suggested_exclusions: [
      {
        rules: ['941100'],
        site: 'shop.example.com',
        path: '/search',
        match: 'exact',
        target: 'ARGS:q',
        command: `openwaf exclusion add --rule 941100 ${XSS.script}`,
        note: `only if legitimate ${XSS.img}`,
      },
    ],
  };
}
