# Step 1 results – 2026-12-10 (local Docker Desktop, Mac arm64)
Stack: traefik:v3.8.0 + madebymode/traefik-modsecurity-plugin v1.6.2 on the entrypoint (`web`, with a 10 MB
buffering middleware first) + owasp/modsecurity-crs:apache (= **ModSecurity 2.9.15 + CRS 4.31.0**, same as OpenWAF
aaPanel) + traefik/whoami. Files: docker-compose.yml, dynamic/waf.yml, test.sh. Start: `docker compose up -d`.

| Check | Result |
|---|---|
| Normal GET / POST form / POST JSON | 200 |
| SQLi URL, XSS URL, path traversal, SQLi POST form, XSS POST JSON, scanner UA | 403 |
| 12 MB upload | 413 (buffering middleware) |
| 5 MB upload from curl | **403 false positive**: plugin forwards `Expect: 100-continue` -> CRS 920450. Without Expect: 200 |
| Real client IP | WAF saw Traefik's IP until `REMOTEIP_HEADER=X-Real-Ip` (+ `REMOTEIP_INT_PROXY`); then real IP. Spoofed X-Real-Ip / X-Forwarded-For from the client are dropped by Traefik (not trusted) |
| WAF container stopped | 502 on all sites, instantly (fail closed) |
| WAF container hung | 502 after 2 s (timeoutMillis) |
| Plugin fails to load (bad version / no GitHub) | **404 on ALL sites of the entrypoint** (router middleware missing) – outage, not "silently off" |
| Websocket upgrade | 101, but the WAF is skipped |
| **Any request with `Upgrade: websocket` header** | **WAF BYPASS: SQLi GET and SQLi POST reach the app (200)** – plugin skips the WAF when the header is present |
| Speed (ab -c 20, keep-alive) | without WAF 5,975 req/s, 3.3 ms mean, p95 7 ms; with WAF GET 2,939 req/s, 6.8 ms, p95 13 ms; POST JSON 1,749 req/s, 11.4 ms, p95 24 ms; 0 errors |
| Memory | waf 65 MB, traefik 49 MB |

## Decisions from step 1
- Engine OK: owasp/modsecurity-crs apache image works, same versions as OpenWAF -> reuse generator + collector.
  Audit log JSON: top keys transaction/request/response/audit_data (same as ModSecurity 2 on aaPanel).
- **Write our own forwarder plugin** (or a hardened fork), because madebymode v1.6.2 has:
  1. websocket bypass (must send the upgrade handshake to the WAF like any GET, then pass through),
  2. forwards hop-by-hop headers (Expect, Connection, Upgrade, TE, Keep-Alive...) -> false positives,
  3. reads the whole body without its own limit (relies on a separate buffering middleware),
  4. no fail-open option, 502 page only.
- Ship the plugin as a **local plugin** (`/plugins-local`) so Traefik never downloads it at start (a failed
  download = 404 on all sites).
- Engine health: restart policy + healthcheck; dashboard canary test.
- Security: report the websocket bypass to madebymode (owner decides; not done).

# Step 2 results – own plugin (plugin/, module github.com/zeeemughal/openwaftraefik) – 2026-12-10
Loaded as a **local plugin** (`--experimental.localplugins.openwaf.modulename=...`, source mounted at
`/plugins-local/src/github.com/zeeemughal/openwaftraefik`). Go unit tests: 9/9 (run in golang:1.23-alpine).
Yaegi gotcha: method values (`dialer.DialContext`) cannot be used – wrap in a closure.

WAF container setup changes found necessary (not plugin code):
- dummy backend must answer 200 for **every** path (nginx `return 200`, `engine/allow-nginx.conf`, called dummy.conf at the time) – whoami's /echo returned 400 = false block;
- `MODSEC_RESP_BODY_ACCESS=Off` – the WAF only sees the dummy's answer, response rules caused false 403s on uploads.

test.sh: **17/17** (attacks blocked in URL/form/JSON, normal traffic, 5 MB upload with Expect = 200, 12 MB = 413,
`Upgrade: websocket` bypass blocked for GET and POST, real websocket handshake 101, handshake with attack 403,
real client IP).
Failure modes: WAF stopped -> 502 at once; WAF hung -> 502 after 2 s; `failOpen: true` (hot-reloaded, no Traefik
restart) -> sites stay online unprotected and Traefik logs "WAF unreachable (fail open)"; restored -> 403 again.
Speed (ab -k -n 3000 -c 20): without WAF 6,186 req/s, 3.2 ms, p95 7 ms; with WAF 3,909 req/s, 5.1 ms, p95 9 ms
(madebymode: 2,939 req/s, 6.8 ms); POST JSON 2,224 req/s, 9.0 ms, p95 21 ms. Memory: waf 63 MB, traefik 56 MB.

Owner (2026-12-10): does not want to maintain a fork. Proposal: send the fixes as a PR to madebymode; if merged,
use upstream; if no response, fall back to our small plugin.

## Speed work (2026-12-10)
Breakdown (ab -k -n 4000 -c 20): no WAF 5,840 req/s 3.4 ms; plugin -> dummy without ModSecurity 5,886 req/s 3.4 ms
(**plugin + hop cost ~0**); plugin -> WAF 3,798 req/s 5.3 ms. All overhead = ModSecurity/CRS work (~1.6 ms).
- WAF image proxies to the dummy with `disablereuse=on` (new TCP connection per request): removed via an overridden
  `waf-vhosts.conf` -> 3,972 req/s, 5.0 ms (+5%), tests 17/17.
- HTTP/3 between plugin and WAF: no benefit (same host, keep-alive already; QUIC forces TLS; no Go stdlib client
  usable in Yaegi; Apache has no HTTP/3). Visitors already get HTTP/3 from Traefik.
- **skipStaticFiles** (owner: user's choice, **default off**) + `staticExtensions` (default list, user-editable):
  only GET/HEAD, no query, no body, extension of the last path segment. Off: /css/site.css 3,853 req/s (inspected);
  on: 6,290 req/s = no-WAF speed; .png with a query string is still inspected (403). Unit tests 10/10, e2e 17/17.
- Later (backend): per-site CRS rule-group trimming; more CPU / 2 WAF replicas for busy servers.
