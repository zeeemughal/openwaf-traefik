# Body size and field limits

OpenWAF inspects every request body **completely**, up to a limit. A body larger than the limit, or with more fields,
is refused - it is never let through half-inspected. You set the limits globally, per site and per path in
`openwaf.yml` ([reference](../reference/configuration.md#limits-request-body-limits)).

| Limit | Default | Counts | Over the limit |
|---|---|---|---|
| `body_bytes` | 128 KiB (`131072`) | Non-file body data: a JSON, form, XML or text body, or the parts of a multipart body that are not files. File uploads do not count (they are limited by the plugin's `maxBodyBytes`, 10 MiB). | `413`, log category **Body limit** |
| `args` | `1000` | Fields: query-string arguments plus body arguments (form fields, JSON keys). | `400`, log category **Too many fields** |

The defaults are the limits the engine image has always had (the behaviour up to 0.1.1). One difference: a request with
exactly 1000 fields is now accepted (the image's rule refused 1000 or more).

## See the limits

```sh
docker exec openwaf-backend openwaf limits show
```
```text
body 128 KiB, 1000 fields (engine ceilings: 128 KiB, 1000 fields)
```

`openwaf status` prints the same line, and the sites that have their own limits.

## Change them

Lower the global limits for all sites, keep a higher one for the one path that needs it:

```sh
docker exec openwaf-backend openwaf limits set --body-bytes 32k --args 300
docker exec openwaf-backend openwaf limits path-add app.example.com /wp-admin/post.php --match exact \
  --body-bytes 128k --args 1000 --comment "editor saves"
```

A site's own limits (`0` = the global one again):

```sh
docker exec openwaf-backend openwaf limits set --site shop.example.com --args 500
```

Remove a path limit with `openwaf limits path-del <host> <path>`. Sizes take `k` / `m` (KiB / MiB) or plain bytes.
In `openwaf.yml`:

```yaml
limits: {body_bytes: 32768, args: 300}
sites:
  app.example.com:
    limits:
      paths:
        - {path: /wp-admin/post.php, match: exact, body_bytes: 131072, args: 1000, comment: editor saves}
        - {path: /contact, body_bytes: 8192}
```

The same from the [web UI's API](rest-api.md) (`PUT /api/limits`, `PUT /api/sites/{host}/limits`,
`POST` / `DELETE /api/sites/{host}/limits/paths`, each with `?dry_run=true` for a preview) and the
[MCP tools](mcp.md) `limits`, `limits_set`, `limit_path_add`, `limit_path_remove`. The CLI has no dry run (only
`--no-apply`, which saves without applying): to preview a change, use the web UI or the REST API's `?dry_run=true`.

!!! warning "The first limit change writes `limits:` for every site"
    Saving any limit change writes a `limits:` mapping at the top level and under each site of `openwaf.yml` (with
    the defaults filled in). The preview's diff does not show this - its context already shows those blocks. An
    `openwaf.yml` with `limits:` is refused by 0.1.1: see [Roll back](../operations/upgrade.md#roll-back).

## Path limits

A path limit belongs to one site: it never applies to another host. A wildcard site's limits (`*.example.com`) never
apply to a host configured as a site of its own.

- **A raised limit** (above the site's) applies only when the request path is exactly the configured path as the
  client sent it: no encoded characters (`%`), no backslash, no `;`, no empty segment (`//`), no `/./` or `/../`, and
  the same case. Sent to the engine as they are, `/UPLOAD`, `/%75pload`, `//upload`, `/upload;x` and
  `/x/../upload` get the site's limit. So nobody can borrow a large limit for another path by spelling it
  differently. Behind Traefik v3 (its default path sanitising) `//`, dot segments (`/x/../`) and encoded unreserved characters
  (`%75`) are normalised by Traefik **before** the WAF, and your app receives the same normalised path - so
  `//upload`, `/x/../upload` and `/%75pload` arrive as `/upload` and get its raised limit. That is not a bypass: the
  app handles exactly the path the limit was raised for. A different case, `;` parameters, a backslash and other
  encoded characters reach the WAF as sent and get the site's limit.
- For a raised limit, `prefix` matches the path and everything below it at a segment boundary (`/api` matches `/api`
  and `/api/v1`, not `/apix`); `exact` only the path; `regex` is anchored at both ends.
- **A lowered limit** applies to every spelling of the path (decoded, normalised, any case), and more broadly:
  `prefix` to every path that starts with it (`/contact` also lowers `/contacts`), `exact` also with a trailing slash
  or `;` parameters (`/contact/`, `/contact;x`), `regex` wherever it is found in the path. Lowering too much is the
  safe side.
- When several path limits match, a lowered one wins over a raised one.

## What you see when a request is refused

The visitor gets `413` or `400`. The log names the limit and the measured value:

```sh
docker exec openwaf-backend openwaf logs --site app.example.com
docker exec openwaf-backend openwaf explain <event>
```
```text
2026-12-12 10:41:07  blocked   413  app.example.com  192.0.2.10  POST /wp-json/wp/v2/posts/7  [4109004] Body limit ...
request: POST /wp-json/wp/v2/posts/7 HTTP/1.1
  rule 4109004  CRITICAL  Body limit: request body larger than the limit
           150016 bytes, limit 131072 bytes
```

Too many fields reads `1204 fields, limit 1000` (rule `4109014`). Rules `4109004` (before the body is read) and
`4109012` (multipart bodies, after it) are the size checks.

A request without `Content-Length` (a chunked body sent to the engine directly - the plugin always sends one) is
refused with `400`, "Body limit: request body without Content-Length".

## Monitor mode and sites that are off

In **monitor mode** nothing is blocked for size or fields: the same events are logged with "(monitor mode: would be
blocked)" and the request passes - check them before you switch to block mode. A body larger than the engine ceiling
(below) is then not read at all; that is logged as **Not fully inspected**. One exception: a multipart body (a form
with a file upload) whose non-file part is larger than the ceiling still gets the engine's `413`, because its
non-file size is only known after the engine has read it.

A site switched **off** is not checked at all.

## Engine ceilings

The engine has its own limits, the ceilings. `openwaf apply` sets them to the highest limit configured anywhere,
never below 128 KiB / 1000 fields, and never above the most this version allows: **1 MiB and 5000 fields**. A request
above a ceiling is refused by the engine before any rule runs: `413`, or `400` with "SecArgumentsLimit exceeded"
(log category **Too many fields**). The ceilings in `openwaf-config.conf` replace the engine variables
`MODSEC_REQ_BODY_NOFILES_LIMIT` and `MODSEC_ARGUMENTS_LIMIT` (those still apply to an engine without the backend).

## Cost

Raise a limit only on the path that needs it. Larger bodies cost the engine memory and CPU:

- **Memory:** the engine holds about **4 times** the body size per request while it inspects it (parsed fields and
  their transformations), more for bodies with many fields. 100 requests of 1 MB at the same time took about
  460 MB in our tests. Give the engine container a memory limit (`mem_limit`) that fits your server.
- **Requests in flight:** the engine handles about **200 requests at the same time** (its Apache pool, see
  [Performance](../operations/performance.md#how-many-requests-at-once)). Large bodies keep a worker busy longer.
- **Time and the plugin timeout:** a 1 MB JSON body takes about 0.3 s in the engine on an idle server, a 4 MB one
  about 1 s - much longer when many arrive at once. The plugin waits `timeoutMillis` (**2 s** by default) for the
  engine. After that it answers `errorStatus` (502) - or, with **`failOpen: true`, lets the request through
  uninspected**. Keep `failOpen: false` on sites with raised limits, and raise `timeoutMillis` if large requests
  time out ([plugin options](../reference/plugin-options.md)).
- Text fields of several hundred KB can exceed the engine's regex limit and are then blocked as **Not fully
  inspected** (see `MODSEC_PCRE_MATCH_LIMIT` in the [environment variables](../reference/environment.md)).

## Good to know

- The non-file size of a multipart body is `Content-Length` minus the file parts, so it includes the multipart
  framing (about 150 bytes per part).
- Data sent as a file part (a part with a `filename`) counts as a file: it is not limited by `body_bytes` and the
  engine does not inspect it as a field.
- **A file part with an empty file name must be empty** (since 0.1.4). A part with an empty file name that carries
  data is refused with `400` (rule `4109023`, log category **Protocol violation**); monitor mode logs it
  (`4109024`). Ordinary forms are not affected: browsers send an empty file name only for a file input left empty,
  without content. The engine checks it with a small Lua script
  next to the rule files (`openwaf-multipart.lua`, written by `openwaf apply`). A script that sends a file with an
  explicitly empty name (`FormData.append(name, blob, "")`) gets this `400` too; if an app of yours really does
  that, exclude the rule for its path: `openwaf exclusion add --rule 4109023 --site <host> --path <path>`.
- A multipart body the engine cannot parse (no boundary, broken framing) is refused with `400` by the engine's own
  rule (200002) before the size check. The engine's strict multipart rules (`200003`, `200004`, `200016`) refuse
  ambiguous part headers with `400`, in monitor mode too (log category **Protocol violation**).
- **`filename` and `filename*` must agree.** When a file part carries both and they differ, the engine refuses the
  request (rule `200005`, "ModSecurity internal error flagged: TX:MSC_MULTIPART_FILENAME_MISMATCH", log category
  **Protocol violation**), in monitor mode too. Known false positive: .NET `HttpClient` uploads with a non-ASCII
  file name send an encoded `filename` next to `filename*`. If such uploads reach a site, allow them for its upload
  path only, with these two lines in the custom rules (put in your path and host; the id is yours to choose):

    ```
    SecRule REQUEST_FILENAME "@beginsWith /api/upload" "id:1010,phase:1,t:none,t:urlDecodeUni,t:normalizePath,pass,nolog,chain"
    SecRule REQUEST_HEADERS:Host "@rx ^app\.example\.com\.?(?::[0-9]+)?$" "t:none,t:lowercase,ctl:ruleRemoveTargetById=200005;TX:MSC_MULTIPART_FILENAME_MISMATCH"
    ```

    If many paths or sites need it, this one line turns the check off everywhere instead:
    `SecRuleUpdateTargetById 200005 "!TX:MSC_MULTIPART_FILENAME_MISMATCH"`. Either way, for the requests it covers
    the engine no longer checks that both file names agree.
- A multipart body without its final boundary is refused with `400` by the engine's own rules (`200002` /
  `200003`), in monitor mode too.
- A body that is **cut off** (JSON or XML that ends early) is refused
  with `400` - **in monitor mode too**, logged as blocked, **Not fully inspected** (`4109025`; `4109026` in monitor
  mode: "malformed body: refused in monitor mode too"). The engine notices only after reading the whole body,
  before any phase-2 rule runs - including your phase-2 custom rules - so such a request is never passed on. The
  engine itself would answer `500`: `engine/waf-vhosts.conf` turns exactly that case into `400` with a small answer
  file next to the rule files (`openwaf-body-refused.asis`, written by `openwaf apply`). Another engine error at the
  same point (e.g. no temporary file) gets the same `400`, logged as "engine error before inspection" (`4109029`).
  A rule's own `status:500` stays `500`; a client on `ip_allow` or an `url_allow` path still gets the engine's `500`.
  Up to 0.1.3 such requests got `500` in both modes.
- The engine decides what is multipart, not the `Content-Type` alone: a type the engine does not parse as multipart
  (e.g. `multipart/related`) counts as a whole.
