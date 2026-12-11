# Fix a false positive

A false positive is a normal request the WAF blocks. The fix is an **exclusion**: switch one rule off for one field,
on one page, of one site. Everything else stays protected.

Three steps: **find** the blocked request, let OpenWAF **explain** it, **add** the exclusion it suggests.

## 1. Find the blocked request

```sh
docker exec openwaf-backend openwaf logs --site db.example.com --action blocked
```

```
2026-12-10 11:22:08  blocked   403  db.example.com   203.0.113.7   POST /sessions/execute-query  [942100] SQL injection axqLYMcGSDodnWy6WkA_ugAAAAM
```

The last column is the event's unique id. Filter with `--ip`, `--rule`, `--hours` if the list is long.

## 2. Explain it

```sh
docker exec openwaf-backend openwaf explain axqLYMcGSDodnWy6WkA_ugAAAAM
```

`explain` shows the request, every rule that matched and **where** it matched (`found within ARGS:sql`), and ends
with the narrowest exclusion, ready to run:

```
if this request was legitimate (a false positive), the narrowest exclusions that let it through:
  openwaf exclusion add --rule tag:attack-sqli --site db.example.com --path /sessions/execute-query --match exact --target ARGS:sql
```

## 3. Add the exclusion

```sh
docker exec openwaf-backend openwaf exclusion add --rule tag:attack-sqli --site db.example.com \
  --path /sessions/execute-query --match exact --target ARGS:sql --comment "dbgate sends SQL"
```

This switches the SQL injection rules off only for the `sql` field, only on that exact path of that site. Every
other field and path stays protected. The new rules are loaded at once.

In the [web UI](web-ui.md): **Logs** → click the event → **Add exclusion…** → check the preview → confirm.

## Get the field name right

Take the target from `explain`. Do not guess it.

- A form field or URL parameter `q` is `ARGS:q`.
- A JSON body field `sql` is also `ARGS:sql` (nested: `ARGS:query.sql`), **not** `ARGS:json.sql`.
- A cookie `session` is `REQUEST_COOKIES:session`.

A wrong name excludes nothing. `exclusion add` warns when the target never matched in the last 7 days of events for
that site and path.

## Narrow is better

| Option | Narrower | Wider |
|---|---|---|
| `--rule` | one id: `942100` | a family: `tag:attack-sqli`, a range: `942100-942999` |
| `--target` | one field: `ARGS:sql` | (empty) every field |
| `--path` + `--match` | `--match exact` | `prefix` (default), `regex` |
| `--site` | one host | (empty) all sites |

Without `--site` and `--path` an exclusion is global.

## List and remove

```sh
docker exec openwaf-backend openwaf exclusion list
docker exec openwaf-backend openwaf exclusion del 2
docker exec openwaf-backend openwaf exclusion del 2 --rules 942100   # only if #2 still has exactly these rules
```

## Better than an exclusion: an access rule

Tools like database UIs (dbgate, phpMyAdmin) send SQL on purpose. Besides the exclusion, allow only your office to
open them: see [Access rules](ip-lists.md#only-some-ips-may-open-a-path).

## Per-app exclusions with Docker labels

Apps can also carry exclusions in their labels (`excludeRules`), but only rules the admin allows. See
[Per-app settings](per-app-labels.md).

## "Not fully inspected" (rule 4100005)

This block is not a false positive of a single rule. Some CRS rules hit the engine's regex limit on a very long field,
were skipped, and OpenWAF blocks requests it could not fully inspect (in monitor mode it only logs them, as rule
`4100006`). An exclusion does not help here. If the request is legitimate (for example a very long post), raise
`MODSEC_PCRE_MATCH_LIMIT` in `deploy/.env`: see the
[environment variables](../reference/environment.md#engine-openwaf-engine-container).
