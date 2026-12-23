# Custom rules

For things the other settings cannot do, you can add your own ModSecurity rules. Most people never need them:
try [exclusions](false-positives.md), [IP and access rules](ip-lists.md) and [rate limits](rate-limits.md) first.

## Add them

Write the rules into a file, then:

```sh
docker exec -i openwaf-backend openwaf custom-rules set - < my-rules.conf   # replaces all custom rules, then applies
docker exec openwaf-backend openwaf custom-rules show
```

Or edit them in the web UI (**Custom rules**). An example rule:

```
SecRule REQUEST_URI "@beginsWith /old-admin/" "id:1001,phase:1,deny,status:404,log,msg:'old admin path'"
```

Keep the default logging actions (`log,auditlog`, or leave them out). A rule written with `nolog,auditlog` still
writes its match into the audit log, but without the alert prefix (`Warning.`) the engine adds for logged rules.
OpenWAF reads rule metadata only from alerts, so in the event list such a match has no rule id, tags or severity:
only its message text is shown.

The engine checks the syntax before it loads the rules (`httpd -t`). If it refuses them, nothing changes: the
previous rules and `openwaf.yml` stay.

## Rules for custom rules

OpenWAF checks custom rules before it saves them, so they cannot switch off OpenWAF's own rules or reach outside
ModSecurity. A rule that breaks one of these is refused with a message that names the line:

| Rule | Why |
|---|---|
| Only `SecRule`, `SecAction`, `SecMarker`, `SecRuleRemoveById/ByTag/ByMsg`, `SecRuleUpdateTargetById/ByTag/ByMsg` and `SecRuleUpdateActionById`. | No Apache directives, includes or engine settings. |
| **One directive per line.** A line may not end with a backslash (no continuation lines). | OpenWAF checks exactly the lines the engine loads. |
| Rule ids: not in **4100000-4199999** (OpenWAF's own rules), 900000-999999 (OWASP CRS), 200000-200099 (the engine image) or 9000000-9999999 (CRS plugins). Use 1-99999 or 1000000-3999999. Removing or changing rules by id may not touch 4100000-4199999 either. | Your rules cannot replace or remove OpenWAF's. |
| `status:` must be **3 plain digits, 100-599, and not 511**. | 511 is the engine's "no valid engine key" answer, which the plugin treats as "engine down". |
| `SecRuleRemoveByTag` / `...ByMsg`, `SecRuleUpdateTargetByTag` / `...ByMsg` and the matching `ctl:` actions take **literal text** only (none of `[ ] ( ) { } . * + ? ^ $`, no backslash, no pipe), and it must not match a tag or message of OpenWAF's own rules. | A pattern could hit OpenWAF's rules by accident. |
| No `exec:`, no piped targets (a target that starts with a pipe), no file operators (`@inspectFile`, `@pmFromFile`, ...), no `setenv:OPENWAF_*` and no macro (`%{...}`) in a `setenv` name (it could expand to `OPENWAF_*`). The rate-limit counters (`resource`, `session`, `user` collections, `setsid`, `setuid`, `setrsc`) are off limits. | Custom rules can be set over the REST API and MCP: they must stay plain rules. |

These checks protect OpenWAF's **other** rules (IP lists, rate limits, labels). The [engine key](engine-key.md) does
not depend on them: it is checked before ModSecurity runs, so no rule can switch it off.

All details: [`custom_rules`](../reference/configuration.md#global-options).
