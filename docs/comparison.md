# Compared with the aaPanel plugin

[OpenWAF for aaPanel](https://github.com/zeeemughal/openwaf-aapanel) and OpenWAF for Traefik share the engine
(ModSecurity 2.9 + OWASP CRS 4), the rule ideas, OpenWAF's rule id range and parts of the backend. They differ in
where they run and how you install them.

## At a glance

| | OpenWAF for aaPanel | OpenWAF for Traefik |
|---|---|---|
| Runs on | aaPanel 8 with **Apache** 2.4 | **Traefik v3** in Docker (Compose, Swarm, Dokploy) |
| Install | Import a zip in the panel; the engine builds itself | Clone, start containers, add the plugin to Traefik ([about 10 minutes](getting-started/index.md)) |
| Where ModSecurity runs | Inside Apache (a module) | A separate container (the official `owasp/modsecurity-crs` image); the plugin asks it about every request |
| Manage it in | The aaPanel UI | CLI, optional web UI, MCP (AI assistants), REST API, `openwaf.yml` |
| Status | Beta | Early development |
| Default mode after install | Monitor | Block |

## Features

| Feature | aaPanel | Traefik |
|---|---|---|
| Per-site mode, paranoia, threshold | Yes | Yes (`openwaf site set`) |
| Monitor mode | Yes, plus "Monitor for N days, then Protection" | Yes; switch to block by hand |
| Logs with matched rule and field, one-click exclusion | Yes | Yes (`openwaf explain`, web UI) |
| IP allow / block lists, access rules, URL allowlist | Yes | Yes (access rules and URL allowlist: `openwaf.yml` only) |
| Countries per site, Tor / VPN / datacenter, daily list updates | Yes | Yes (`openwaf.yml` only; read-only in the UI) |
| Rate limits (AWS WAF style, presets) | Yes | Yes (at most 30 rules) |
| Custom ModSecurity rules | Yes | Yes (allowlisted directives) |
| CRS category on / off switches | Yes | No (use exclusions with `tag:...`) |
| Response inspection (data leakage) | Yes | No - the engine never sees your app's response |
| Per-app settings from Docker labels | - | Yes (only stricter by default) |
| Large request bodies (page builders) | - | **Refused over 128 KiB / 1000 fields** in block mode (limits per site and path up to 1 MiB / 5000 fields; only logged in monitor mode) - WordPress editing is blocked at the default limits ([known limitations](limitations.md)) |
| AI assistants (MCP), REST API | - | Yes |
| Self-repair after the web server changes | Watchdog rebuilds and re-attaches the module | With the catalog plugin v0.2.0 (the Dokploy default), Traefik downloads it again. With the local plugin, a re-created Traefik needs it copied back (Dokploy) |

## Why the Traefik version has more steps

aaPanel owns the server: the plugin can compile a module, edit Apache's configuration and run cron jobs. Traefik runs
in a container that OpenWAF does not own, so today you:

1. create folders with the right owner (`chown 999:999`), one of them for the engine key in Traefik's dynamic
   directory,
2. write the network settings (`detect-network.sh`),
3. give Traefik the plugin (a mount, a copy into the container on Dokploy, or the catalog plugin v0.2.0),
4. add the middleware to Traefik's configuration, pointing it at the engine key file.

The engine key is the price of running the engine as its own container on a shared Docker network: without it any
other app on that network could ban your visitors. The aaPanel plugin runs inside Apache and needs none.

A one-command installer that does all of this and starts in monitor mode is on the [roadmap](roadmap.md) ("Simple
install").

## Moving from aaPanel to Traefik

There is no import tool. Most settings map one to one: per-site modes → `sites:`, exclusions → `exclusions:`, IP
lists → `ip_allow` / `ip_block`, access rules → `access_rules:`, countries → `countries:`, VPN & datacenter →
`anon:`, rate limiting → `rate_limits:`. See the [openwaf.yml reference](reference/configuration.md).
