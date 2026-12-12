# Roadmap to production

OpenWAF for Traefik is in early development. This page lists what is left before we recommend it for production
servers, in the order we plan to do it.

## Phase 1 – Safe to try (next)

| # | Item | What "done" means |
|---|---|---|
| 1 | **Review fixes merged** (done) | All findings from the security and code reviews fixed, tested, reviewed again. |
| 2 | **First release** (0.1.0, with engine authentication) | Tagged pre-release, backend and UI images on GHCR, compose uses the images (no build from source), catalog plugin v0.2.0. |
| 3 | **Simple install** | One `install.sh` (or `openwaf install`) that detects Traefik/Dokploy, creates folders with the right owner, writes `.env`, generates the API token and engine key, adds the plugin and middleware, and starts in **monitor** mode. Goal: as simple as the aaPanel plugin. |
| 4 | **Documentation website** | GitHub Pages site: quick starts, task guides, reference, troubleshooting. |

## Phase 2 – Ready for a first real server (monitor mode)

| # | Item | What "done" means |
|---|---|---|
| 5 | **Engine health and upgrades** | Engine health check with automatic restart, `failOpen` documented per site type, and a documented engine upgrade path (a brief fail-open window or a few seconds of `502`, the user's choice). |
| 6 | **Traffic types tested** | Request body limits per site and per path, monitor mode only logging them ([Body size and field limits](guides/body-limits.md), next release); app presets (WordPress first) and an explicit per-upload-path "pass uninspected" are next. WebSockets (e.g. OnlyOffice), large uploads and streaming bodies (bounded plugin memory, documented limits), HTTP/2 and gRPC, IPv6 client IPs, long-running requests. Each one gets an e2e test. |
| 7 | **Operations runbook** | Install, upgrade, rollback to the previous version, turn the WAF off in seconds, backup/restore of `openwaf.yml` and keys. Every step tested on a real server. |
| 8 | **Log rotation and retention** | Audit log rotated, events database size and age limits, disk usage shown in `openwaf status`. |
| 9 | **Load test on real hardware** | Numbers on a real VPS, published in the docs. |

Then: run it in **monitor mode** on a real server with real traffic for 1–2 weeks, review the false positives,
add exclusions, and switch to block.

## Phase 3 – General production

| # | Item | What "done" means |
|---|---|---|
| 10 | **Real-traffic soak results and app presets** | Monitor-mode findings fixed; common apps (WordPress first - editing is blocked at the current defaults - then Laravel, Node APIs, OnlyOffice, dbgate) have presets or documented exclusions. |
| 11 | **Engine update process** | New CRS / ModSecurity image versions tested by CI (false-positive and attack suites) before the pinned digest is bumped. |
| 12 | **"Early development" warning removed** | Only after phases 1–3 are done. |

## Later (low priority)

| # | Item | Notes |
|---|---|---|
| 13 | **Alerts** | Notify when the engine is down, rules fail to apply, list updates fail or disk fills (email / webhook). |
| 14 | **Multiple engine copies** | Run 2 or more engine containers at once: the plugin spreads requests over them (same client IP → same engine, so rate limits stay correct), skips an unhealthy one, and fails open/closed only when all are down; rules applied to every copy, each shown in `openwaf status`. Mainly useful for multi-node Traefik setups; with one Traefik per server it adds little. |
| 15 | **Plugin keeper helper** | Only needed when the plugin is installed as a local copy and Dokploy re-creates Traefik; the catalog plugin makes it unnecessary for most users. |
