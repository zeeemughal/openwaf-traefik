# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions will follow [Semantic Versioning](https://semver.org/)
once there is a first release.

## [Unreleased]

### Added
- Backend (`backend/`, Python 3.12, `openwaf` command): `openwaf.yml` with strict validation, rule generator for the
  official OWASP CRS image (CRS-plugin files + IP lists, sites matched by the normalised Host header), apply with
  exact rollback through the engine watcher, audit log collector (SQLite), country / Tor / VPN / datacenter /
  crawler / iCloud relay lists, Traefik site discovery, audit trail of every change.
- CLI, MCP server (stdio and streamable HTTP, read-only / destructive tool annotations), REST API (bearer token).
  REST API and MCP over HTTP are off unless enabled.
- Backend container (uid/gid 999, no docker.sock), e2e tests for the backend, configuration reference
  (`docs/configuration.md`), example config, CONTRIBUTING, SECURITY, Code of Conduct, Makefile, pre-commit hooks,
  dependabot.
- Dokploy install guide (`docs/dokploy.md`): network detection, both entrypoints (`web` and `websecure`), local plugin
  copy and the risk that a re-created Traefik container loses it (all sites 404) with the recovery, the catalog plugin
  as the preferred way once listed, canary, exclusions for database UIs. `deploy/traefik-static.yml` shows both
  entrypoints and both plugin modes (local / catalog).
- `deploy/detect-network.sh`: writes Traefik's network (`TRAEFIK_NETWORK`) and its subnet(s) (`REMOTEIP_INT_PROXY`) to
  `deploy/.env`.
- `openwaf status` warns when all recent events come from one internal address or from inside the trusted proxy range
  (new setting `OPENWAF_REMOTEIP_INT_PROXY`) - the symptom of a wrong `REMOTEIP_INT_PROXY`.
- `openwaf explain <event>` (and MCP `explain`, REST `GET /api/explain/{key}`) suggests the narrowest exclusion as
  `suggested_exclusions`, each with a ready-to-run, shell-quoted command: rule ids or the CRS tag of their family
  (`tag:attack-sqli`), site, exact path, and the matched variable exactly as ModSecurity reports it (`ARGS:sql` for a
  JSON body field). One suggestion per matched variable.
- `openwaf exclusion add --target` (MCP `exclusion_add`, REST `POST /api/exclusions`) returns `warnings` when the
  target never matched in the last 7 days of events for that site / path (e.g. `ARGS:json.sql` instead of `ARGS:sql`).
- `openwaf mcp-check`: starts the MCP server over stdio, verifies tools and annotations, calls `status` and `sites`.
- Exclusion targets may be `REQUEST_URI_RAW` (used by CRS path traversal rules).

### Security
- Custom rules are validated exactly like Apache splits lines, and every physical line is checked: a comment
  ending in a backslash followed by whitespace could hide a directive (e.g. a piped `SecAuditLog`) from the
  validator.
- Per-site rules match the Host header without port and trailing dot (`Host: example.com.` bypassed them).
- Path-scoped rules match the URL-decoded, normalised path; deny rules also case-insensitively.
- Too many access rules / exclusions / sites is a validation error instead of rules being dropped silently.

### Fixed
- Real client IP on Docker networks outside 172.16.0.0/12 (e.g. Dokploy's `dokploy-network`, 10.0.1.0/24): the
  engine's `REMOTEIP_INT_PROXY` was fixed in `deploy/docker-compose.yml`, so every visitor was logged as Traefik. It
  now comes from `deploy/.env` (default unchanged).
- `openwaf test` (MCP `test_protection`, REST `POST /api/test`) no longer needs `--url`/`--host`: it defaults to
  `OPENWAF_TEST_URL`, else Traefik's host from `OPENWAF_TRAEFIK_API` on port 80, and to `OPENWAF_TEST_HOST`, else a
  site discovered from Traefik or configured (block mode first). The result names the target and where it came from.
- e2e upload checks use deterministic payloads (random bytes occasionally matched a CRS rule).

### Changed
- `engine/dummy.conf` is now `engine/allow-nginx.conf`; every image is pinned by digest.
- `explain` returns `suggested_exclusions` (a list) instead of `suggested_exclusion`; the path is exact and decoded
  like the rules compare it.
- README and design notes use the MCP SDK 2.x snake_case attribute names (`read_only_hint`, `is_error`).
