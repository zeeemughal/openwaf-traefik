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

### Security
- Custom rules are validated exactly like Apache splits lines, and every physical line is checked: a comment
  ending in a backslash followed by whitespace could hide a directive (e.g. a piped `SecAuditLog`) from the
  validator.
- Per-site rules match the Host header without port and trailing dot (`Host: example.com.` bypassed them).
- Path-scoped rules match the URL-decoded, normalised path; deny rules also case-insensitively.
- Too many access rules / exclusions / sites is a validation error instead of rules being dropped silently.

### Fixed
- e2e upload checks use deterministic payloads (random bytes occasionally matched a CRS rule).

### Changed
- `engine/dummy.conf` is now `engine/allow-nginx.conf`; every image is pinned by digest.
