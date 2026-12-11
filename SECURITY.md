# Security policy

OpenWAF for Traefik is in early development and **not ready for production** yet. Security reports are still very
welcome.

## Reporting a vulnerability
Please report vulnerabilities **privately** through GitHub's private vulnerability reporting:
**Security → Advisories → Report a vulnerability** on https://github.com/zeeemughal/openwaf-traefik
(direct link: https://github.com/zeeemughal/openwaf-traefik/security/advisories/new).

Please do not open a public issue or pull request for a vulnerability. Include what is affected (plugin, engine
configuration, backend), the version / commit, how to reproduce it and the impact you see. You will get an answer
as soon as possible; fixes are released with an advisory that credits you unless you prefer otherwise.

## Scope
- WAF bypasses (requests that reach the application without inspection, per-site rules that do not apply).
- Anything in the backend that could change the engine's configuration beyond plain ModSecurity rules (custom
  rules validation), authentication of the REST API / MCP over HTTP, the audit trail.
- The plugin's handling of requests (body limits, hop-by-hop headers, fail-open behaviour).
- Engine authentication: requests that reach the engine's rate limits, bans, IP lists or logs without the engine
  key, ways to read the key (Traefik's API, logs, interfaces of the backend). Known limits are listed in
  the [security model](docs/architecture/security-model.md#limits-of-this-protection).

False positives / negatives of the OWASP Core Rule Set itself belong to the CRS project
(https://github.com/coreruleset/coreruleset).
