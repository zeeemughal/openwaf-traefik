# Contributing to OpenWAF for Traefik

Thank you for helping! The project is in early development; issues and pull requests are welcome.

## Set up and test
Requirements: Python 3.12 or newer (the backend image runs 3.15), Docker with Compose (e2e and, without a local Go toolchain, the plugin tests), `curl`,
`jq`, `shellcheck`; Node.js (version in `ui/.nvmrc`) for the web UI.
```
make setup        # .venv with the backend + dev tools, pre-commit hooks
make test         # backend pytest (coverage >= 85%) + plugin go test -race + the plugin in Yaegi
make lint         # ruff, ruff format --check, mypy, shellcheck, gofmt
make e2e          # Traefik + plugin + engine + backend in Docker (SECTIONS="10 30" for parts)
make e2e-ui       # the web UI in chromium (Playwright) against that stack + the UI container
make all          # lint + test + e2e + e2e-ui
```
- **Backend** (`backend/`, Python): `cd backend && pytest`. Dependencies are locked with hashes
  (`requirements*.lock`); after changing `pyproject.toml` run `make lock` and commit the locks (CI fails when they
  do not match - also on Dependabot pip PRs, which change only `pyproject.toml`).
- **Plugin** (`plugin/`, Go, standard library only - it runs in Traefik's Yaegi interpreter: no method values,
  wrap them in closures): `cd plugin && go test -race ./...`.
- **End-to-end** (`tests/e2e/`): `lib.sh` has the helpers, `10-plugin.sh`, `20-reload.sh`, `30-backend.sh`,
  `40-labels-rate.sh` the checks. New checks use `check NAME COMMAND...` or `expect NAME STATUS HOST CURL_ARGS...`.
- Collector fixtures are recorded from the e2e stack: `tests/e2e/record-fixtures.sh`.
- **Web UI** (`ui/`, Svelte 5 + TypeScript): `npm ci`, then `npm run lint` (eslint + prettier), `npm run check`
  (svelte-check), `npm test` (vitest). All API calls go through `src/lib/api/client.ts`; changes go through
  `ChangeDialog` (dry-run preview, then confirm). Never render data as HTML (`{@html}` / `innerHTML` fail the lint).
  Dependencies are exact versions; add one only when it clearly pays for itself. See docs/architecture/development.md.

## Rules for changes
- **Every change comes with a test** (unit test, and an e2e check for anything that changes what the engine
  does). A bug fix comes with a test that fails without the fix.
- Keep the security defaults: every request is inspected, safe defaults, no `docker.sock` for the backend, the
  REST API / MCP over HTTP stay off unless enabled.
- Generated ModSecurity rules must pass the linter (`openwaf.lint`) and the real `httpd -t` (e2e).
- **Rule id ranges**: OpenWAF uses 4100000-4199999 (blocks in `backend/src/openwaf/ruleids.py`; add a block there,
  never a bare number). CRS uses 900000-999999 and 9000000-9999999 (plugins), the engine image 200000-200099.
  Custom rules of users: 1-99999 or 1000000-3999999.
- Only documentation IP addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) and
  `example.com` / `.localhost` hosts in tests and docs; no secrets, no real server addresses.
- Docs (the website, `docs/` + `mkdocs.yml`): `openwaf.yml` options into `docs/reference/configuration.md`, plugin
  options into `docs/reference/plugin-options.md`, environment variables into `docs/reference/environment.md`, CLI
  commands into `docs/reference/cli.md` (tests check all four), user-visible changes into `CHANGELOG.md`.
  `mkdocs build --strict` must pass (CI; see `docs/architecture/development.md`).

## Commits and pull requests
- Small, logical commits; subject line in the imperative, prefixed with the area when useful
  (`backend:`, `plugin:`, `engine:`, `e2e:`, `docs:`, `ci:`, `security:`, `fix:`), body explaining why.
- One topic per pull request; CI (plugin, backend, shellcheck, e2e, ui, ui-e2e) must be green.
- By contributing you agree that your contribution is licensed under the Apache License 2.0.

Security issues: please do not open a public issue - see [SECURITY.md](SECURITY.md).
