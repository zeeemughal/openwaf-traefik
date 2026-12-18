# Development

Contributions are welcome: see [CONTRIBUTING.md](https://github.com/zeeemughal/openwaf-traefik/blob/main/CONTRIBUTING.md).

## Requirements

Docker with Compose, curl, jq; Python 3.12 or newer for the backend (the image runs 3.15); Node.js (version in `ui/.nvmrc`) for the UI.

## Run the tests

```sh
make setup && make test    # backend + plugin unit tests, the plugin in Yaegi, UI unit tests
make lint                  # ruff, mypy, shellcheck, gofmt; UI: eslint, prettier, svelte-check
tests/e2e/test.sh          # starts Traefik + plugin + engine + backend + test app, runs all checks, stops it
KEEP=1 tests/e2e/test.sh   # keep it running: http://app.localhost:8000/
SECTIONS="10 30" tests/e2e/test.sh   # only some sections (10 plugin, 20 reload, 30 backend, 40 labels + rate limits,
                                     # 50 engine authentication)
```

Backend only: `cd backend && pip install -e '.[dev]' && pytest`.

`tests/e2e/docker-compose.yml` is also a working example of the whole stack, including the backend next to the
engine and per-app label settings.

## Web UI

```sh
cd ui
npm ci                                   # exact versions from package-lock.json, no install scripts
OPENWAF_API_URL=http://127.0.0.1:8080 npm run dev    # a backend with OPENWAF_API=on; /api is proxied like in nginx
npm run lint && npm run check && npm test            # eslint + prettier, svelte-check, vitest
make e2e-ui                                          # from the repo root: Playwright against the real stack
make screenshots                                     # docs/img/ui/*.png (mocked API, made-up data)
```

Svelte 5 + TypeScript + Vite, ECharts for the chart; no router or UI library. Layout of `ui/src`:

| Path | What |
|---|---|
| `lib/api/client.ts`, `lib/api/types.ts` | The one typed API client (every endpoint, `dryRun` for changes) and the response types. |
| `lib/session.svelte.ts`, `lib/router.svelte.ts`, `lib/toast.svelte.ts` | Token, hash routes, notices. |
| `lib/resource.svelte.ts`, `lib/change.ts` | Loading data for a page; a change to preview and confirm. |
| `lib/components/` | Small shared components: `ChangeDialog` (preview -> confirm -> apply), `Modal`, `DiffView`, `EventTable`, `TimeChart`, ... |
| `pages/` | One component per page. |
| `tests/` (vitest), `e2e/` (Playwright) | Unit / component tests incl. the XSS test; the browser tests and the screenshot script. |

A new change in a page is a `PendingChange` (`preview` = the API call with `dryRun`, `commit` = the real call)
rendered by `ChangeHost`; never call a changing endpoint without the preview.

## This documentation

The site is built with [MkDocs](https://www.mkdocs.org) and [Material for MkDocs](https://squidfunk.github.io/mkdocs-material/)
from `docs/` and `mkdocs.yml`. Preview it locally:

```sh
python3 -m venv .venv-docs && .venv-docs/bin/pip install --require-hashes -r docs/requirements.txt
.venv-docs/bin/mkdocs serve          # http://127.0.0.1:8000
.venv-docs/bin/mkdocs build --strict # what CI runs: fails on broken links and warnings
python3 -I tools/check-site-links.py site   # CI too: every internal link and anchor of the built site
```

Every pull request builds the site; a push to `main` publishes it to GitHub Pages. Tests in
`backend/tests/test_docs.py` check that every CLI command, config option, plugin option and environment variable is
documented in the reference pages.
