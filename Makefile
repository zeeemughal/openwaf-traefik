# OpenWAF for Traefik - developer tasks. `make setup && make test` is all a new contributor needs.
VENV    ?= .venv
PY      := $(VENV)/bin/python
BIN     := $(VENV)/bin
BACKEND := backend
GO_IMAGE ?= golang:1.22
UI      := ui
NPM     := npm --prefix $(UI)

.PHONY: help setup lint lint-ui fmt test test-backend test-plugin test-ui e2e e2e-ui screenshots lock bundle all clean

help:
	@echo "make setup   - virtualenv with the backend + dev tools, UI dependencies (npm ci), pre-commit hooks"
	@echo "make lint    - ruff, ruff format --check, mypy, shellcheck, gofmt; UI: eslint, prettier --check, svelte-check"
	@echo "make fmt     - ruff format + gofmt -w + prettier/eslint --fix (UI)"
	@echo "make test    - backend pytest (coverage >= 85%) + plugin go test -race + the plugin in Yaegi + UI vitest"
	@echo "make e2e     - end-to-end suite in Docker (SECTIONS='10 30' runs only those parts)"
	@echo "make e2e-ui  - the web UI in a real browser (Playwright, chromium) against the e2e stack + UI container"
	@echo "make screenshots - docs/img/ui/*.png from the UI with a mocked API (made-up data)"
	@echo "make lock    - regenerate backend/requirements*.lock (hashed)"
	@echo "make bundle REF=v0.1.5 - release asset dist/openwaf-traefik-<version>.tar.gz + .sha256 from the tag"
	@echo "             (UNTAGGED=1: any REF, the name gets the commit - never a release asset)"
	@echo "make all     - lint + test + e2e"

setup:
	python3.12 -m venv $(VENV) || python3 -m venv $(VENV)
	$(BIN)/pip install -q --upgrade pip
	$(BIN)/pip install -q -e '$(BACKEND)[dev]' pre-commit
	$(NPM) ci
	$(BIN)/pre-commit install

lint: lint-ui
	cd $(BACKEND) && ../$(BIN)/ruff check src tests && ../$(BIN)/ruff format --check src tests && ../$(BIN)/mypy
	shellcheck -x engine/watcher.sh deploy/*.sh tests/e2e/*.sh tools/*.sh tools/*/*.sh
	test -z "$$(gofmt -l plugin tools 2>/dev/null || docker run --rm -v $$PWD:/r -w /r $(GO_IMAGE) gofmt -l plugin tools)"

lint-ui:
	$(NPM) run lint
	$(NPM) run check

fmt:
	cd $(BACKEND) && ../$(BIN)/ruff format src tests && ../$(BIN)/ruff check --fix src tests
	gofmt -w plugin tools 2>/dev/null || docker run --rm -v $$PWD:/r -w /r $(GO_IMAGE) gofmt -w plugin tools
	$(NPM) run format

test: test-backend test-plugin test-ui

test-backend:
	cd $(BACKEND) && ../$(BIN)/pytest --cov=openwaf --cov-report=term

test-plugin:
	if command -v go >/dev/null; then cd plugin && go vet ./... && go test -race -count=1 ./... && \
		cd ../tools/yaegi-check && go vet . && ./run.sh; \
	else docker run --rm -v $$PWD:/r -w /r $(GO_IMAGE) sh -c 'cd plugin && go vet ./... && \
		go test -race -count=1 ./... && cd ../tools/yaegi-check && go vet . && ./run.sh'; fi

test-ui:
	$(NPM) test

e2e:
	SECTIONS="$(SECTIONS)" tests/e2e/test.sh

e2e-ui:
	cd $(UI) && npx playwright install chromium
	tests/e2e/ui-test.sh

screenshots:
	cd $(UI) && npx playwright install chromium && npm run screenshots

# uv pinned: the same output here and in CI (ci.yml checks that the committed locks match pyproject.toml)
lock:
	cd $(BACKEND) && $(abspath $(BIN))/pip install -q uv==0.14.0 && \
	$(abspath $(BIN))/uv pip compile pyproject.toml --python-version 3.12 --python-platform linux --generate-hashes \
		--custom-compile-command "make lock" -o requirements.lock && \
	$(abspath $(BIN))/uv pip compile pyproject.toml --extra dev --python-version 3.12 --python-platform linux --generate-hashes \
		--custom-compile-command "make lock" -o requirements-dev.lock

all: lint test e2e e2e-ui

clean:
	rm -rf $(VENV) tests/e2e/run $(BACKEND)/.pytest_cache $(BACKEND)/.mypy_cache $(BACKEND)/.ruff_cache \
		$(UI)/node_modules $(UI)/dist $(UI)/test-results $(UI)/playwright-report

bundle:
	@test -n '$(REF)' || { echo "make bundle REF=v<version> (the release tag; UNTAGGED=1 REF=HEAD for a test build)"; exit 1; }
	tools/release-bundle.sh $(if $(UNTAGGED),--untagged) '$(REF)' dist
