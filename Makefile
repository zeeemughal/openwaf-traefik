# OpenWAF for Traefik - developer tasks. `make setup && make test` is all a new contributor needs.
VENV    ?= .venv
PY      := $(VENV)/bin/python
BIN     := $(VENV)/bin
BACKEND := backend
GO_IMAGE ?= golang:1.22

.PHONY: help setup lint fmt test test-backend test-plugin e2e lock all clean

help:
	@echo "make setup   - virtualenv with the backend + dev tools, pre-commit hooks"
	@echo "make lint    - ruff, ruff format --check, mypy, shellcheck, gofmt"
	@echo "make fmt     - ruff format + gofmt -w"
	@echo "make test    - backend pytest (coverage >= 85%) + plugin go test -race + the plugin in Yaegi"
	@echo "make e2e     - end-to-end suite in Docker (SECTIONS='10 30' runs only those parts)"
	@echo "make lock    - regenerate backend/requirements*.lock (hashed)"
	@echo "make all     - lint + test + e2e"

setup:
	python3.12 -m venv $(VENV) || python3 -m venv $(VENV)
	$(BIN)/pip install -q --upgrade pip
	$(BIN)/pip install -q -e '$(BACKEND)[dev]' pre-commit
	$(BIN)/pre-commit install

lint:
	cd $(BACKEND) && ../$(BIN)/ruff check src tests && ../$(BIN)/ruff format --check src tests && ../$(BIN)/mypy
	shellcheck -x engine/watcher.sh deploy/*.sh tests/e2e/*.sh tools/*.sh tools/*/*.sh
	test -z "$$(gofmt -l plugin tools 2>/dev/null || docker run --rm -v $$PWD:/r -w /r $(GO_IMAGE) gofmt -l plugin tools)"

fmt:
	cd $(BACKEND) && ../$(BIN)/ruff format src tests && ../$(BIN)/ruff check --fix src tests
	gofmt -w plugin tools 2>/dev/null || docker run --rm -v $$PWD:/r -w /r $(GO_IMAGE) gofmt -w plugin tools

test: test-backend test-plugin

test-backend:
	cd $(BACKEND) && ../$(BIN)/pytest --cov=openwaf --cov-report=term

test-plugin:
	if command -v go >/dev/null; then cd plugin && go vet ./... && go test -race -count=1 ./... && \
		cd ../tools/yaegi-check && go vet . && ./run.sh; \
	else docker run --rm -v $$PWD:/r -w /r $(GO_IMAGE) sh -c 'cd plugin && go vet ./... && \
		go test -race -count=1 ./... && cd ../tools/yaegi-check && go vet . && ./run.sh'; fi

e2e:
	SECTIONS="$(SECTIONS)" tests/e2e/test.sh

lock:
	cd $(BACKEND) && ../$(BIN)/pip install -q uv && \
	../$(BIN)/uv pip compile pyproject.toml --python-version 3.12 --python-platform linux --generate-hashes \
		--custom-compile-command "make lock" -o requirements.lock && \
	../$(BIN)/uv pip compile pyproject.toml --extra dev --python-version 3.12 --python-platform linux --generate-hashes \
		--custom-compile-command "make lock" -o requirements-dev.lock

all: lint test e2e

clean:
	rm -rf $(VENV) tests/e2e/run $(BACKEND)/.pytest_cache $(BACKEND)/.mypy_cache $(BACKEND)/.ruff_cache
