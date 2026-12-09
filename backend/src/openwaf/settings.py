# SPDX-License-Identifier: Apache-2.0
"""Runtime settings (where things are), from environment variables. The WAF policy itself is in openwaf.yml."""
from __future__ import annotations

import os
from dataclasses import dataclass


def _env(name, default=""):
    return os.environ.get(name, default)


@dataclass
class Settings:
    config_file: str = "/data/openwaf.yml"
    data_dir: str = "/data"
    rules_dir: str = "/rules"                                       # CRS plugin dir, as mounted in the backend
    engine_rules_dir: str = "/etc/modsecurity.d/owasp-crs/plugins"  # the same dir, as mounted in the engine
    status_file: str = "/status/reload.json"                        # written by engine/watcher.sh
    audit_log: str = "/var/log/modsec/audit.log"                    # ModSecurity JSON audit log
    traefik_api: str = ""                                           # e.g. http://traefik:8080 (optional)
    traefik_api_auth: str = ""                                      # optional Authorization header value
    test_url: str = ""                                              # canary target, e.g. http://traefik
    test_host: str = ""                                             # Host header for the canary
    reload_timeout: float = 20.0

    @classmethod
    def from_env(cls) -> Settings:
        data = _env("OPENWAF_DATA", "/data")
        return cls(
            config_file=_env("OPENWAF_CONFIG", os.path.join(data, "openwaf.yml")),
            data_dir=data,
            rules_dir=_env("OPENWAF_RULES_DIR", "/rules"),
            engine_rules_dir=_env("OPENWAF_ENGINE_RULES_DIR", "/etc/modsecurity.d/owasp-crs/plugins"),
            status_file=_env("OPENWAF_STATUS_FILE", "/status/reload.json"),
            audit_log=_env("OPENWAF_AUDIT_LOG", "/var/log/modsec/audit.log"),
            traefik_api=_env("OPENWAF_TRAEFIK_API"),
            traefik_api_auth=_env("OPENWAF_TRAEFIK_API_AUTH"),
            test_url=_env("OPENWAF_TEST_URL"),
            test_host=_env("OPENWAF_TEST_HOST"),
            reload_timeout=float(_env("OPENWAF_RELOAD_TIMEOUT", "20")),
        )

    @property
    def db_file(self):
        return os.path.join(self.data_dir, "events.db")

    @property
    def state_dir(self):
        return os.path.join(self.data_dir, "state")

    @property
    def audit_trail(self):
        return os.path.join(self.data_dir, "audit-trail.jsonl")

    @property
    def lock_file(self):
        return os.path.join(self.state_dir, "apply.lock")


def api_token() -> str:
    """Bearer token for the REST API / MCP over HTTP: OPENWAF_API_TOKEN or the file in OPENWAF_API_TOKEN_FILE."""
    tok = _env("OPENWAF_API_TOKEN").strip()
    path = _env("OPENWAF_API_TOKEN_FILE")
    if not tok and path:
        with open(path, encoding="utf-8") as f:
            tok = f.read().strip()
    return tok
