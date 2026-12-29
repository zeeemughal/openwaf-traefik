# SPDX-License-Identifier: Apache-2.0
"""Runtime settings - where things are and which interfaces run - from environment variables (see
docs/reference/environment.md). The WAF policy itself is in openwaf.yml."""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field

from .util import norm_host

DEFAULT_DATA = "/data"
DEFAULT_ENGINE_RULES_DIR = "/etc/modsecurity.d/owasp-crs/plugins"
TRUE_WORDS = ("1", "on", "true", "yes")
MIN_TOKEN_LENGTH = 16  # the bearer token of the REST API and of MCP over HTTP
# with the dashboard on a public domain (OPENWAF_UI_DOMAIN): the WAF rules hold the token's SHA-1, safe only for a
# long random token (openssl rand -hex 32)
UI_MIN_TOKEN_LENGTH = 32
# the plugin re-reads its key file every 2 s (and right after a refusal): the previous key stays accepted longer
MIN_KEY_ROTATION_GRACE = 10.0


def _env(name: str, default: str = "") -> str:
    """The variable, or `default` when it is unset or empty (deploy/docker-compose.yml passes every variable on,
    `${NAME:-}` = empty when .env does not set it)."""
    value = os.environ.get(name, "").strip()
    return value or default


def env_bool(name: str, default: bool = False) -> bool:
    """on|true|1|yes -> True; unset or empty -> default."""
    value = _env(name)
    return default if not value else value.lower() in TRUE_WORDS


def engine_key_gid(value: str) -> int | None:
    """OPENWAF_ENGINE_KEY_GID: the numeric group that may read the engine key (mode 0640), None = unset (0600).
    Anything else than a number 1..2147483647 (no leading zero, no spaces: as deploy/engine-key.sh) is an error:
    never a silent fallback to 0600 or a wider mode."""
    if value == "":
        return None
    if not (value.isascii() and value.isdigit() and value[0] != "0" and int(value) <= 2**31 - 1):
        raise ValueError(f"OPENWAF_ENGINE_KEY_GID must be a numeric group id 1-2147483647, got {value!r}")
    return int(value)


def _env_list(name: str) -> list[str]:
    return [x.strip() for x in _env(name).split(",") if x.strip()]


def _env_words(name: str) -> list[str]:
    """Space- or comma-separated values (like the engine's REMOTEIP_INT_PROXY)."""
    return _env(name).replace(",", " ").split()


@dataclass
class Settings:
    config_file: str = DEFAULT_DATA + "/openwaf.yml"
    data_dir: str = DEFAULT_DATA
    rules_dir: str = "/rules"  # CRS plugin dir, as mounted in the backend
    engine_rules_dir: str = DEFAULT_ENGINE_RULES_DIR  # the same dir, as mounted in the engine
    status_file: str = "/status/reload.json"  # written by engine/watcher.sh
    audit_log: str = "/var/log/modsec/audit.log"  # ModSecurity JSON audit log
    reload_timeout: float = 20.0
    traefik_api: str = ""  # e.g. http://traefik:8080 (optional, read-only)
    traefik_api_auth: str = ""  # optional Authorization header value
    test_url: str = ""  # canary target, e.g. http://traefik
    test_host: str = ""  # Host header for the canary
    trusted_proxies: list[str] = field(default_factory=list)  # the engine's REMOTEIP_INT_PROXY (status check only)
    # optional network interfaces (off by default: a CLI-only install opens no ports)
    api_enabled: bool = False
    mcp_http_enabled: bool = False
    listen_host: str = "127.0.0.1"  # REST API
    listen_port: int = 8080
    mcp_host: str = "127.0.0.1"  # MCP over streamable HTTP
    mcp_port: int = 8081
    mcp_allowed_hosts: list[str] = field(default_factory=list)  # DNS-rebinding Host allowlist for MCP over HTTP
    # Unix sockets instead of TCP (the web UI container connects through a volume shared with it only - no network,
    # so no container name on the Traefik network can stand in for the backend): "" = TCP (listen_host / mcp_host)
    listen_socket: str = ""
    mcp_socket: str = ""
    ui_domain: str = ""  # the web UI's public domain (docker-compose.ui-public.yml): its API's request bodies
    collect_interval: float = 10.0
    lists_update_interval: float = 86400.0  # `openwaf serve`: automatic list updates, seconds (0 = off)
    lists_update_jitter: float = 3600.0  # random extra delay, seconds
    log_level: str = "INFO"
    engine_key_path: str = ""  # "" = <data>/engine-key (property engine_key_file)
    engine_key_gid: int | None = None  # group that may read the key file (0640); None = owner only (0600)
    engine_url: str = "http://openwaf-engine:8080"  # the engine as the backend reaches it (authentication check)
    key_rotation_grace: float = 300.0  # seconds the previous engine key stays accepted after `openwaf key --rotate`
    api_actor_header: str = ""  # REST: request header with the user name a forward-auth proxy sets (audit actor)

    @classmethod
    def from_env(cls) -> Settings:
        data = _env("OPENWAF_DATA", DEFAULT_DATA)
        listen_host = _env("OPENWAF_LISTEN_HOST", "127.0.0.1")
        return cls(
            config_file=_env("OPENWAF_CONFIG", os.path.join(data, "openwaf.yml")),
            data_dir=data,
            rules_dir=_env("OPENWAF_RULES_DIR", "/rules"),
            engine_rules_dir=_env("OPENWAF_ENGINE_RULES_DIR", DEFAULT_ENGINE_RULES_DIR),
            status_file=_env("OPENWAF_STATUS_FILE", "/status/reload.json"),
            audit_log=_env("OPENWAF_AUDIT_LOG", "/var/log/modsec/audit.log"),
            reload_timeout=float(_env("OPENWAF_RELOAD_TIMEOUT", "20")),
            traefik_api=_env("OPENWAF_TRAEFIK_API"),
            traefik_api_auth=_env("OPENWAF_TRAEFIK_API_AUTH"),
            test_url=_env("OPENWAF_TEST_URL"),
            test_host=_env("OPENWAF_TEST_HOST"),
            trusted_proxies=_env_words("OPENWAF_REMOTEIP_INT_PROXY"),
            api_enabled=env_bool("OPENWAF_API"),
            mcp_http_enabled=env_bool("OPENWAF_MCP_HTTP"),
            listen_host=listen_host,
            listen_port=int(_env("OPENWAF_LISTEN_PORT", "8080")),
            mcp_host=_env("OPENWAF_MCP_HOST", listen_host),
            mcp_port=int(_env("OPENWAF_MCP_PORT", "8081")),
            mcp_allowed_hosts=_env_list("OPENWAF_MCP_ALLOWED_HOSTS"),
            listen_socket=_env("OPENWAF_LISTEN_SOCKET"),
            mcp_socket=_env("OPENWAF_MCP_SOCKET"),
            ui_domain=norm_host(_env("OPENWAF_UI_DOMAIN")),
            collect_interval=float(_env("OPENWAF_COLLECT_INTERVAL", "10")),
            lists_update_interval=float(_env("OPENWAF_LISTS_UPDATE_INTERVAL", "86400")),
            lists_update_jitter=float(_env("OPENWAF_LISTS_UPDATE_JITTER", "3600")),
            log_level=_env("OPENWAF_LOG_LEVEL", "INFO").upper(),
            engine_key_path=_env("OPENWAF_ENGINE_KEY_FILE"),
            engine_key_gid=engine_key_gid(os.environ.get("OPENWAF_ENGINE_KEY_GID", "")),  # not stripped
            engine_url=_env("OPENWAF_ENGINE_URL", "http://openwaf-engine:8080"),
            key_rotation_grace=max(MIN_KEY_ROTATION_GRACE, float(_env("OPENWAF_KEY_ROTATION_GRACE", "300"))),
            api_actor_header=_env("OPENWAF_API_ACTOR_HEADER"),
        )

    @property
    def db_file(self) -> str:
        return os.path.join(self.data_dir, "events.db")

    @property
    def state_dir(self) -> str:
        return os.path.join(self.data_dir, "state")

    @property
    def audit_trail(self) -> str:
        return os.path.join(self.data_dir, "audit-trail.jsonl")

    @property
    def engine_key_file(self) -> str:
        """The engine key file (openwaf/enginekey.py): Traefik reads it too (plugin option engineKeyFile)."""
        return self.engine_key_path or os.path.join(self.data_dir, "engine-key")

    @property
    def lock_file(self) -> str:
        return os.path.join(self.state_dir, "apply.lock")

    @staticmethod
    def api_token() -> str:
        """Bearer token for the REST API / MCP over HTTP: OPENWAF_API_TOKEN, or the file in OPENWAF_API_TOKEN_FILE."""
        token = _env("OPENWAF_API_TOKEN").strip()
        path = _env("OPENWAF_API_TOKEN_FILE")
        if not token and path:
            with open(path, encoding="utf-8") as f:
                token = f.read().strip()
        return token


def configure_logging(level: str = "INFO") -> None:
    """One logging setup for the process (stderr: stdout belongs to command output and the MCP stdio stream)."""
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        force=True,
    )
