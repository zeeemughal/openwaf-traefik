# SPDX-License-Identifier: Apache-2.0
"""OpenWAF for Traefik - backend (config, rule generator, apply, logs, lists, CLI, MCP server, REST API)."""

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("openwaf-traefik")
except PackageNotFoundError:  # running from a source tree without installing
    __version__ = "0+unknown"
