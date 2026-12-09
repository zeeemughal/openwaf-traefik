# SPDX-License-Identifier: Apache-2.0
# OpenWAF for Traefik - backend (CLI, log collector, optional REST API / MCP over HTTP). No web UI in this image.
# base image pinned by digest (updated by dependabot)
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /src
# dependencies from the hashed lock file (make lock), then the package itself without resolving again
COPY requirements.lock ./
RUN pip install --require-hashes -r requirements.lock
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-deps . && rm -rf /src

# Same uid/gid as the engine's Apache user (httpd, 999) in the official owasp/modsecurity-crs image: ModSecurity
# creates the audit log 0640, and the rule files we write must be readable by the engine.
RUN groupadd --system --gid 999 openwaf \
 && useradd --system --uid 999 --gid 999 --home-dir /data --shell /usr/sbin/nologin openwaf \
 && mkdir -p /data /rules /status /var/log/modsec \
 && chown openwaf:openwaf /data

ENV OPENWAF_DATA=/data OPENWAF_RULES_DIR=/rules OPENWAF_STATUS_FILE=/status/reload.json \
    OPENWAF_AUDIT_LOG=/var/log/modsec/audit.log OPENWAF_ENGINE_RULES_DIR=/etc/modsecurity.d/owasp-crs/plugins

USER 999:999
WORKDIR /data
VOLUME ["/data"]
# Only the log collector runs by default; the REST API (8080) and MCP over HTTP (8081) start only when enabled
# with OPENWAF_API=on / OPENWAF_MCP_HTTP=on (and OPENWAF_API_TOKEN). Nothing listens otherwise.
CMD ["openwaf", "serve"]
