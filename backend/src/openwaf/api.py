# SPDX-License-Identifier: Apache-2.0
"""REST API (FastAPI). Off unless enabled (`openwaf serve --api` / OPENWAF_API=on). Every endpoint except /healthz
needs `Authorization: Bearer <OPENWAF_API_TOKEN>` (constant-time compare); the API refuses to start without a token.
Same operations as the CLI and the MCP server; changes are written to the audit trail with interface "api".

Errors: OpError -> its status (409 rejected / failed, 404 not found, 400 bad input, 502 upstream), invalid
openwaf.yml -> 409 with `errors`, invalid request body / parameters -> 422.

Changes that edit openwaf.yml (and POST /api/apply) take `?dry_run=true`: validated and generated, nothing saved,
applied or audited; the result has `dry_run: true` and the openwaf.yml `diff` (apply: the rule files that would
change). The web UI shows that preview before it makes the change.
"""

from __future__ import annotations

import hmac
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from . import __version__
from .choices import (
    DEFAULT_AUDIT_ENTRIES,
    DEFAULT_LOG_HOURS,
    DEFAULT_LOG_LIMIT,
    MAX_AUDIT_ENTRIES,
    MAX_LOG_LIMIT,
    GlobalMode,
    IpList,
    ListName,
    LogAction,
    MatchType,
    RateAction,
    RatePreset,
    SiteMode,
)
from .config import RATE_DEFAULTS, ConfigError
from .generator import GenerateError
from .service import STATS_MAX_HOURS, OpError, Service
from .settings import Settings

MIN_TOKEN_LENGTH = 16


class StrictBody(BaseModel):
    """Request bodies reject unknown fields."""

    model_config = ConfigDict(extra="forbid")


class SiteBody(StrictBody):
    mode: SiteMode | None = None
    paranoia: int | None = None
    inbound_threshold: int | None = None


class ModeBody(StrictBody):
    mode: GlobalMode


class IpBody(StrictBody):
    ip: str


class ExclusionBody(StrictBody):
    rules: list[str] | str
    site: str = ""
    path: str = ""
    match: MatchType = "prefix"
    target: str = ""
    comment: str = ""


class CustomRulesBody(StrictBody):
    rules: str


class ValidateBody(StrictBody):
    yaml: str | None = None


class ListsBody(StrictBody):
    names: list[ListName] | None = None
    force: bool = False


class RateBody(StrictBody):
    """A rate limit rule (config.RateLimit validates it; defaults from there) plus `replace`."""

    name: str
    limit: int
    window: int = RATE_DEFAULTS["window"]
    site: str = RATE_DEFAULTS["site"]
    path: str = RATE_DEFAULTS["path"]
    match: MatchType = RATE_DEFAULTS["match"]
    methods: list[str] = RATE_DEFAULTS["methods"]
    count_static: bool = RATE_DEFAULTS["count_static"]
    action: RateAction = RATE_DEFAULTS["action"]
    penalty: int = RATE_DEFAULTS["penalty"]
    status: int = RATE_DEFAULTS["status"]
    enabled: bool = RATE_DEFAULTS["enabled"]
    replace: bool = False


class PresetBody(StrictBody):
    site: str = ""
    name: str = ""
    replace: bool = False


class LabelsBody(StrictBody):
    allowed: bool | None = None
    stricter_only: bool | None = None
    exclude_rules: list[str] | None = None


class TestBody(StrictBody):
    url: str = ""
    host: str = ""


def create_app(token: str, settings: Settings | None = None) -> FastAPI:
    if not token or len(token) < MIN_TOKEN_LENGTH:
        raise ValueError(f"the REST API needs a token of at least {MIN_TOKEN_LENGTH} characters (OPENWAF_API_TOKEN)")
    expected = token.encode()
    app = FastAPI(title="OpenWAF for Traefik API", version=__version__, docs_url=None, redoc_url=None)

    def auth(request: Request) -> str:
        value = request.headers.get("authorization", "")
        if not (value[:7].lower() == "bearer " and hmac.compare_digest(value[7:].strip().encode(), expected)):
            raise HTTPException(401, "unauthorized", headers={"WWW-Authenticate": "Bearer"})
        return request.client.host if request.client else ""

    def service(actor: str = Depends(auth)) -> Service:
        return Service(settings, interface="api", actor=actor)

    def change(actor: str = Depends(auth), dry_run: bool = Query(False)) -> Service:
        """For changes: `?dry_run=true` previews the change (see the module docstring)."""
        return Service(settings, interface="api", actor=actor, dry_run=dry_run)

    @app.exception_handler(OpError)
    async def op_error(_request: Request, error: OpError) -> JSONResponse:
        return JSONResponse(status_code=error.status, content=error.result)

    @app.exception_handler(ConfigError)
    async def config_error(_request: Request, error: ConfigError) -> JSONResponse:
        return JSONResponse(
            status_code=409, content={"ok": False, "error": "invalid config (openwaf.yml)", "errors": error.errors}
        )

    @app.exception_handler(GenerateError)
    async def generate_error(_request: Request, error: GenerateError) -> JSONResponse:
        return JSONResponse(status_code=409, content={"ok": False, "error": str(error)})

    @app.exception_handler(ValueError)
    async def value_error(_request: Request, error: ValueError) -> JSONResponse:
        return JSONResponse(status_code=400, content={"ok": False, "error": str(error)})

    @app.get("/healthz")
    def healthz() -> dict[str, bool]:
        return {"ok": True}

    # read-only
    @app.get("/api/status")
    def status(svc: Service = Depends(service)) -> Any:
        return svc.status()

    @app.post("/api/validate")
    def validate(body: ValidateBody | None = None, svc: Service = Depends(service)) -> Any:
        return svc.validate(body.yaml if body else None)

    @app.get("/api/config")
    def show_config(svc: Service = Depends(service)) -> Any:
        return svc.show_config()

    @app.get("/api/sites")
    def sites(svc: Service = Depends(service)) -> Any:
        return svc.sites()

    @app.get("/api/logs")
    def logs(
        site: str = "",
        ip: str = "",
        action: LogAction = "attacks",
        rule_id: str = "",
        hours: float = Query(DEFAULT_LOG_HOURS, ge=0),
        limit: int = Query(DEFAULT_LOG_LIMIT, ge=1, le=MAX_LOG_LIMIT),
        svc: Service = Depends(service),
    ) -> Any:
        return {"events": svc.logs(site=site, ip=ip, action=action, rule_id=rule_id, hours=hours, limit=limit)}

    @app.get("/api/explain/{key}")
    def explain(key: str, svc: Service = Depends(service)) -> Any:
        return svc.explain(key)

    @app.get("/api/stats")
    def stats(hours: float = Query(24, gt=0, le=STATS_MAX_HOURS), svc: Service = Depends(service)) -> Any:
        return svc.stats(hours)

    @app.get("/api/audit")
    def audit_trail(
        n: int = Query(DEFAULT_AUDIT_ENTRIES, ge=1, le=MAX_AUDIT_ENTRIES), svc: Service = Depends(service)
    ) -> Any:
        return {"entries": svc.audit_trail(n)}

    @app.post("/api/test")
    def test(body: TestBody | None = None, svc: Service = Depends(service)) -> Any:
        body = body or TestBody()
        return svc.canary(body.url, body.host)

    # changes
    @app.post("/api/apply")
    def apply(svc: Service = Depends(change)) -> Any:
        return svc.apply_preview() if svc.dry_run else svc.apply()

    @app.put("/api/sites/{host}")
    def site_set(host: str, body: SiteBody, svc: Service = Depends(change)) -> Any:
        return svc.site_set(host, body.mode, body.paranoia, body.inbound_threshold)

    @app.delete("/api/sites/{host}")
    def site_remove(host: str, svc: Service = Depends(change)) -> Any:
        return svc.site_remove(host)

    @app.put("/api/mode")
    def mode_set(body: ModeBody, svc: Service = Depends(change)) -> Any:
        return svc.set_mode(body.mode)

    @app.post("/api/ip/{list_name}")
    def ip_add(list_name: IpList, body: IpBody, svc: Service = Depends(change)) -> Any:
        return svc.ip(list_name, "add", body.ip)

    @app.delete("/api/ip/{list_name}/{ip:path}")
    def ip_del(list_name: IpList, ip: str, svc: Service = Depends(change)) -> Any:
        return svc.ip(list_name, "del", ip)

    @app.post("/api/exclusions")
    def exclusion_add(body: ExclusionBody, svc: Service = Depends(change)) -> Any:
        return svc.exclusion_add(body.rules, body.site, body.path, body.match, body.target, body.comment)

    @app.delete("/api/exclusions/{index}")
    def exclusion_remove(index: int, svc: Service = Depends(change)) -> Any:
        return svc.exclusion_remove(index)

    @app.put("/api/custom-rules")
    def custom_rules(body: CustomRulesBody, svc: Service = Depends(change)) -> Any:
        return svc.custom_rules_set(body.rules)

    @app.get("/api/rate-limits")
    def rate_limits(svc: Service = Depends(service)) -> Any:
        return {"rules": svc.rate_list()}

    @app.post("/api/rate-limits")
    def rate_add(body: RateBody, svc: Service = Depends(change)) -> Any:
        rule = body.model_dump(exclude={"replace"})
        return svc.rate_add(rule, replace=body.replace)

    @app.post("/api/rate-limits/presets/{preset}")
    def rate_preset(preset: RatePreset, body: PresetBody | None = None, svc: Service = Depends(change)) -> Any:
        body = body or PresetBody()
        return svc.rate_preset(preset, body.site, body.name, replace=body.replace)

    @app.delete("/api/rate-limits/{name:path}")  # names may contain "/"
    def rate_remove(name: str, svc: Service = Depends(change)) -> Any:
        return svc.rate_remove(name)

    @app.put("/api/labels")
    def labels_set(body: LabelsBody, svc: Service = Depends(change)) -> Any:
        return svc.labels_set(body.allowed, body.stricter_only, body.exclude_rules)

    @app.post("/api/lists/update")
    def lists_update(body: ListsBody | None = None, svc: Service = Depends(change)) -> Any:
        if svc.dry_run:  # downloads cannot be previewed: refuse rather than update for real
            raise OpError("lists update has no dry run", status=400)
        body = body or ListsBody()
        return svc.lists_update(list(body.names) if body.names else None, body.force)

    return app
