# SPDX-License-Identifier: Apache-2.0
"""REST API (FastAPI). Off unless enabled (`openwaf serve --api` / OPENWAF_API=on). Every endpoint except /healthz
needs `Authorization: Bearer <OPENWAF_API_TOKEN>` (constant-time compare); the API refuses to start without a token.
Same operations as the CLI and the MCP server; changes are written to the audit trail with interface "api".

Errors: OpError -> its status (409 rejected / failed, 404 not found, 400 bad input, 502 upstream), invalid
openwaf.yml -> 409 with `errors`, invalid request body / parameters -> 422.

Changes that edit openwaf.yml (and POST /api/apply) take `?dry_run=true`: validated and generated, nothing saved,
applied or audited; the result has `dry_run: true`, the openwaf.yml `diff` (apply: the rule files that would
change) and `config_hash`. The real change takes `?expect=<config_hash>` and is refused with 409
(`stale_preview: true`) when openwaf.yml changed since that preview. The web UI shows the preview before it makes the
change and always sends `expect`.

Query parameters a route does not declare are refused (400): a misspelt `?dryrun=true` must never make the real
change (StrictQueryRoute).
"""

from __future__ import annotations

import hmac
import re
from collections.abc import Callable, Coroutine
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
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
    LogNetwork,
    MatchType,
    RateAction,
    RatePreset,
    SiteMode,
)
from .config import RATE_DEFAULTS, ConfigError
from .generator import GenerateError
from .service import STATS_MAX_HOURS, OpError, Service
from .settings import MIN_TOKEN_LENGTH, Settings

CONFIG_HASH = r"^[0-9a-f]{64}$"
# what is kept of a user name: 64 characters at most, then "@" becomes "_at_" (up to 256 characters; see auth)
ACTOR_RE = re.compile(r"[^A-Za-z0-9._+@-]")


class StrictQueryRoute(APIRoute):
    """Refuses query parameters the route does not declare (400) - FastAPI would ignore them, and `?dryrun=true` on
    a change would then make the real change. Checked before authentication (it reveals nothing)."""

    def get_route_handler(self) -> Callable[[Request], Coroutine[Any, Any, Response]]:
        handler = super().get_route_handler()
        allowed: set[str] = set()
        pending = [self.dependant]  # the route's parameters and those of its dependencies (e.g. `change`)
        while pending:
            dependant = pending.pop()
            allowed |= {param.alias for param in dependant.query_params}
            pending += dependant.dependencies

        async def strict(request: Request) -> Response:
            unknown = sorted(set(request.query_params) - allowed)
            if unknown:
                return JSONResponse(
                    status_code=400,
                    content={"ok": False, "error": f"unknown query parameter(s): {', '.join(unknown)}"},
                )
            return await handler(request)

        return strict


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


class ExpectedExclusion(StrictBody):
    """DELETE /api/exclusions/{index}: what the exclusion at that position must be (any subset of its fields)."""

    rules: list[str] | str | None = None
    site: str | None = None
    path: str | None = None
    match: MatchType | None = None
    target: str | None = None
    comment: str | None = None


class CustomRulesBody(StrictBody):
    rules: str


class ValidateBody(StrictBody):
    yaml: str | None = None


class ListsBody(StrictBody):
    names: list[ListName] | None = None
    force: bool = False  # download again even when unchanged
    accept_large_change: bool = False  # apply the named lists the change check refused (names required)
    beyond_hard_cap: bool = False  # ... also when they add more than the hard limit (an explicit admin decision)
    expected_sha256: str = ""  # with accept_large_change: the SHA-256 of the held list the admin reviewed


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


class LimitsBody(StrictBody):
    """Request body limits (global, or a site's: 0 = the global limit)."""

    body_bytes: int | None = None
    args: int | None = None


class PathLimitBody(StrictBody):
    path: str
    match: MatchType = "prefix"
    body_bytes: int = 0
    args: int = 0
    comment: str = ""
    replace: bool = False


class PathLimitRef(StrictBody):
    path: str
    match: MatchType | None = None


class AppBody(StrictBody):
    """PUT /api/apps/{name}: create or change an app (routes: host or host/path)."""

    add_routes: list[str] = []
    remove_routes: list[str] = []
    auto_join: bool | None = None
    mode: SiteMode | None = None
    paranoia: int | None = None
    inbound_threshold: int | None = None
    body_bytes: int | None = None
    args: int | None = None
    confirm_looser: bool = False


class AppConfigureBody(StrictBody):
    name: str = ""
    confirm_looser: bool = False


class AppConfirmBody(StrictBody):
    route: str
    confirm_looser: bool = False


class TestBody(StrictBody):
    url: str = ""
    host: str = ""


def create_app(token: str, settings: Settings | None = None) -> FastAPI:
    if not token or len(token) < MIN_TOKEN_LENGTH:
        raise ValueError(f"the REST API needs a token of at least {MIN_TOKEN_LENGTH} characters (OPENWAF_API_TOKEN)")
    expected = token.encode()
    app = FastAPI(title="OpenWAF for Traefik API", version=__version__, docs_url=None, redoc_url=None)
    app.router.route_class = StrictQueryRoute
    actor_header = (settings.api_actor_header if settings else "").lower()

    def auth(request: Request) -> str:
        """The audit trail's actor: the client address; with OPENWAF_API_ACTOR_HEADER also the user a forward-auth
        proxy in front of the UI sets ("alice@10.0.0.5"). Only a label - the token is the authentication."""
        value = request.headers.get("authorization", "")
        if not (value[:7].lower() == "bearer " and hmac.compare_digest(value[7:].strip().encode(), expected)):
            raise HTTPException(401, "unauthorized", headers={"WWW-Authenticate": "Bearer"})
        address = request.client.host if request.client else ""
        user = ACTOR_RE.sub("", request.headers.get(actor_header, ""))[:64].replace("@", "_at_") if actor_header else ""
        return f"{user}@{address}" if user else address

    def service(actor: str = Depends(auth)) -> Service:
        return Service(settings, interface="api", actor=actor)

    def change(
        actor: str = Depends(auth),
        dry_run: bool = Query(False),
        expect: str | None = Query(None, pattern=CONFIG_HASH),
    ) -> Service:
        """For changes: `?dry_run=true` previews the change, `?expect=<config_hash>` binds it to that preview (see
        the module docstring)."""
        return Service(settings, interface="api", actor=actor, dry_run=dry_run, expect=expect)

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

    @app.get("/api/apps")
    def apps(svc: Service = Depends(service)) -> Any:
        return svc.apps()

    @app.put("/api/apps/{name}")
    def app_set(name: str, body: AppBody, svc: Service = Depends(change)) -> Any:
        settings = {k: getattr(body, k) for k in ("mode", "paranoia", "inbound_threshold", "body_bytes", "args")}
        return svc.app_set(name, body.add_routes, body.remove_routes, body.auto_join, settings=settings,
                           confirm_looser=body.confirm_looser)  # fmt: skip

    @app.delete("/api/apps/{name}")
    def app_remove(name: str, confirm_looser: bool = Query(False), svc: Service = Depends(change)) -> Any:
        return svc.app_remove(name, confirm_looser=confirm_looser)

    @app.post("/api/apps/suggestions/{suggestion}/configure")
    def app_configure(suggestion: str, body: AppConfigureBody | None = None, svc: Service = Depends(change)) -> Any:
        return svc.app_configure(
            suggestion, body.name if body else "", confirm_looser=bool(body and body.confirm_looser)
        )

    @app.post("/api/apps/{name}/confirm")
    def app_confirm(name: str, body: AppConfirmBody, svc: Service = Depends(change)) -> Any:
        return svc.app_confirm(name, body.route, confirm_looser=body.confirm_looser)

    @app.get("/api/logs")
    def logs(
        site: str = "",
        ip: str = "",
        action: LogAction = "attacks",
        rule_id: str = "",
        hours: float = Query(DEFAULT_LOG_HOURS, ge=0),
        limit: int = Query(DEFAULT_LOG_LIMIT, ge=1, le=MAX_LOG_LIMIT),
        category: str = Query("", max_length=60),
        network: LogNetwork = "",
        svc: Service = Depends(service),
    ) -> Any:
        events = svc.logs(site=site, ip=ip, action=action, rule_id=rule_id, hours=hours, limit=limit,
                          category=category, network=network)  # fmt: skip
        return {"events": events}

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

    @app.post("/api/update/check")
    def update_check(svc: Service = Depends(service)) -> Any:
        return svc.update_check_now()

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

    # what is removed goes in the query string, never in the path: a CIDR's "/" would be %2F there, and the engine
    # answers 404 to %2F in a path (a public dashboard is behind the WAF)
    @app.delete("/api/ip/{list_name}")
    def ip_del(list_name: IpList, ip: str = Query(..., min_length=1), svc: Service = Depends(change)) -> Any:
        return svc.ip(list_name, "del", ip)

    @app.post("/api/exclusions")
    def exclusion_add(body: ExclusionBody, svc: Service = Depends(change)) -> Any:
        return svc.exclusion_add(body.rules, body.site, body.path, body.match, body.target, body.comment)

    @app.delete("/api/exclusions/{index}")
    def exclusion_remove(index: int, body: ExpectedExclusion | None = None, svc: Service = Depends(change)) -> Any:
        expected = body.model_dump(exclude_none=True) if body else None
        return svc.exclusion_remove(index, expected or None)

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

    @app.delete("/api/rate-limits")  # names may contain "/": in the query string (see ip_del)
    def rate_remove(name: str = Query(..., min_length=1), svc: Service = Depends(change)) -> Any:
        return svc.rate_remove(name)

    @app.get("/api/limits")
    def limits(svc: Service = Depends(service)) -> Any:
        return svc.limits()

    @app.put("/api/limits")
    def limits_set(body: LimitsBody, svc: Service = Depends(change)) -> Any:
        return svc.limits_set("", body.body_bytes, body.args)

    @app.put("/api/sites/{host}/limits")
    def site_limits_set(host: str, body: LimitsBody, svc: Service = Depends(change)) -> Any:
        return svc.limits_set(host, body.body_bytes, body.args)

    @app.post("/api/sites/{host}/limits/paths")
    def limit_path_add(host: str, body: PathLimitBody, svc: Service = Depends(change)) -> Any:
        return svc.limit_path_add(host, body.path, body.match, body.body_bytes, body.args, body.comment, body.replace)

    @app.delete("/api/sites/{host}/limits/paths")
    def limit_path_remove(host: str, body: PathLimitRef, svc: Service = Depends(change)) -> Any:
        return svc.limit_path_remove(host, body.path, body.match)

    @app.put("/api/labels")
    def labels_set(body: LabelsBody, svc: Service = Depends(change)) -> Any:
        return svc.labels_set(body.allowed, body.stricter_only, body.exclude_rules)

    @app.post("/api/lists/update")
    def lists_update(body: ListsBody | None = None, svc: Service = Depends(change)) -> Any:
        if svc.dry_run:  # downloads cannot be previewed: refuse rather than update for real
            raise OpError("lists update has no dry run", status=400)
        if svc.expect is not None:  # nor be bound to a preview: refuse rather than ignore it
            raise OpError("lists update takes no expect (it has no preview)", status=400)
        body = body or ListsBody()
        return svc.lists_update(
            list(body.names) if body.names else None,
            body.force,
            body.accept_large_change,
            body.beyond_hard_cap,
            body.expected_sha256,
        )

    return app
