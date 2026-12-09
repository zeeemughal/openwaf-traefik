# SPDX-License-Identifier: Apache-2.0
"""REST API (FastAPI). Off unless enabled (`openwaf serve --api` / OPENWAF_API=on). Every endpoint except /healthz
needs `Authorization: Bearer <OPENWAF_API_TOKEN>` (constant-time compare); the API refuses to start without a token.
Same operations as the CLI and the MCP server; changes are written to the audit trail with interface "api".
"""

from __future__ import annotations

import hmac
import time
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict

from . import __version__
from .config import ConfigError
from .generator import GenerateError
from .service import OpError, Service
from .settings import Settings


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SiteBody(Body):
    mode: Literal["monitor", "block", "off", "inherit"] | None = None
    paranoia: int | None = None
    inbound_threshold: int | None = None


class ModeBody(Body):
    mode: Literal["monitor", "block"]


class IpBody(Body):
    ip: str


class ExclusionBody(Body):
    rules: list[str] | str
    site: str = ""
    path: str = ""
    match: Literal["prefix", "exact", "regex"] = "prefix"
    target: str = ""
    comment: str = ""


class CustomRulesBody(Body):
    rules: str


class ValidateBody(Body):
    yaml: str | None = None


class ListsBody(Body):
    names: list[str] | None = None
    force: bool = False


class TestBody(Body):
    url: str = ""
    host: str = ""


def create_app(token: str, settings: Settings | None = None) -> FastAPI:
    if not token or len(token) < 16:
        raise ValueError("the REST API needs a token of at least 16 characters (OPENWAF_API_TOKEN)")
    expected = token.encode()
    app = FastAPI(title="OpenWAF for Traefik API", version=__version__, docs_url=None, redoc_url=None)

    def auth(request: Request) -> str:
        h = request.headers.get("authorization", "")
        if not (h[:7].lower() == "bearer " and hmac.compare_digest(h[7:].strip().encode(), expected)):
            raise HTTPException(401, "unauthorized", headers={"WWW-Authenticate": "Bearer"})
        return request.client.host if request.client else ""

    def svc(actor: str = Depends(auth)) -> Service:
        return Service(settings, interface="api", actor=actor)

    @app.exception_handler(OpError)
    async def op_error(_request, exc: OpError):
        return JSONResponse(status_code=409, content=exc.result)

    @app.exception_handler(ConfigError)
    async def config_error(_request, exc: ConfigError):
        return JSONResponse(
            status_code=409, content={"ok": False, "error": "invalid config (openwaf.yml)", "errors": exc.errors}
        )

    @app.exception_handler(GenerateError)
    async def generate_error(_request, exc: GenerateError):
        return JSONResponse(status_code=409, content={"ok": False, "error": str(exc)})

    @app.exception_handler(ValueError)
    async def value_error(_request, exc: ValueError):
        return JSONResponse(status_code=400, content={"ok": False, "error": str(exc)})

    @app.get("/healthz")
    def healthz():
        return {"ok": True}

    # read-only
    @app.get("/api/status")
    def status(s: Service = Depends(svc)):
        return s.status()

    @app.post("/api/validate")
    def validate(body: ValidateBody | None = None, s: Service = Depends(svc)):
        return s.validate(body.yaml if body else None)

    @app.get("/api/config")
    def show_config(s: Service = Depends(svc)):
        return s.show_config()

    @app.get("/api/sites")
    def sites(s: Service = Depends(svc)):
        return s.sites()

    @app.get("/api/logs")
    def logs(
        site: str = "",
        ip: str = "",
        action: str = "attacks",
        rule_id: str = "",
        hours: float = 24,
        limit: int = 50,
        s: Service = Depends(svc),
    ):
        since = int(time.time() - hours * 3600) if hours else 0
        return {"events": s.logs(site=site, ip=ip, action=action, rule_id=rule_id, since=since, limit=min(limit, 1000))}

    @app.get("/api/explain/{key}")
    def explain(key: str, s: Service = Depends(svc)):
        return s.explain(key)

    @app.get("/api/audit")
    def audit_trail(n: int = 50, s: Service = Depends(svc)):
        return {"entries": s.audit_trail(n)}

    @app.post("/api/test")
    def test(body: TestBody | None = None, s: Service = Depends(svc)):
        body = body or TestBody()
        return s.canary(body.url, body.host)

    # changes
    @app.post("/api/apply")
    def apply(s: Service = Depends(svc)):
        return s.apply()

    @app.put("/api/sites/{host}")
    def site_set(host: str, body: SiteBody, s: Service = Depends(svc)):
        return s.site_set(host, body.mode, body.paranoia, body.inbound_threshold)

    @app.delete("/api/sites/{host}")
    def site_remove(host: str, s: Service = Depends(svc)):
        return s.site_remove(host)

    @app.put("/api/mode")
    def mode_set(body: ModeBody, s: Service = Depends(svc)):
        return s.set_mode(body.mode)

    @app.post("/api/ip/{list_name}")
    def ip_add(list_name: Literal["allow", "block"], body: IpBody, s: Service = Depends(svc)):
        return s.ip(list_name, "add", body.ip)

    @app.delete("/api/ip/{list_name}/{ip:path}")
    def ip_del(list_name: Literal["allow", "block"], ip: str, s: Service = Depends(svc)):
        return s.ip(list_name, "del", ip)

    @app.post("/api/exclusions")
    def exclusion_add(body: ExclusionBody, s: Service = Depends(svc)):
        return s.exclusion_add(body.rules, body.site, body.path, body.match, body.target, body.comment)

    @app.delete("/api/exclusions/{index}")
    def exclusion_remove(index: int, s: Service = Depends(svc)):
        return s.exclusion_remove(index)

    @app.put("/api/custom-rules")
    def custom_rules(body: CustomRulesBody, s: Service = Depends(svc)):
        return s.custom_rules_set(body.rules)

    @app.post("/api/lists/update")
    def lists_update(body: ListsBody | None = None, s: Service = Depends(svc)):
        body = body or ListsBody()
        return s.lists_update(body.names, body.force)

    return app
