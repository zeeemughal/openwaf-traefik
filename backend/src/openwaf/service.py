# SPDX-License-Identifier: Apache-2.0
"""The one core behind every interface (CLI, MCP server, REST API).

Read-only operations return data. Changing operations edit openwaf.yml and apply the rules in one transaction
(under the apply lock): if the engine rejects the new rules, both the rule files and openwaf.yml are restored.
Every change - successful or not - is appended to the audit trail with the interface it came from.
"""

from __future__ import annotations

import http.client
import os
import urllib.parse
from contextlib import contextmanager

from . import apply as applymod
from . import audit, collector, config, discovery, generator, lists, sites
from .config import Config, ConfigError
from .lint import lint
from .settings import Settings
from .util import norm_host

CANARY_QUERY = "/?openwaf_canary=1%27%20UNION%20SELECT%20password%20FROM%20users--"


class OpError(Exception):
    """A changing operation failed; `.result` holds the details (also written to the audit trail)."""

    def __init__(self, message, result=None):
        super().__init__(message)
        self.result = result or {"ok": False, "error": message}


class Service:
    def __init__(self, settings: Settings | None = None, interface: str = "cli", actor: str = ""):
        self.s = settings or Settings.from_env()
        self.interface = interface
        self.actor = actor
        self.lists = lists.Lists(self.s.data_dir)

    # ------------------------------------------------------------------ helpers
    def load(self) -> Config:
        return config.load(self.s.config_file)

    def cfg_dict(self) -> dict:
        return config.to_dict(self.load())

    def _ctx(self):
        return {
            "lists_path": self.s.engine_rules_dir.rstrip("/") + "/" + generator.LISTS_DIR,
            "geo_nets": self.lists.geo_nets,
            "list_text": self.lists.text,
        }

    def generate(self, cfg: Config) -> dict:
        return generator.generate(config.to_dict(cfg), self._ctx())

    def _audit(self, command, arguments, result):
        try:
            audit.record(self.s.audit_trail, self.interface, command, arguments, result, self.actor)
        except OSError:
            pass

    @contextmanager
    def _locked(self):
        with applymod.lock(self.s.lock_file):
            yield

    def _check(self, cfg: Config) -> dict:
        """Generate + lint. Returns files; raises ConfigError / GenerateError."""
        files = self.generate(cfg)
        # custom rules are the user's own text: `httpd -t` checks them; the linter checks what OpenWAF generates
        problems = lint(generator.without_custom_rules(files))
        if problems:
            raise ConfigError(["generator produced invalid rules (please report this bug):"] + problems)
        return files

    def _apply_files(self, files: dict):
        res = applymod.apply_files(
            files, self.s.rules_dir, self.s.engine_rules_dir, self.s.status_file, self.s.reload_timeout
        )
        return res

    def _restore_config(self, old_text):
        if old_text is None:
            if os.path.exists(self.s.config_file):
                os.remove(self.s.config_file)
            return
        tmp = self.s.config_file + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(old_text)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.s.config_file)

    def _change(self, command, arguments, mutate, apply_now=True):
        """Load config, mutate it, validate, save + apply atomically (restore openwaf.yml on failure)."""
        result = {}
        try:
            with self._locked():
                old_text = None
                if os.path.exists(self.s.config_file):
                    with open(self.s.config_file, encoding="utf-8") as f:
                        old_text = f.read()
                cfg = self.load()
                data = config.to_dict(cfg)
                summary = mutate(data)
                new = config.parse(data)
                files = self._check(new)
                config.save(new, self.s.config_file)
                result = {"ok": True, "change": summary}
                if apply_now:
                    try:
                        res = self._apply_files(files)
                    except Exception:
                        self._restore_config(old_text)
                        raise
                    result["apply"] = res.as_dict()
                    if not res.ok:
                        self._restore_config(old_text)
                        result["ok"] = False
                        result["error"] = (
                            f"engine rejected the new rules ({res.result}): {res.message} - "
                            "previous rules and config restored"
                        )
        except (ConfigError, generator.GenerateError, ValueError, OSError) as e:
            result = {"ok": False, "error": str(e)}
        self._audit(command, arguments, result)
        if not result.get("ok"):
            raise OpError(result.get("error", "failed"), result)
        return result

    # ------------------------------------------------------------------ read-only
    def status(self) -> dict:
        cfg = None
        cfg_error = ""
        try:
            cfg = self.cfg_dict()
        except ConfigError as e:
            cfg_error = str(e)
        engine = applymod.read_status(self.s.status_file)
        out = {
            "engine": engine or {"result": "unknown", "message": f"no status at {self.s.status_file}"},
            "config_file": self.s.config_file,
            "config_error": cfg_error,
            "collector": collector.Collector(self.s.audit_log, self.s.db_file, self.s.state_dir).status(),
            "lists": self.lists.summary(),
        }
        if cfg:
            out["mode"] = cfg["mode"]
            out["paranoia"] = cfg["paranoia"]
            out["inbound_threshold"] = cfg["inbound_threshold"]
            out["sites"] = {h: s["mode"] for h, s in cfg["sites"].items()}
            out["counts"] = {
                "ip_allow": len(cfg["ip_allow"]),
                "ip_block": len(cfg["ip_block"]),
                "exclusions": len(cfg["exclusions"]),
                "access_rules": len(cfg["access_rules"]),
                "url_allow": len(cfg["url_allow"]),
                "custom_rules": bool(cfg["custom_rules"].strip()),
            }
            try:
                out["rules_in_sync"] = applymod.managed_files(self.s.rules_dir) == {
                    k: v.encode() for k, v in self.generate(self.load()).items()
                }
            except Exception:  # noqa: BLE001 - status must never fail
                out["rules_in_sync"] = False
        return out

    def validate(self, text: str | None = None) -> dict:
        """Validate openwaf.yml (or the given YAML text) and the rules generated from it."""
        try:
            cfg = config.loads(text) if text is not None else self.load()
            files = self._check(cfg)
        except (ConfigError, generator.GenerateError) as e:
            errors = e.errors if isinstance(e, ConfigError) else [str(e)]
            return {"ok": False, "errors": errors}
        return {"ok": True, "files": {k: len(v) for k, v in files.items()}}

    def show_config(self) -> dict:
        return self.cfg_dict()

    def sites(self) -> dict:
        cfg = self.cfg_dict()
        configured = {h: dict(s) for h, s in cfg["sites"].items()}
        out = {"global_mode": cfg["mode"], "configured": configured, "discovered": [], "discovery": "off"}
        if self.s.traefik_api:
            try:
                out["discovered"] = discovery.discover(self.s.traefik_api, self.s.traefik_api_auth)
                out["discovery"] = "ok"
            except Exception as e:  # noqa: BLE001 - discovery is optional
                out["discovery"] = f"error: {e}"
        modes = sites.site_modes(cfg)
        for d in out["discovered"]:
            d["mode"] = sites.host_mode(modes, d["host"])
        return out

    def collect(self) -> int:
        cfg = self.cfg_dict()
        return collector.Collector(self.s.audit_log, self.s.db_file, self.s.state_dir, self.lists.lookup).run(cfg)

    def logs(self, site="", ip="", action="attacks", rule_id="", since=0, limit=50, collect=True) -> list:
        if collect:
            try:
                self.collect()
            except OSError:
                pass
        return collector.query(
            self.s.db_file, site=site, ip=ip, action=action, rule_id=rule_id, since=since, limit=limit
        )

    def explain(self, key: str) -> dict:
        """Explain an event (ModSecurity unique id / event number) or an IP address."""
        key = (key or "").strip()
        try:
            self.collect()
        except OSError:
            pass
        from .util import norm_ip

        if norm_ip(key) and "/" not in key:
            cfg = self.cfg_dict()
            ip = norm_ip(key)
            import ipaddress

            def in_list(lst):
                a = ipaddress.ip_address(ip)
                return [x for x in lst if a in ipaddress.ip_network(x, strict=False)]

            return {
                "type": "ip",
                "ip": ip,
                "country": self.lists.lookup(ip),
                "in_ip_allow": in_list(cfg["ip_allow"]),
                "in_ip_block": in_list(cfg["ip_block"]),
                "events": collector.query(self.s.db_file, ip=ip, action="all", limit=20),
            }
        ev = collector.detail(self.s.db_file, unique_id=key)
        if ev is None and key.isdigit():
            ev = collector.detail(self.s.db_file, event_id=int(key))
        if ev is None:
            return {
                "type": "unknown",
                "key": key,
                "error": "no event with this unique id / number, and not an IP address",
            }
        crs = [
            m
            for m in ev["messages"]
            if m["id"] and not m["id"].startswith("41") and m["id"] not in collector.SUMMARY_IDS
        ]
        suggestion = None
        if crs and ev["action"] in ("blocked", "monitored"):
            suggestion = {
                "rules": sorted({m["id"] for m in crs}),
                "site": ev["site"],
                "path": urllib.parse.urlsplit(ev["uri"]).path or "/",
                "target": ev["targets"][0] if len(ev["targets"]) == 1 else "",
                "note": "only if this request was legitimate (a false positive): "
                "`openwaf exclusion add` with these values",
            }
        ev["type"] = "event"
        ev["suggested_exclusion"] = suggestion
        return ev

    def audit_trail(self, n=50) -> list:
        return audit.tail(self.s.audit_trail, n)

    def canary(self, url: str = "", host: str = "", timeout: float = 10.0) -> dict:
        """Send a harmless SQL-injection-looking request through Traefik; protection works if it is blocked."""
        url = url or self.s.test_url
        host = host or self.s.test_host
        if not url:
            return {
                "ok": False,
                "error": "no target: pass --url (and --host) or set OPENWAF_TEST_URL / OPENWAF_TEST_HOST",
            }
        u = urllib.parse.urlsplit(url)
        if u.scheme not in ("http", "https") or not u.hostname:
            return {"ok": False, "error": "url must be http(s)://host[:port]"}
        conn_cls = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(u.hostname, u.port, timeout=timeout)
        path = (u.path.rstrip("/") or "") + CANARY_QUERY
        try:
            conn.request("GET", path, headers={"Host": host or u.netloc, "User-Agent": "openwaf-canary"})
            status = conn.getresponse().status
        except OSError as e:
            return {"ok": False, "error": f"request failed: {e}"}
        finally:
            conn.close()
        return {
            "ok": status == 403,
            "status": status,
            "url": url,
            "host": host or u.netloc,
            "message": "attack blocked - protection is on"
            if status == 403
            else f"attack NOT blocked (HTTP {status}): the site is in monitor/off mode, or the WAF is not in the path",
        }

    # ------------------------------------------------------------------ changes
    def apply(self) -> dict:
        result = {}
        try:
            with self._locked():
                res = self._apply_files(self._check(self.load()))
            result = {"ok": res.ok, **res.as_dict()}
            if not res.ok:
                result["error"] = (
                    f"engine rejected the new rules ({res.result}): {res.message} - previous rules restored"
                )
        except (ConfigError, generator.GenerateError, OSError) as e:
            result = {"ok": False, "error": str(e)}
        self._audit("apply", {}, result)
        if not result["ok"]:
            raise OpError(result["error"], result)
        return result

    def site_set(self, host, mode=None, paranoia=None, inbound_threshold=None, apply_now=True) -> dict:
        def m(d):
            h = config.check_host(host)
            s = d["sites"].setdefault(h, {"mode": "inherit", "paranoia": 0, "inbound_threshold": 0, "aliases": []})
            if mode is not None:
                s["mode"] = mode
            if paranoia is not None:
                s["paranoia"] = int(paranoia)
            if inbound_threshold is not None:
                s["inbound_threshold"] = int(inbound_threshold)
            return {"site": h, **s}

        return self._change(
            "site set",
            {"host": host, "mode": mode, "paranoia": paranoia, "inbound_threshold": inbound_threshold},
            m,
            apply_now,
        )

    def site_remove(self, host, apply_now=True) -> dict:
        host = norm_host(host)

        def m(d):
            if host not in d["sites"]:
                raise ValueError(f"site {host} has no settings")
            del d["sites"][host]
            return {"removed": host}

        return self._change("site remove", {"host": host}, m, apply_now)

    def set_mode(self, mode, apply_now=True) -> dict:
        def m(d):
            d["mode"] = mode
            return {"mode": mode}

        return self._change("mode set", {"mode": mode}, m, apply_now)

    def ip(self, list_name, op, ip, apply_now=True) -> dict:
        def m(d):
            if list_name not in ("allow", "block") or op not in ("add", "del"):
                raise ValueError("list must be allow|block and op add|del")
            n = config.check_ip(ip)
            lst = d["ip_" + list_name]
            if op == "add":
                if n in lst:
                    raise ValueError(f"{n} is already in the {list_name} list")
                lst.append(n)
            else:
                if n not in lst:
                    raise ValueError(f"{n} is not in the {list_name} list")
                lst.remove(n)
            return {"list": list_name, "op": op, "ip": n, "entries": len(lst)}

        return self._change(f"ip {list_name} {op}", {"ip": ip}, m, apply_now)

    def exclusion_add(self, rules, site="", path="", match="prefix", target="", comment="", apply_now=True) -> dict:
        ex = {
            "rules": rules,
            "site": site or "",
            "path": path or "",
            "match": match or "prefix",
            "target": target or "",
            "comment": comment or "",
        }

        def m(d):
            d["exclusions"].append(ex)
            return {"exclusion": ex, "index": len(d["exclusions"]) - 1}

        return self._change("exclusion add", ex, m, apply_now)

    def exclusion_remove(self, index, apply_now=True) -> dict:
        def m(d):
            i = int(index)
            if not 0 <= i < len(d["exclusions"]):
                raise ValueError(f"no exclusion #{i} (there are {len(d['exclusions'])})")
            return {"removed": d["exclusions"].pop(i)}

        return self._change("exclusion remove", {"index": index}, m, apply_now)

    def custom_rules_set(self, text, apply_now=True) -> dict:
        def m(d):
            d["custom_rules"] = text or ""
            return {"bytes": len(text or "")}

        return self._change("custom-rules set", {"rules": text}, m, apply_now)

    def lists_update(self, names=None, force=False) -> dict:
        cfg = self.cfg_dict()
        names = names or lists.needed(cfg) or ["geo"] + list(lists.ANON_SOURCES)
        res = self.lists.update(names, cfg["countries"]["database"], force)
        result = {"ok": all("error" not in r for r in res.values()), "lists": res}
        if any(r.get("updated") for r in res.values()) and lists.needed(cfg):
            try:
                with self._locked():
                    a = self._apply_files(self._check(self.load()))
                result["apply"] = a.as_dict()
                result["ok"] = result["ok"] and a.ok
            except (ConfigError, generator.GenerateError) as e:
                result["apply"] = {"ok": False, "error": str(e)}
                result["ok"] = False
        self._audit("lists update", {"names": names, "force": force}, result)
        return result
