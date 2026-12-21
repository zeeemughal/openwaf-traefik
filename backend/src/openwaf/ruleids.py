# SPDX-License-Identifier: Apache-2.0
"""Rule id allocation inside OpenWAF's reserved range 4100000-4199999 (the same range as OpenWAF for aaPanel).

Every generated rule id comes from a named block. Blocks that grow with the config have a size; the config is
rejected when an entry would not fit (nothing is dropped silently). tests/test_limits.py checks the blocks do not
overlap.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Block:
    base: int  # id = base + n * step for n = 1..size
    size: int
    step: int = 1

    @property
    def first(self) -> int:
        return self.base + self.step

    @property
    def last(self) -> int:
        return self.base + self.size * self.step

    def id(self, n: int) -> int:
        """Id of the n-th entry (1-based)."""
        if not 1 <= n <= self.size:
            raise ValueError(f"rule id block full ({self.size} entries)")
        return self.base + n * self.step


# fixed ids
MONITOR_FLAG = 4100001  # tx.openwaf_monitor = global mode
MONITOR_THRESHOLD = 4100002  # monitor -> raise the CRS thresholds
GLOBAL_PARANOIA = 4100003  # openwaf-config.conf
HOST_NORMALISER = 4100004  # TX:openwaf_host
# a request the CRS could not fully inspect (TX:MSC_PCRE_LIMITS_EXCEEDED): blocked in block mode, logged in monitor mode
NOT_INSPECTED = 4100005
NOT_INSPECTED_MONITOR = 4100006
MONITOR_NO_200005 = 4100007  # monitor mode: the image's 200005 (TX:/^MSC_/ -> deny) must not block; 4100006 logs
# request body limits (generator.limit_rules): defaults, guards, checks - see generator.py for what each one does
LIMIT_DEFAULTS = 4109001  # tx.openwaf_body_limit / tx.openwaf_args_limit = the global limits
LIMIT_TE = 4109002  # phase 1: Transfer-Encoding (a body without Content-Length) -> 400
LIMIT_TE_MONITOR = 4109003
LIMIT_EARLY = 4109004  # phase 1: Content-Length over the limit (not multipart) -> 413 before the body is read
LIMIT_UNINSPECTED = 4109005  # monitor mode, Content-Length over the engine ceiling: body not read (logged)
LIMIT_MONITOR_NO_200002 = 4109006  # monitor mode: the image's 200002 (body parse error -> 400) must not block
LIMIT_SIZE = 4109010  # phase 2: tx.openwaf_body_size = Content-Length
LIMIT_SIZE_MULTIPART = 4109011  # ... minus the file parts for multipart bodies
LIMIT_BODY = 4109012  # non-file body over the limit -> 413
LIMIT_BODY_MONITOR = 4109013
LIMIT_ARGS = 4109014  # more fields than the limit -> 400
LIMIT_ARGS_MONITOR = 4109015
LIMIT_NO_CL = 4109016  # phase 2: a body without Content-Length -> 400
LIMIT_NO_CL_MONITOR = 4109017
LIMIT_PARSE_ARGS_MONITOR = 4109018  # monitor mode: over the engine's field ceiling (logged; 200002 removed)
LIMIT_PARSE_MONITOR = 4109019  # monitor mode: any other body parse error (logged; 200002 removed)
UI_API = 4109020  # the web UI's signed-in API requests on its public domain (generator.ui_api_rule)
# multipart file parts with an empty file name must be empty (generator.multipart_rules; the same ids in the
# engine-only engine/rules/openwaf-before.conf)
MULTIPART_SKIP = 4109021  # no file parts: skip the check (no Lua run)
MULTIPART_CHECK = 4109022  # SecRuleScript openwaf-multipart.lua -> tx.openwaf_multipart
MULTIPART_EMPTY_NAME = 4109023  # -> 400
MULTIPART_EMPTY_NAME_MONITOR = 4109024
# a body the engine could not finish parsing (generator.body_unparsed_rules, engine/waf-vhosts.conf's error document)
BODY_UNPARSED = 4109025  # phase 5: logged, the request was refused (400)
BODY_UNPARSED_MONITOR = 4109026  # phase 5: the same in monitor mode (refused there too)
BODY_READ_ENV = 4109027  # first phase-2 rule: setenv OPENWAF_BODY_READ=1
PHASE1_DONE_ENV = 4109028  # last phase-1 rule (openwaf-after.conf): setenv OPENWAF_PHASE1_DONE=1
BODY_ENGINE_ERROR = 4109029  # phase 5: another engine error before phase 2, answered 400 the same way (logged)
IP_ALLOW = 4100100
IP_BLOCK = 4100110
DIRECT_IP = (4100120, 4100121, 4100122, 4100123)
# network_exempt_paths (exempt.py): reset, set (a plain validation fetch of an exempt path), unset (a body)
EXEMPT = (4100130, 4100131, 4100132)
COUNTRY_SITE_RESET = 4105100
COUNTRY_SITE_SKIP = 4105590
COUNTRY_GLOBAL = 4105900
ANON_CATEGORY = {"tor": 4107051, "vpn": 4107052, "datacenter": 4107053}  # fixed: log filters / exclusions keep working
RATE_SHARED = (4104002, 4104003)  # static flag reset, static flag (same ids as OpenWAF aaPanel)
# Rate limit counters are stored per client IP in ModSecurity persistent collections. One SDBM record holds about 1
# KB: measured in the engine (0.1.4, also for setrsc's default_RESOURCE), 13 counters fit next to the built-in fields
# with an IPv6 key, 7-digit values and a one-day expiry, 12 with 8- to 10-digit values (merged sentinels can grow that
# long), 14 / 13 do not - and an oversized record is silently not stored (the IP is never counted). So the rules are
# spread over three collections that can be keyed by the client IP, at most RATE_RULES_PER_COLLECTION rules each
# (headroom for longer keys, counters and variables of a removed rule until they expire). `ip` is left to the CRS (its
# default collections, DoS plugins: if OpenWAF opened `ip` first, their initcol would be ignored and their variables
# would land in OpenWAF's record). A rule's collection is stored in openwaf.yml (`rate_limits[].collection`): assigned
# to the least-full collection when the rule is created, never changed - editing, disabling or removing other rules
# never moves a counter (and never lifts a ban).
RATE_COLLECTIONS = {"resource": 4104004, "session": 4104005, "user": 4104006}  # id of the init rule
RATE_RULES_PER_COLLECTION = 10


RATE_IDS_PER_RULE = 6  # rule n: BLOCKS["rate_limits"].id(n) + 0..5 (scope, window start, count, first hit, repeats,
# previous-window expiry)
LABEL_RELAX = 4108001  # per-app settings may relax protection: tell the plugin (env -> response header)
# engine authentication - the first rules of openwaf-before.conf (engine/rules/openwaf-before.conf uses the same ids)
LABEL_KEY_SANITISE = 4108005  # mask X-OpenWAF-Key in the audit log (always)
LABEL_KEY = 4108006  # the request carries the engine key (current or previous during a rotation): tx.openwaf_auth = 1
# (4108007 was the refusal rule; the refusal is now the gate in engine/waf-vhosts.conf, outside ModSecurity)
LABEL_MODE = {"block": 4108002, "monitor": 4108003, "off": 4108004}
LABEL_PARANOIA = {1: 4108011, 2: 4108012, 3: 4108013, 4: 4108014}  # stricter_only: false - set (needs the key)
# raise-only paranoia (no engine key needed: it only tightens the client's own request): blocking, then detection
LABEL_RAISE = {2: 4108032, 3: 4108033, 4: 4108034}
LABEL_DETECTION = {2: 4108022, 3: 4108023, 4: 4108024}

# apps (scoping.py, generator.app_scope_rules)
APP_CLEAN_RESET = 4110001  # tx.openwaf_rawclean = 0
APP_CLEAN_SET = 4110002  # ... = 1 when the gate says the raw path is clean
APP_OFF = 4110003  # the request's app / route settings say off: the engine is switched off for it
APP_APPLY = 4110004  # mode / paranoia / threshold from the app variables (site_rules)
APP_LIMITS = 4110005  # body / field limits from the app variables (limit_rules)

# growing blocks
BLOCKS = {
    "sites_off": Block(4101000, 499),
    "site_settings": Block(4101500, 499),
    "url_allow": Block(4102000, 999),
    "exclusions": Block(4103000, 999),
    "country_exempt_paths": Block(4105000, 99),
    "country_sites": Block(4105100, 489),
    "country_groups": Block(4105600, 299),
    "access_rules": Block(4106000, 199, step=5),
    "anon_skips": Block(4107000, 49),
    "rate_limits": Block(4104000, 30, step=10),  # RATE_IDS_PER_RULE ids per rule; 30 = 3 collections x 10
    "label_exclusions": Block(4108100, 499),
    "limit_sites": Block(4109100, 499),
    "limit_paths": Block(4109600, 199, step=2),  # +0 body limit, +1 field limit of the same path rule
    "app_scope": Block(4110100, 80000),  # one rule per host base / route prefix / unclean path (scoping plan)
}

# config limits derived from the blocks
LIMITS = {
    "sites": min(BLOCKS["sites_off"].size, BLOCKS["site_settings"].size),
    "url_allow": BLOCKS["url_allow"].size,
    "exclusions": BLOCKS["exclusions"].size,
    "access_rules": BLOCKS["access_rules"].size,
    "country_exempt_paths": BLOCKS["country_exempt_paths"].size,
    "country_sites": BLOCKS["country_sites"].size,
    "rate_limits": BLOCKS["rate_limits"].size,
    "label_exclusions": BLOCKS["label_exclusions"].size,
    "limit_paths": BLOCKS["limit_paths"].size,
}
