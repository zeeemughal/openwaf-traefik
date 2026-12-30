# SPDX-License-Identifier: Apache-2.0
"""Docs stay in sync with the code: the CLI reference lists every CLI command, the example config loads, every config
option, plugin option and environment variable is documented (docs/ = the documentation website)."""

import ipaddress
import re
import shlex
from pathlib import Path

import yaml

from openwaf import cli, config, settings

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"
README = (ROOT / "README.md").read_text()
CLI_DOC = (DOCS / "reference" / "cli.md").read_text()
# openwaf.yml options, plugin options and environment variables (three reference pages)
CONFIG_DOC = "\n".join(
    (DOCS / "reference" / name).read_text() for name in ("configuration.md", "plugin-options.md", "environment.md")
)
SITE_URL = "https://zeeemughal.github.io/openwaf-traefik/"


def test_cli_reference_lists_every_cli_command():
    missing = [c for c in cli.subcommands() if f"openwaf {c}" not in CLI_DOC]
    assert not missing, f"docs/reference/cli.md is missing: {missing}"


def test_cli_reference_logs_flags_match_the_cli():
    for flag in ("--tail", "--site", "--ip", "--rule", "--action", "--hours", "--limit"):
        assert flag in CLI_DOC, flag
    assert "attacks|blocked|monitored|counted|logged|all" in CLI_DOC


def test_readme_points_to_the_documentation_site():
    assert SITE_URL in README
    assert f"{SITE_URL}getting-started/dokploy/" in README


def test_example_config_loads():
    cfg = config.load(str(ROOT / "deploy" / "openwaf.example.yml"))
    assert cfg.sites  # the example shows sites


def _keys(model, prefix=""):
    for name, field in model.model_fields.items():
        path = f"{prefix}{name}"
        yield path
        annotation = field.annotation
        if isinstance(annotation, type) and issubclass(annotation, config.Strict):
            yield from _keys(annotation, path + ".")


def test_every_config_option_is_documented():
    keys = set(_keys(config.Config))
    for item in (
        config.SiteConfig,
        config.AccessRule,
        config.UrlAllow,
        config.Exclusion,
        config.CountrySite,
        config.RateLimit,
        config.AppConfig,
        config.AppRoute,
    ):
        keys |= set(_keys(item))
    missing = sorted(k for k in keys if f"`{k.split('.')[-1]}`" not in CONFIG_DOC)
    assert not missing, f"docs/reference/*.md is missing: {missing}"


def test_every_env_var_is_documented():
    source = Path(settings.__file__).read_text()
    names = set(re.findall(r"OPENWAF_[A-Z_]+", source))
    missing = sorted(n for n in names if n not in CONFIG_DOC)
    assert not missing, f"docs/reference/*.md is missing: {missing}"


# ------------------------------------------------------------------ Dokploy guide, Traefik snippet, MCP examples
DOKPLOY = (DOCS / "getting-started" / "dokploy.md").read_text()
FALSE_POSITIVES = (DOCS / "guides" / "false-positives.md").read_text()
MCP_GUIDE = (DOCS / "guides" / "mcp.md").read_text()
LOCAL_PLUGIN_DIR = "/plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin"


def test_dokploy_guide_is_in_the_nav_and_complete():
    assert "getting-started/dokploy.md" in (ROOT / "mkdocs.yml").read_text()
    for needed in (
        "./detect-network.sh dokploy-network",
        "--profile backend up -d",
        "/etc/dokploy/traefik/traefik.yml",
        "deploy/dynamic/openwaf.yml",
        f"docker cp ../plugin dokploy-traefik:{LOCAL_PLUGIN_DIR}",
        "docker restart dokploy-traefik",
        "openwaf test",
        "openwaf sites",
        "moduleName: github.com/zeeemughal/traefik-openwaf",
        "version: v0.3.0",
        "OPENWAF_KEY_DIR=/etc/dokploy/traefik/dynamic/openwaf",
        "/etc/dokploy/traefik/dynamic/openwaf/engine-key",
        "openwaf key --rotate",
    ):
        assert needed in DOKPLOY, needed
    # the risk is prominent (a warning box before the first step) and the recovery is documented
    warning = DOKPLOY.index("!!! danger")
    assert warning < DOKPLOY.index("## 1.") and "404" in DOKPLOY[warning : DOKPLOY.index("## 1.")]
    assert "## Recovery: all sites 404" in DOKPLOY


def test_dokploy_guide_protects_both_entrypoints():
    yaml_blocks = [yaml.safe_load(b) for b in re.findall(r"```yaml\n(.*?)```", DOKPLOY, re.S)]
    entrypoints = next(b["entryPoints"] for b in yaml_blocks if "entryPoints" in b)
    for name in ("web", "websecure"):
        assert entrypoints[name]["http"]["middlewares"] == ["openwaf@file"]


def test_false_positive_exclusion_example_is_a_valid_command():
    command = next(line for line in FALSE_POSITIVES.splitlines() if line.strip().startswith("openwaf exclusion add"))
    args = cli.build_parser().parse_args(shlex.split(command)[1:])
    assert (args.rule, args.match, args.target) == ("tag:attack-sqli", "exact", "ARGS:sql")
    config.Exclusion(rules=args.rule, site=args.site, path=args.path, match=args.match, target=args.target)


def test_traefik_static_snippet():
    static = yaml.safe_load((ROOT / "deploy" / "traefik-static.yml").read_text())
    for name in ("web", "websecure"):
        assert static["entryPoints"][name]["http"]["middlewares"] == ["openwaf@file"]
    plugin_manifest = yaml.safe_load((ROOT / "plugin" / ".traefik.yml").read_text())
    assert static["experimental"]["localPlugins"]["openwaf"]["moduleName"] == plugin_manifest["import"]
    text = (ROOT / "deploy" / "traefik-static.yml").read_text()
    lines = text.splitlines()
    first = lines.index("  # plugins:")  # the commented-out alternative (b)
    block = lines[first : first + 4]
    catalog = yaml.safe_load("\n".join(line.replace("  # ", "", 1) for line in block))
    assert catalog == {
        "plugins": {"openwaf": {"moduleName": "github.com/zeeemughal/traefik-openwaf", "version": "v0.3.0"}}
    }


def test_docs_use_documentation_addresses_only():
    """Dokploy's 10.0.1.0/24 is the one example subnet; 172.16.0.0/12 is the compose default. Every page of the site."""
    allowed = [
        ipaddress.ip_network(n)
        for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.1.0/24", "172.16.0.0/12")
    ]
    # the CDN guide shows Cloudflare's published IPv4 ranges (https://www.cloudflare.com/ips-v4) as its example
    cloudflare = {
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
        "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
        "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    }  # fmt: skip
    cdn_guide = DOCS / "guides" / "behind-a-proxy.md"
    cdn_text = cdn_guide.read_text()
    for found in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?", cdn_text):
        address = ipaddress.ip_address(found.split("/")[0])
        assert found in cloudflare or address.is_loopback or any(address in n for n in allowed), found
    pages = [p.read_text() for p in sorted(DOCS.rglob("*.md")) if p != cdn_guide]
    for text in (README, *pages, (ROOT / "deploy" / "traefik-static.yml").read_text()):
        for found in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
            address = ipaddress.ip_address(found)
            assert address.is_loopback or address.is_unspecified or any(address in n for n in allowed), found


def test_mcp_guide_example_uses_the_sdk_2_names():
    example = re.search(r"```python\n(.*?)```", MCP_GUIDE, re.S).group(1)
    compile(example, "docs/guides/mcp.md", "exec")
    assert "read_only_hint" in example and "is_error" in example and "structured_content" in example
    assert "readOnlyHint" not in example and "isError" not in example


def test_every_plugin_option_is_documented():
    """Every json option of the plugin's Config is in docs/reference/plugin-options.md (plugin options table)."""
    source = (ROOT / "plugin" / "openwaf.go").read_text()
    struct = source[source.index("type Config struct") : source.index("}", source.index("type Config struct"))]
    options = re.findall(r'json:"([A-Za-z]+),omitempty"', struct)
    assert "settingsOnly" in options and "excludeRules" in options
    missing = [o for o in options if f"| `{o}` |" not in CONFIG_DOC]
    assert not missing, f"docs/reference/plugin-options.md is missing plugin options: {missing}"


def test_known_limitations_are_prominent():
    """The known-limitations page is in the nav, linked from the home page and both quick starts, and its body limits
    are the ones deploy/docker-compose.yml gives the engine."""
    assert "limitations.md" in (ROOT / "mkdocs.yml").read_text()
    limits = (DOCS / "limitations.md").read_text()
    for page in ("index.md", "getting-started/index.md", "getting-started/dokploy.md", "getting-started/traefik.md"):
        assert "limitations.md" in (DOCS / page).read_text(), page
    compose = (ROOT / "deploy" / "docker-compose.yml").read_text()
    for name, default in (("MODSEC_REQ_BODY_NOFILES_LIMIT", "131072"), ("MODSEC_ARGUMENTS_LIMIT", "1000")):
        assert f"{name}:-{default}" in compose and f"{name}={default}" in limits, name
    assert "WordPress" in limits and "monitor mode" in limits


def test_mcp_over_http_goes_through_the_ui():
    """MCP over HTTP is documented as deploy/docker-compose.mcp.yml through the UI's SSH tunnel, like the override."""
    override = (ROOT / "deploy" / "docker-compose.mcp.yml").read_text()
    assert "http://127.0.0.1:8090/mcp" in override and "http://127.0.0.1:8090/mcp" in MCP_GUIDE
    assert "docker-compose.mcp.yml" in MCP_GUIDE and "8091" not in MCP_GUIDE
