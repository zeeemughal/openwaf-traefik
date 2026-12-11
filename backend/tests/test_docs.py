# SPDX-License-Identifier: Apache-2.0
"""Docs stay in sync with the code: README lists every CLI command, the example config loads, every config option
and environment variable is documented."""

import ipaddress
import re
import shlex
from pathlib import Path

import yaml

from openwaf import cli, config, settings

ROOT = Path(__file__).resolve().parents[2]
README = (ROOT / "README.md").read_text()
CONFIG_DOC = (ROOT / "docs" / "configuration.md").read_text()


def test_readme_lists_every_cli_command():
    missing = [c for c in cli.subcommands() if f"openwaf {c}" not in README]
    assert not missing, f"README is missing: {missing}"


def test_readme_logs_flags_match_the_cli():
    for flag in ("--tail", "--site", "--ip", "--rule", "--action", "--hours", "--limit"):
        assert flag in README, flag
    assert "attacks|blocked|monitored|counted|logged|all" in README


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
    ):
        keys |= set(_keys(item))
    # set by OpenWAF, not by users (rate_limits[].collection); its row in docs/configuration.md comes with the docs
    # rework (#14) - remove it from here once that is merged
    internal = {"rate_limits.collection", "collection"}
    missing = sorted(k for k in keys if f"`{k.split('.')[-1]}`" not in CONFIG_DOC and k not in internal)
    assert not missing, f"docs/configuration.md is missing: {missing}"


def test_every_env_var_is_documented():
    source = Path(settings.__file__).read_text()
    names = set(re.findall(r"OPENWAF_[A-Z_]+", source))
    missing = sorted(n for n in names if n not in CONFIG_DOC)
    assert not missing, f"docs/configuration.md is missing: {missing}"


# ------------------------------------------------------------------ Dokploy guide, Traefik snippet, MCP examples
DOKPLOY = (ROOT / "docs" / "dokploy.md").read_text()
LOCAL_PLUGIN_DIR = "/plugins-local/src/github.com/zeeemughal/openwaf-traefik/plugin"


def test_dokploy_guide_is_linked_and_complete():
    assert "(docs/dokploy.md)" in README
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
        "version: v0.2.0",
        "OPENWAF_KEY_DIR=/etc/dokploy/traefik/dynamic/openwaf",
        "/etc/dokploy/traefik/dynamic/openwaf/engine-key",
        "openwaf key --rotate",
    ):
        assert needed in DOKPLOY, needed
    # the risk is prominent (a warning box before the first step) and the recovery is documented
    warning = DOKPLOY.index("> [!WARNING]")
    assert warning < DOKPLOY.index("## 1.") and "404" in DOKPLOY[warning : DOKPLOY.index("## 1.")]
    assert "## Recovery: all sites 404" in DOKPLOY


def test_dokploy_guide_protects_both_entrypoints():
    yaml_blocks = [yaml.safe_load(b) for b in re.findall(r"```yaml\n(.*?)```", DOKPLOY, re.S)]
    entrypoints = next(b["entryPoints"] for b in yaml_blocks if "entryPoints" in b)
    for name in ("web", "websecure"):
        assert entrypoints[name]["http"]["middlewares"] == ["openwaf@file"]


def test_dokploy_exclusion_example_is_a_valid_command():
    command = next(line for line in DOKPLOY.splitlines() if line.strip().startswith("openwaf exclusion add"))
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
        "plugins": {"openwaf": {"moduleName": "github.com/zeeemughal/traefik-openwaf", "version": "v0.2.0"}}
    }


def test_docs_use_documentation_addresses_only():
    """Dokploy's 10.0.1.0/24 is the one example subnet; 172.16.0.0/12 is the compose default."""
    allowed = [
        ipaddress.ip_network(n)
        for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.1.0/24", "172.16.0.0/12")
    ]
    for text in (DOKPLOY, README, CONFIG_DOC, (ROOT / "deploy" / "traefik-static.yml").read_text()):
        for found in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", text):
            address = ipaddress.ip_address(found)
            assert address.is_loopback or address.is_unspecified or any(address in n for n in allowed), found


def test_readme_mcp_example_uses_the_sdk_2_names():
    example = re.search(r"```python\n(.*?)```", README, re.S).group(1)
    compile(example, "README.md", "exec")
    assert "read_only_hint" in example and "is_error" in example and "structured_content" in example
    assert "readOnlyHint" not in example and "isError" not in example


def test_every_plugin_option_is_documented():
    """Every json option of the plugin's Config is in docs/configuration.md (plugin options table)."""
    source = (ROOT / "plugin" / "openwaf.go").read_text()
    struct = source[source.index("type Config struct") : source.index("}", source.index("type Config struct"))]
    options = re.findall(r'json:"([A-Za-z]+),omitempty"', struct)
    assert "settingsOnly" in options and "excludeRules" in options
    missing = [o for o in options if f"| `{o}` |" not in CONFIG_DOC]
    assert not missing, f"docs/configuration.md is missing plugin options: {missing}"
