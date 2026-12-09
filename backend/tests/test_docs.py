# SPDX-License-Identifier: Apache-2.0
"""Docs stay in sync with the code: README lists every CLI command, the example config loads, every config option
and environment variable is documented."""

import re
from pathlib import Path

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
    assert "attacks|blocked|monitored|logged|all" in README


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
    for item in (config.SiteConfig, config.AccessRule, config.UrlAllow, config.Exclusion, config.CountrySite):
        keys |= set(_keys(item))
    missing = sorted(k for k in keys if f"`{k.split('.')[-1]}`" not in CONFIG_DOC)
    assert not missing, f"docs/configuration.md is missing: {missing}"


def test_every_env_var_is_documented():
    source = Path(settings.__file__).read_text()
    names = set(re.findall(r"OPENWAF_[A-Z_]+", source))
    missing = sorted(n for n in names if n not in CONFIG_DOC)
    assert not missing, f"docs/configuration.md is missing: {missing}"
