# SPDX-License-Identifier: Apache-2.0
"""The UI e2e stack (tests/e2e/docker-compose.ui.yml) re-creates the isolation of deploy/docker-compose.yml: the two
must not drift apart (review of #11, nit), or the e2e would test a setup nobody deploys."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
HARDENING = ("read_only", "tmpfs", "cap_drop", "security_opt", "mem_limit", "pids_limit")


def compose(path: str) -> dict:
    return yaml.safe_load((ROOT / path).read_text())


def test_ui_container_hardening_is_the_same_in_deploy_and_e2e():
    deploy = compose("deploy/docker-compose.yml")["services"]["openwaf-ui"]
    e2e = compose("tests/e2e/docker-compose.ui.yml")["services"]["ui"]
    for key in HARDENING:
        assert key in deploy and deploy[key] == e2e.get(key), key
    assert deploy["read_only"] is True and deploy["cap_drop"] == ["ALL"]
    assert all(port.startswith("127.0.0.1:") for port in deploy["ports"] + e2e["ports"])
    assert len(deploy["networks"]) == len(e2e["networks"]) == 1  # the UI network only


def test_the_api_listens_on_the_ui_network_alias_in_both():
    deploy = compose("deploy/docker-compose.yml")
    backend = deploy["services"]["openwaf-backend"]
    assert "openwaf-api" in backend["networks"]["openwaf-ui"]["aliases"]
    assert not (deploy["networks"]["openwaf-ui"] or {}).get("name")  # project-scoped: two stacks never share it
    e2e = compose("tests/e2e/docker-compose.ui.yml")["services"]["backend"]
    assert "OPENWAF_LISTEN_HOST=openwaf-api" in e2e["environment"]
    assert "openwaf-api" in e2e["networks"]["ui"]["aliases"]
