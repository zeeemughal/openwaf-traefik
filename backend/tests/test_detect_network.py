# SPDX-License-Identifier: Apache-2.0
"""deploy/detect-network.sh with a fake `docker` (no Docker needed): which network, which subnets, .env updates."""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "deploy" / "detect-network.sh"
# fake docker: `docker network inspect NAME [--format ...]` prints the subnets of a few known networks
FAKE_DOCKER = """#!/bin/sh
# `docker ps ...`: the working_dir label of an existing engine container (FAKE_ENGINE_DIR), or none
if [ "$1" = ps ]; then [ -n "${FAKE_ENGINE_DIR:-}" ] && echo "$FAKE_ENGINE_DIR"; exit 0; fi
[ "$1 $2" = "network inspect" ] || { echo "unexpected: $*" >&2; exit 64; }
echo "$3" >> "$(dirname "$0")/calls"
case "$3" in
  dokploy-network) echo "10.0.1.0/24 " ;;
  dual) echo "10.0.1.0/24 2001:db8:1::/64 " ;;
  traefik) echo "192.0.2.0/24 " ;;
  nosubnet) echo "" ;;
  weird) echo "10.0.1.0/24 <no value> " ;;
  *) echo "Error response from daemon: network $3 not found" >&2; exit 1 ;;
esac
"""

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


@pytest.fixture
def run(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    docker = bin_dir / "docker"
    docker.write_text(FAKE_DOCKER)
    docker.chmod(0o755)
    env_file = tmp_path / ".env"

    def _run(*args, networks_exist=True, **env):
        if not networks_exist:  # docker without dokploy-network: only `traefik` exists
            docker.write_text(FAKE_DOCKER.replace("dokploy-network)", "no-such-network)"))
        environ = {"PATH": f"{bin_dir}:/usr/bin:/bin", "ENV_FILE": str(env_file), **env}
        result = subprocess.run(
            ["bash", str(SCRIPT), *args], env=environ, capture_output=True, text=True, timeout=30, check=False
        )
        return result, env_file.read_text() if env_file.exists() else None

    return _run


def test_writes_network_and_subnet(run):
    result, env = run("dokploy-network")
    assert result.returncode == 0, result.stderr
    assert env == 'TRAEFIK_NETWORK=dokploy-network\nREMOTEIP_INT_PROXY="10.0.1.0/24"\n'
    assert "10.0.1.0/24" in result.stdout


def test_dual_stack_networks_give_all_subnets(run):
    _result, env = run("dual")
    assert 'REMOTEIP_INT_PROXY="10.0.1.0/24 2001:db8:1::/64"' in env


def test_updates_in_place_and_keeps_other_lines(run, tmp_path):
    (tmp_path / ".env").write_text(
        "# my settings\nOPENWAF_TRAEFIK_API=http://traefik:8080\nREMOTEIP_INT_PROXY=172.16.0.0/12\nTRAEFIK_NETWORK=x\n"
    )
    result, env = run("dokploy-network")
    assert result.returncode == 0
    assert env == (
        '# my settings\nOPENWAF_TRAEFIK_API=http://traefik:8080\nREMOTEIP_INT_PROXY="10.0.1.0/24"\n'
        "TRAEFIK_NETWORK=dokploy-network\n"
    )
    _result, again = run("dokploy-network")
    assert again == env  # idempotent


def test_network_from_environment_then_env_file(run, tmp_path):
    _result, env = run(TRAEFIK_NETWORK="dual")
    assert "TRAEFIK_NETWORK=dual\n" in env and "2001:db8:1::/64" in env
    (tmp_path / ".env").write_text('TRAEFIK_NETWORK="traefik"\n')
    _result, env = run()
    assert 'TRAEFIK_NETWORK=traefik\nREMOTEIP_INT_PROXY="192.0.2.0/24"\n' == env


def test_default_prefers_dokploy_network(run, tmp_path):
    _result, env = run()
    assert "TRAEFIK_NETWORK=dokploy-network" in env
    (tmp_path / ".env").unlink()
    _result, env = run(networks_exist=False)
    assert "TRAEFIK_NETWORK=traefik" in env


@pytest.mark.parametrize(("network", "code", "text"), [("missing", 1, "not found"), ("nosubnet", 1, "no IPAM")])
def test_errors_leave_the_file_alone(run, tmp_path, network, code, text):
    (tmp_path / ".env").write_text("KEEP=1\n")
    result, env = run(network)
    assert result.returncode == code and text in result.stderr
    assert env == "KEEP=1\n"
    assert not [p for p in os.listdir(tmp_path) if ".tmp." in p]


def test_rejects_bad_network_names_and_values(run):
    result, env = run("x;rm -rf /")
    assert result.returncode == 2 and env is None
    result, env = run("weird")
    assert result.returncode == 0 and 'REMOTEIP_INT_PROXY="10.0.1.0/24"' in env and "ignoring" in result.stderr


def test_compose_takes_the_range_from_env():
    compose = (ROOT / "deploy" / "docker-compose.yml").read_text()
    assert "REMOTEIP_INT_PROXY=${REMOTEIP_INT_PROXY:-172.16.0.0/12}" in compose
    assert "OPENWAF_REMOTEIP_INT_PROXY=${REMOTEIP_INT_PROXY:-" in compose  # the backend's status check
    assert "name: ${TRAEFIK_NETWORK:-traefik}" in compose


NEXT_HINT = "next: docker compose up -d"


def test_recreate_hint_only_when_this_projects_engine_exists(run, tmp_path):
    result, _env = run("traefik")
    assert NEXT_HINT not in result.stdout  # nothing started yet (step 2 of the quick start)
    other = tmp_path / "other-checkout"
    other.mkdir()
    result, _env = run("traefik", FAKE_ENGINE_DIR=str(other))
    assert NEXT_HINT not in result.stdout  # another install's engine
    result, _env = run("traefik", FAKE_ENGINE_DIR=str(SCRIPT.parent))
    assert NEXT_HINT in result.stdout


def test_recreate_hint_follows_symlinks(run, tmp_path):
    """compose records the path it was run from: /tmp/x and /private/tmp/x (macOS) are the same directory."""
    link = tmp_path / "deploy-link"
    link.symlink_to(SCRIPT.parent, target_is_directory=True)
    result, _env = run("traefik", FAKE_ENGINE_DIR=str(link))
    assert NEXT_HINT in result.stdout
