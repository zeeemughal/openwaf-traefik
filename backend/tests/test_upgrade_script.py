# SPDX-License-Identifier: Apache-2.0
"""deploy/upgrade.sh with a fake `docker` and a real git checkout (no Docker needed): the order of the steps, the
refusals before anything changes (dirty tree, not a tag, downgrade, compose command that does not match the running
containers, invalid openwaf.yml), --dry-run, --force, --build, OPENWAF_COMPOSE and the backup."""

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "deploy" / "upgrade.sh"

# fake docker: answers from FAKE_* variables, every call is appended to $FAKE_DIR/calls
FAKE_DOCKER = r"""#!/bin/sh
echo "$*" >> "$FAKE_DIR/calls"
case "$1" in
  compose)
    shift
    while [ "${1:-}" = "--profile" ] || [ "${1:-}" = "-f" ]; do shift 2; done
    case "$1 ${2:-}" in
      "config --services") printf '%s\n' $FAKE_SERVICES; exit 0 ;;
      "config --hash") echo "$3 ${FAKE_WANT_HASH:-hash}-$3"; exit 0 ;;
      "config ") printf 'name: deploy\nservices:\n  openwaf-engine:\n    image: engine\n'
                 [ -z "${FAKE_BUILD:-}" ] || printf '    build:\n      context: ../backend\n'
                 exit 0 ;;
      "up -d") [ -z "${FAKE_UP_FAIL:-}" ] || exit 1; exit 0 ;;
    esac
    exit 0 ;;
  ps)
    case "$*" in
      *service=*) svc=${*##*service=}; echo "id-$svc" ;;
      *) printf '%s\n' $FAKE_RUNNING ;;
    esac ;;
  inspect)
    if [ "$2" = "-f" ]; then echo "hash-${4#id-}"; else [ -n "${FAKE_BACKEND-1}" ] || exit 1; fi ;;
  exec)
    case "$*" in
      *update-check*) printf '{\n  "checked": true,\n  "update": {\n    "latest": "%s",\n    "ok": true\n  }\n}\n' \
                        "$FAKE_LATEST" ;;
      *python3*) echo snapshot > "$FAKE_DATA/.upgrade-events.db" ;;
    esac ;;
  run) [ -z "${FAKE_INVALID:-}" ] || { echo "invalid config" >&2; exit 1; } ;;
esac
exit 0
"""

ALL = "openwaf-engine openwaf-allow openwaf-backend"
GIT_ENV = {
    "GIT_AUTHOR_NAME": "t",
    "GIT_AUTHOR_EMAIL": "t@example.com",
    "GIT_COMMITTER_NAME": "t",
    "GIT_COMMITTER_EMAIL": "t@example.com",
}

pytestmark = pytest.mark.skipif(shutil.which("git") is None or shutil.which("sh") is None, reason="needs git and sh")


def git(cwd, *args):
    env = {**os.environ, **GIT_ENV, "HOME": str(cwd)}
    return subprocess.run(["git", *args], cwd=cwd, env=env, check=True, capture_output=True, text=True).stdout


def release(repo, version, engine="", plugin="", allow=""):
    (repo / "deploy" / "docker-compose.yml").write_text(
        f"services:\n  openwaf-backend:\n    image: ghcr.io/zeeemughal/openwaf-backend:{version}   # this release\n"
    )
    if engine:
        (repo / "engine" / "waf-vhosts.conf").write_text(engine)
    if plugin:
        (repo / "plugin" / "plugin.go").write_text(plugin)
    if allow:
        (repo / "engine" / "allow-nginx.conf").write_text(allow)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", f"Release {version}")
    git(repo, "tag", f"v{version}")


@pytest.fixture
def setup(tmp_path):
    upstream = tmp_path / "upstream"
    for sub in ("deploy", "backend", "engine", "plugin"):
        (upstream / sub).mkdir(parents=True)
    git(upstream, "init", "-q", "-b", "main")
    shutil.copy(SCRIPT, upstream / "deploy" / "upgrade.sh")
    (upstream / "backend" / "pyproject.toml").write_text("[project]\n")
    (upstream / ".gitignore").write_text("deploy/.env\ndeploy/data/\n")
    release(upstream, "0.1.6", engine="old", plugin="old")
    release(upstream, "0.1.7", engine="new")
    install = tmp_path / "install"
    git(tmp_path, "clone", "-q", str(upstream), str(install))
    git(install, "checkout", "-q", "v0.1.6")
    data = install / "deploy" / "data" / "backend"
    (data / "lists").mkdir(parents=True)
    (data / "openwaf.yml").write_text("mode: block\n")
    (data / "events.db").write_text("live")
    (data / "api-token").write_text("secret")
    (data / "lists" / "tor.txt").write_text("192.0.2.1\n")
    (install / "deploy" / ".env").write_text("COMPOSE_PROFILES=backend\n")
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "docker").write_text(FAKE_DOCKER)
    (fake / "docker").chmod(0o755)
    return {"upstream": upstream, "install": install, "data": data, "fake": fake, "tmp": tmp_path}


@pytest.fixture
def run(setup):
    def _run(*args, **env):
        calls = setup["tmp"] / "calls"
        calls.unlink(missing_ok=True)
        environ = {
            "PATH": f"{setup['fake']}:/usr/bin:/bin",
            "HOME": str(setup["tmp"]),
            "FAKE_DIR": str(setup["tmp"]),
            "FAKE_DATA": str(setup["data"]),
            "FAKE_SERVICES": ALL,
            "FAKE_RUNNING": ALL,
            "FAKE_LATEST": "0.1.7",
            **GIT_ENV,
            **env,
        }
        result = subprocess.run(
            ["sh", "./upgrade.sh", *args],
            cwd=setup["install"] / "deploy",
            env=environ,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        result.calls = calls.read_text().splitlines() if calls.exists() else []
        has_git = (setup["install"] / ".git").exists()
        result.head = git(setup["install"], "describe", "--tags", "--always").strip() if has_git else ""
        return result

    return _run


def changes(calls):
    """The calls that change something (not reads / checks)."""
    return [c for c in calls if c.startswith(("compose pull", "compose up", "exec openwaf-backend openwaf apply"))]


def backups(setup):
    folder = setup["install"] / "deploy" / "data" / "upgrade-backups"
    return sorted(folder.iterdir()) if folder.exists() else []


def test_upgrade_runs_the_documented_steps_in_order(run, setup):
    result = run("v0.1.7")
    assert result.returncode == 0, result.stderr
    assert result.head == "v0.1.7"
    calls = result.calls
    validate = next(i for i, c in enumerate(calls) if c.startswith("run ") and c.endswith(" validate"))
    assert f"-v {setup['install'] / 'deploy' / 'data' / 'backend'}:/data:ro" in calls[validate]
    assert "--network none" in calls[validate] and "ghcr.io/zeeemughal/openwaf-backend:0.1.7" in calls[validate]
    assert calls.index("pull --quiet ghcr.io/zeeemughal/openwaf-backend:0.1.7") < validate
    steps = [
        "compose pull --quiet",
        "compose up -d",
        "compose up -d --force-recreate openwaf-engine",  # engine/ changed and `up -d` kept the engine container
        "exec openwaf-backend openwaf apply",
        "exec openwaf-backend openwaf status",
    ]
    positions = [calls.index(step) for step in steps]
    assert positions == sorted(positions) and positions[0] > validate
    assert "release notes: https://github.com/zeeemughal/openwaf-traefik/releases/tag/v0.1.7" in result.stdout
    assert "Traefik plugin changed" not in result.stdout
    assert "compose up -d --force-recreate openwaf-allow" not in calls  # its file did not change


def test_backup_is_complete_private_and_uses_a_consistent_events_db(run, setup):
    assert run("v0.1.7").returncode == 0
    [backup] = backups(setup)
    assert "-v0.1.6." in backup.name
    assert stat.S_IMODE(backup.stat().st_mode) == 0o700
    assert (backup / ".env").read_text() == "COMPOSE_PROFILES=backend\n"
    assert (backup / "backend" / "openwaf.yml").read_text() == "mode: block\n"
    assert (backup / "backend" / "api-token").read_text() == "secret"
    assert (backup / "backend" / "lists" / "tor.txt").exists()
    assert (backup / "backend" / "events.db").read_text() == "snapshot\n"  # the backend's copy, not the live file
    assert not (setup["data"] / ".upgrade-events.db").exists()


def test_default_target_is_the_latest_release_from_the_backend(run):
    result = run()
    assert result.returncode == 0, result.stderr
    assert result.head == "v0.1.7"
    assert "exec openwaf-backend openwaf update-check --json" in result.calls


def test_no_default_without_a_newer_release(run):
    for env in ({"FAKE_LATEST": "0.1.6"}, {"FAKE_LATEST": ""}, {"FAKE_BACKEND": ""}):
        result = run(**env)
        assert result.returncode == 1 and "name the version" in result.stderr
        assert result.head == "v0.1.6" and not changes(result.calls)


def test_a_new_tag_is_fetched(run, setup):
    release(setup["upstream"], "0.1.8", plugin="new")
    result = run("v0.1.8")
    assert result.returncode == 0, result.stderr
    assert result.head == "v0.1.8"
    assert "the Traefik plugin changed" in result.stdout


def test_dry_run_changes_nothing(run, setup):
    result = run("--dry-run", "v0.1.7")
    assert result.returncode == 0, result.stderr
    assert result.head == "v0.1.6"
    assert not changes(result.calls) and not backups(setup)
    assert any(c.endswith(" validate") for c in result.calls)  # the checks still run
    for line in ("+ git checkout --quiet refs/tags/v0.1.7", "+ docker compose up -d", "+ docker exec openwaf-backend"):
        assert line in result.stdout
    assert "dry run: nothing was changed" in result.stdout


@pytest.mark.parametrize("target", ["main", "0.1.7", "v0.1", "v0.1.7-rc1", "v01.1.7", "v0.1.7;id", "v9.9.9"])
def test_refuses_what_is_not_a_release_tag(run, target):
    result = run(target)
    assert result.returncode == 1
    assert "not a release tag" in result.stderr or "no tag" in result.stderr
    assert result.head == "v0.1.6" and not changes(result.calls)


def test_refuses_a_dirty_tracked_tree(run, setup):
    (setup["install"] / "deploy" / "docker-compose.yml").write_text("changed\n")
    result = run("v0.1.7")
    assert result.returncode == 1 and "local changes" in result.stderr
    assert not changes(result.calls)


def test_refuses_a_local_commit_the_release_does_not_have(run, setup):
    (setup["install"] / "deploy" / "docker-compose.yml").write_text("edited\n")
    git(setup["install"], "commit", "-qam", "local edit")
    result = run("v0.1.7")
    assert result.returncode == 1 and "leave them behind" in result.stderr
    assert not changes(result.calls)


def test_a_branch_named_like_the_tag_is_never_used(run, setup):
    git(setup["upstream"], "checkout", "-q", "-b", "v0.1.9", "v0.1.6")
    release(setup["upstream"], "0.1.9")
    git(setup["upstream"], "tag", "-d", "v0.1.9")  # only a branch v0.1.9 remains upstream
    git(setup["install"], "fetch", "-q", "origin", "v0.1.9:v0.1.9")
    result = run("v0.1.9")
    assert result.returncode == 1 and "no tag v0.1.9" in result.stderr


def test_allow_is_recreated_when_its_file_changed(run, setup):
    release(setup["upstream"], "0.1.8", allow="server_tokens off;")
    result = run("v0.1.8")
    assert result.returncode == 0, result.stderr
    assert "compose up -d --force-recreate openwaf-allow" in result.calls


def test_untracked_files_are_fine(run, setup):
    (setup["install"] / "deploy" / "docker-compose.override.yml").write_text("services: {}\n")
    assert run("v0.1.7").returncode == 0


def test_same_version_does_nothing_and_a_downgrade_needs_force(run, setup):
    git(setup["install"], "checkout", "-q", "v0.1.7")
    same = run("v0.1.7")
    assert same.returncode == 0 and "already on 0.1.7" in same.stdout and not changes(same.calls)
    down = run("v0.1.6")
    assert down.returncode == 1 and "older" in down.stderr and down.head == "v0.1.7"
    forced = run("--force", "v0.1.6")
    assert forced.returncode == 0, forced.stderr
    assert forced.head == "v0.1.6"


def test_refuses_a_compose_command_without_a_running_service(run):
    result = run("v0.1.7", FAKE_RUNNING=ALL + " openwaf-ui")  # the ui profile is left out
    assert result.returncode == 1 and "openwaf-ui is running" in result.stderr
    assert result.head == "v0.1.6" and not changes(result.calls)


def test_refuses_a_compose_command_with_other_settings(run):
    result = run("v0.1.7", FAKE_WANT_HASH="other")  # e.g. docker-compose.override.yml left out
    assert result.returncode == 1 and "other settings" in result.stderr
    assert "--skip-compose-check" in result.stderr and "override file" in result.stderr  # the flag and its risk
    assert result.head == "v0.1.6" and not changes(result.calls)


def test_force_does_not_skip_the_compose_check_but_skip_compose_check_does(run):
    forced = run("--force", "v0.1.7", FAKE_WANT_HASH="other")
    assert forced.returncode == 1 and "other settings" in forced.stderr and forced.head == "v0.1.6"
    skipped = run("--skip-compose-check", "v0.1.7", FAKE_WANT_HASH="other", FAKE_RUNNING="")
    assert skipped.returncode == 0, skipped.stderr
    assert skipped.head == "v0.1.7"
    assert not any(c.startswith("compose config --hash") for c in skipped.calls)


def test_skip_compose_check_does_not_allow_a_downgrade(run, setup):
    git(setup["install"], "checkout", "-q", "v0.1.7")
    result = run("--skip-compose-check", "v0.1.6")
    assert result.returncode == 1 and "older" in result.stderr and result.head == "v0.1.7"


def test_keeps_the_newest_two_backups_after_a_successful_upgrade(run, setup):
    folder = setup["install"] / "deploy" / "data" / "upgrade-backups"
    for name in ("20260101-000000-v0.1.4", "20260102-000000-v0.1.5", "20260103-000000-v0.1.5"):
        (folder / name).mkdir(parents=True)
    failed = run("v0.1.7", FAKE_UP_FAIL="1")  # a failed upgrade removes nothing
    assert failed.returncode == 1 and len(backups(setup)) == 4
    git(setup["install"], "checkout", "-q", "v0.1.6")
    assert run("v0.1.7").returncode == 0
    names = [b.name for b in backups(setup)]
    assert len(names) == 2 and all("-v0.1.6." in n for n in names)  # the failed run's and this one


def test_openwaf_compose_is_used_for_every_compose_command(run):
    result = run("v0.1.7", OPENWAF_COMPOSE="docker compose --profile backend --profile ui")
    assert result.returncode == 0, result.stderr
    compose = [c for c in result.calls if c.startswith("compose")]
    assert compose and all(c.startswith("compose --profile backend --profile ui ") for c in compose)


def test_build_from_source_needs_build(run):
    refused = run("v0.1.7", FAKE_BUILD="1")
    assert refused.returncode == 1 and "--build" in refused.stderr and refused.head == "v0.1.6"
    built = run("--build", "v0.1.7", FAKE_BUILD="1")
    assert built.returncode == 0, built.stderr
    assert "compose up -d --build" in built.calls and "compose pull --quiet" not in built.calls


def test_invalid_config_for_the_new_release_stops_before_any_change(run, setup):
    result = run("v0.1.7", FAKE_INVALID="1")
    assert result.returncode == 1 and "does not accept openwaf.yml" in result.stderr
    assert result.head == "v0.1.6" and not changes(result.calls) and not backups(setup)


def test_a_failure_after_the_checkout_says_how_to_go_back(run):
    result = run("v0.1.7", FAKE_UP_FAIL="1")
    assert result.returncode == 1
    assert "FAILED after the checkout" in result.stderr and "Backup:" in result.stderr


def test_not_a_git_checkout(run, setup):
    shutil.rmtree(setup["install"] / ".git")
    result = run("v0.1.7")
    assert result.returncode == 1 and "not a git checkout" in result.stderr
    assert not result.calls
