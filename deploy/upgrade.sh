#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Upgrade OpenWAF for Traefik to a release: the steps of docs/operations/upgrade.md, run by you on the host, from the
# git checkout. The backend has no Docker access and never runs this; the web UI only shows the command.
#
# Usage: cd <checkout>/deploy && sudo ./upgrade.sh [--dry-run] [--force] [--skip-compose-check] [--build] [vX.Y.Z]
#   vX.Y.Z     the release tag (default: the latest release the backend's update check found)
#   --dry-run  run the checks and print the commands that would change something, change nothing (`git fetch --tags`
#              and the validation, which pulls the new backend image, still run)
#   --force    also the same or an older version (read the roll-back notes in docs/operations/upgrade.md first)
#   --skip-compose-check  do not check that the compose command matches the running containers. Risky: with a
#              profile or override file left out, `up -d` stops or re-creates containers with other settings
#   --build    you build the images from source (docker-compose.build.yml in COMPOSE_FILE / OPENWAF_COMPOSE):
#              `up -d --build` instead of `pull`
# Compose: `docker compose` in deploy/, which reads COMPOSE_FILE and COMPOSE_PROFILES from deploy/.env, or your own
# command in OPENWAF_COMPOSE, e.g. OPENWAF_COMPOSE="docker compose --profile backend --profile ui" (split on spaces:
# no paths with spaces in it).
#
# Nothing changes until every check passed: tracked files unchanged, the target is a vX.Y.Z tag and newer, the compose
# command describes the running containers exactly (no profile or override file left out), and openwaf.yml is valid
# for the new backend image. Then a backup of .env and data/backend (events.db as a consistent copy), git checkout of
# the tag, pull (or build), up -d, the engine (and openwaf-allow) re-created if their files changed, `openwaf apply`,
# `openwaf status`. The checkout must be writable by admins only: sudo runs its files as root.
# The git commands run as the owner of the checkout (with sudo: not as root). Run from a copy (the first upgrade to a
# release with this script): the checkout is the current directory's parent when this file is not in deploy/.
# Requirements: sh, git, docker (with the compose plugin), awk, sed, grep; sudo when the checkout is not root's.
set -eu

main() {
  dry_run=0 force=0 skip_compose=0 build=0 target=""
  for arg in "$@"; do
    case "$arg" in
      --dry-run) dry_run=1 ;;
      --force) force=1 ;;
      --skip-compose-check) skip_compose=1 ;;
      --build) build=1 ;;
      -h | --help) awk 'NR > 2 && /^set -eu/ { exit } NR > 2' "$0"; return 0 ;;
      -*) die "unknown option $arg (see --help)" ;;
      *) [ -z "$target" ] || die "one version only"; target=$arg ;;
    esac
  done

  deploy=$(cd "$(dirname "$0")" && pwd)
  if [ ! -f "$deploy/docker-compose.yml" ] || [ ! -f "$deploy/../backend/pyproject.toml" ]; then deploy=$(pwd); fi
  [ -f "$deploy/docker-compose.yml" ] || die "run it in <checkout>/deploy"
  root=$(cd "$deploy/.." && pwd)
  [ -e "$root/.git" ] || die "$root is not a git checkout (an install from the release bundle?): upgrade by hand, \
see docs/operations/upgrade.md"
  cd "$deploy"
  git_uid=$(stat -c %u "$root/.git" 2>/dev/null || stat -f %u "$root/.git")
  compose=${OPENWAF_COMPOSE:-docker compose}
  if [ "$git_uid" != 0 ]; then git_hint="sudo -u '#$git_uid' git -C $root"; else git_hint="git -C $root"; fi

  # ------------------------------------------------------------------ checks (nothing changes)
  dirty=$(g status --porcelain --untracked-files=no) || die "git status failed in $root"
  [ -z "$dirty" ] || die "tracked files in $root have local changes (git status): move them to \
docker-compose.override.yml or .env (git does not track those), then undo them in the tracked files - a change \
committed or stashed in the checkout is left behind by the checkout of the release"
  old_rev=$(g rev-parse HEAD)
  current=$(backend_version "$(cat docker-compose.yml)")
  is_version "$current" || die "cannot read the release of this checkout from deploy/docker-compose.yml"

  say "git fetch --tags"
  g fetch --tags --quiet
  if [ -z "$target" ]; then
    target=$(latest_release)
    [ -n "$target" ] || die "no newer release known (the backend is not running, its update check is off or found \
nothing): name the version, e.g. ./upgrade.sh v$current"
    target=v$target
  fi
  if ! is_version "${target#v}" || [ "${target#v}" = "$target" ]; then
    die "not a release tag: $target (expected vX.Y.Z)"
  fi
  tag=refs/tags/$target # never a branch with the same name
  g rev-parse -q --verify "$tag^{commit}" >/dev/null || die "no tag $target (git fetch --tags found none)"
  version=$(backend_version "$(g show "$tag:deploy/docker-compose.yml")")
  [ "$version" = "${target#v}" ] || die "deploy/docker-compose.yml of $target does not use the backend ${target#v}"
  case $(compare "$version" "$current") in
    0) [ "$force" = 1 ] || { echo "already on $current: nothing to do. If the containers still run an older release \
(an earlier upgrade stopped half-way), --force runs the steps again"; return 0; } ;;
    -1) [ "$force" = 1 ] || die "$target is older than $current: a downgrade needs --force and the roll-back notes \
in docs/operations/upgrade.md" ;;
  esac
  if [ "$force" = 0 ] && ! g merge-base --is-ancestor "$old_rev" "$tag"; then
    die "the checkout has commits that $target does not have (a local commit?): the checkout would leave them behind. \
Move your changes to docker-compose.override.yml or .env; --force upgrades anyway"
  fi
  say "upgrade $current -> $version"

  project=$(dc config 2>/dev/null | sed -n 's/^name: *//p' | head -n 1)
  [ -n "$project" ] || die "\`$compose config\` failed: check deploy/.env and OPENWAF_COMPOSE"
  services=$(dc config --services)
  running=$(docker ps --filter "label=com.docker.compose.project=$project" \
    --format '{{.Label "com.docker.compose.service"}}' | sort -u)
  if [ "$skip_compose" = 0 ]; then
    [ -n "$running" ] || die "no running container of compose project $project: is the compose command right? \
(COMPOSE_FILE / COMPOSE_PROFILES in .env, or OPENWAF_COMPOSE). $SKIP_RISK"
    check_compose
  fi
  if [ "$build" = 0 ] && dc config | grep -Eq '^    build:'; then
    die "your compose files build images from source: add --build"
  fi

  if [ -f data/backend/openwaf.yml ]; then # a check, so also in a dry run
    image=ghcr.io/zeeemughal/openwaf-backend:$version
    say "validate openwaf.yml with $image"
    docker pull --quiet "$image" >/dev/null || die "could not pull $image"
    docker run --rm --network none -v "$deploy/data/backend:/data:ro" --entrypoint openwaf "$image" validate ||
      die "$version does not accept openwaf.yml (above): fix it first, see the notes for $version in \
docs/operations/upgrade.md"
  fi
  backup

  # ------------------------------------------------------------------ changes
  engine_before=$(container_id openwaf-engine)
  allow_before=$(container_id openwaf-allow)
  say "git checkout $target"
  run g checkout --quiet "$tag^{commit}"
  changed=1
  if [ "$build" = 1 ]; then
    run dc up -d --build
  else
    run dc pull --quiet
    run dc up -d
  fi
  # their files from the checkout are mounted one by one: only a re-created container sees the new ones
  recreate_if_kept openwaf-engine "$engine_before" engine/ ':!engine/allow-nginx.conf'
  recreate_if_kept openwaf-allow "$allow_before" engine/allow-nginx.conf
  if printf '%s\n' "$services" | grep -qx openwaf-backend; then
    if ! run docker exec openwaf-backend openwaf apply; then
      changed=0
      die "the new release runs, but \`openwaf apply\` failed (above). Run it again once the engine is up: docker \
exec openwaf-backend openwaf apply. If it keeps failing, go back: $git_hint checkout $old_rev, then $compose up -d. \
Backup: $backup_dir"
    fi
    run docker exec openwaf-backend openwaf status || true # it exits 1 when openwaf.yml is invalid: shown above
  fi
  changed=0

  echo
  if [ "$dry_run" = 1 ]; then
    say "dry run: nothing was changed"
  else
    say "done: $current -> $version"
  fi
  say "release notes: https://github.com/zeeemughal/openwaf-traefik/releases/tag/$target"
  if ! g diff --quiet "$old_rev" "$tag" -- plugin/; then
    say "the Traefik plugin changed in this release: update it in Traefik as the release notes and \
docs/operations/upgrade.md say (that restarts Traefik)"
  fi
  if [ "$dry_run" = 0 ]; then
    say "backup: $backup_dir"
    # not after a same-version or older-version run: the newest backup of the older release stays for a roll back
    [ "$(compare "$version" "$current")" != 1 ] || prune_backups
  fi
  return 0
}

SKIP_RISK="--skip-compose-check skips this check - only if you are sure: with a profile or override file left out, \
\`up -d\` stops or re-creates containers with other settings (sites can answer 502)"
KEEP_BACKUPS=2 # after a successful upgrade, the newest ones are kept

# only after a successful upgrade: keep the newest KEEP_BACKUPS of this script's backups (<date>-v<version>.<random>)
prune_backups() {
  dir=$deploy/data/upgrade-backups
  total=$(find "$dir" -mindepth 1 -maxdepth 1 -type d -name '[0-9]*-v*' | wc -l)
  [ "$total" -gt "$KEEP_BACKUPS" ] || return 0
  find "$dir" -mindepth 1 -maxdepth 1 -type d -name '[0-9]*-v*' | sort | head -n "$((total - KEEP_BACKUPS))" |
    while IFS= read -r old; do
      rm -rf "$old"
      say "removed an older backup: $old"
    done
}

die() {
  echo "upgrade.sh: $*" >&2
  exit 1
}

say() { echo "==> $*"; }

# a command that changes something: printed, and run unless --dry-run
run() {
  case "$1" in
    dc) shift; echo "+ $compose $*"; set -- dc "$@" ;;
    g) shift; echo "+ git $*"; set -- g "$@" ;;
    *) echo "+ $*" ;;
  esac
  [ "$dry_run" = 1 ] || "$@"
}

# the user's compose command (word-split on purpose: "docker compose -f a.yml --profile ui")
dc() {
  # shellcheck disable=SC2086
  $compose "$@"
}

# git as the owner of the checkout: root running git in a user's checkout leaves root-owned files in .git (and git
# refuses it: "dubious ownership")
g() {
  if [ "$(id -u)" = 0 ] && [ "$git_uid" != 0 ]; then
    command -v sudo >/dev/null 2>&1 || die "the checkout belongs to uid $git_uid: install sudo or run as that user"
    sudo -H -u "#$git_uid" git -C "$root" "$@"
  else
    git -C "$root" "$@"
  fi
}

is_version() {
  case "$1" in *[!0-9.]* | "") return 1 ;; esac
  printf '%s\n' "$1" | grep -Eqx '(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})'
}

# the release a compose file belongs to: the tag of its backend image
backend_version() {
  printf '%s\n' "$1" | sed -n 's#^ *image: *ghcr.io/zeeemughal/openwaf-backend:\([0-9.]*\).*#\1#p' | head -n 1
}

# -1, 0 or 1: version $1 against $2
compare() {
  awk -v a="$1" -v b="$2" 'BEGIN { split(a, x, "."); split(b, y, ".");
    for (i = 1; i <= 3; i++) { if (x[i] + 0 < y[i] + 0) { print -1; exit } if (x[i] + 0 > y[i] + 0) { print 1; exit } }
    print 0 }'
}

# the backend's update check (asks GitHub now, or its last daily answer): X.Y.Z or nothing
latest_release() {
  docker inspect openwaf-backend >/dev/null 2>&1 || return 0
  out=$(docker exec openwaf-backend openwaf update-check --json 2>/dev/null ||
    docker exec openwaf-backend openwaf status --json 2>/dev/null || true) # an older backend has only status
  found=$(printf '%s\n' "$out" | sed -n 's/^ *"latest": *"\([0-9.]*\)",*$/\1/p' | head -n 1)
  if is_version "$found" && [ "$(compare "$found" "$current")" = 1 ]; then echo "$found"; fi
}

# SERVICE ID_BEFORE PATH...: re-create SERVICE when its files changed and `up -d` kept its container
recreate_if_kept() {
  service=$1 before=$2
  shift 2
  if [ -n "$before" ] && [ "$(container_id "$service")" = "$before" ] && ! g diff --quiet "$old_rev" "$tag" -- "$@"
  then
    say "the files of $service changed: re-create it"
    run dc up -d --force-recreate "$service"
  fi
}

container_id() {
  docker ps -q --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.service=$1"
}

# every running container must be one the compose command knows, with the same settings: a left-out profile or
# override file would make `up -d` stop or re-create containers with other settings (sites answer 502)
check_compose() {
  for service in $running; do
    printf '%s\n' "$services" | grep -qx "$service" || die "$service is running but \`$compose\` does not know it: \
add its profile (COMPOSE_PROFILES in .env) or file (COMPOSE_FILE), or set OPENWAF_COMPOSE. $SKIP_RISK"
    want=$(dc config --hash "$service" | awk '{ print $2 }')
    have=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.config-hash"}}' "$(container_id "$service")")
    [ "$want" = "$have" ] || die "$service runs with other settings than \`$compose\` describes (a compose file such \
as docker-compose.override.yml left out, a change to .env / the compose files not applied yet, or Docker Compose was \
updated since the last up). Use the command \
you started it with (OPENWAF_COMPOSE or COMPOSE_FILE / COMPOSE_PROFILES in .env). $SKIP_RISK"
  done
}

# .env and data/backend, readable by root only; events.db as a consistent copy made by the running backend
backup() {
  backup_dir="$deploy/data/upgrade-backups/$(date +%Y%m%d-%H%M%S)-v$current"
  if [ "$dry_run" = 1 ]; then
    say "backup to $backup_dir.XXXXXX"
    return 0
  fi
  (umask 077 && mkdir -p "${backup_dir%/*}")
  backup_dir=$(mktemp -d "$backup_dir.XXXXXX") # mode 700, never an earlier backup's folder
  say "backup to $backup_dir"
  [ ! -f .env ] || cp -p .env "$backup_dir/"
  [ -d data/backend ] || return 0
  mkdir "$backup_dir/backend"
  snapshot=""
  if [ -f data/backend/events.db ] && docker exec openwaf-backend python3 -c 'import sqlite3, sys
s = sqlite3.connect(sys.argv[1]); d = sqlite3.connect(sys.argv[2]); s.backup(d); d.close()' \
    /data/events.db /data/.upgrade-events.db 2>/dev/null; then
    snapshot=data/backend/.upgrade-events.db
  elif [ -f data/backend/events.db ]; then
    say "events.db: copied as it is (the backend is not running, or made no copy)"
  fi
  for item in data/backend/* data/backend/.[!.]*; do
    [ -e "$item" ] || continue
    case "${item##*/}" in
      .upgrade-events.db) continue ;;
      events.db | events.db-wal | events.db-shm) [ -z "$snapshot" ] || continue ;;
    esac
    cp -Rp "$item" "$backup_dir/backend/"
  done
  [ -z "$snapshot" ] || mv "$snapshot" "$backup_dir/backend/events.db"
}

# a failure after the checkout: say how to go back (nothing is rolled back by itself)
# shellcheck disable=SC2329 # run by the trap
on_exit() {
  code=$?
  if [ "$changed" = 1 ] && [ "$code" != 0 ]; then
    echo "upgrade.sh: FAILED after the checkout. Back to the previous release: $git_hint checkout $old_rev, then" \
      "$compose up -d and docker exec openwaf-backend openwaf apply. Backup: $backup_dir" >&2
  fi
}

changed=0
trap on_exit EXIT

main "$@"
exit $?
