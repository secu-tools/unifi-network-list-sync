#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Warns (does not block) if this checkout looks modified since deployment:
#   1. Local: do tracked files differ from HEAD (content only, not mode)?
#   2. Local: any untracked .sh files present?
#      Both skip config/ and docs/ - users are expected to keep real
#      config in one and edit/copy the examples in the other.
#   3. Network: does HEAD's exact commit hash exist on "origin"? Commits
#      are content-addressed, so a successful fetch by hash is the proof.
#      Fetches into a disposable scratch repo, not $root's own .git - a
#      fetch there would succeed without asking the remote for an object
#      $root already has, and can shallow a full clone as a side effect.
#
# Skipped if git or an "origin" remote is missing, $root is not a git
# checkout, or $root is not the repo's own top level. Set
# GIT_VERIFY_SKIP=1 to disable outright.
#
# Runs git with repo-selection env (GIT_DIR and friends) and
# config-injection env (GIT_CONFIG_*, GIT_EXTERNAL_DIFF) cleared, and
# remote transports pinned so a doctored ext:: origin URL never executes.
#
# Advisory only, no signature check - an attacker with write access could
# patch this file too. Prevention is lib/permissions.sh, not this.

_GIT_VERIFY_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$_GIT_VERIFY_LIB_DIR/shell_compat.sh"

_GIT_VERIFY_FETCH_TIMEOUT=15

# Paths users are expected to change (see header) - never flagged by the
# two local checks.
_GIT_VERIFY_EXCLUDES=(':(exclude)config' ':(exclude)docs')

# git with repo-selection and config-injection env cleared and transports
# pinned - see header. GIT_SSH*/GIT_PROXY_COMMAND stay: a user may need
# them to reach an ssh origin, and they never affect what gets compared.
# GIT_TERMINAL_PROMPT=0: an origin that wants a login must fail, not stop
# every script at a username prompt.
_gv_git() {
  ( _gv_git_exec "$@" )
}

# The body of _gv_git, replacing the current (sub)shell with git. Used
# directly with _git_verify_run_with_timeout, whose kill then reaches git
# itself rather than a wrapper shell that leaves git running.
_gv_git_exec() {
  unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_OBJECT_DIRECTORY \
        GIT_COMMON_DIR GIT_ALTERNATE_OBJECT_DIRECTORIES \
        GIT_CONFIG_COUNT GIT_CONFIG_GLOBAL GIT_CONFIG_SYSTEM \
        GIT_EXTERNAL_DIFF
  export GIT_ALLOW_PROTOCOL="file:git:http:https:ssh" GIT_TERMINAL_PROMPT=0
  exec git "$@"
}

# _git_verify_run_with_timeout <seconds> <command...>
# Runs a command with a wall-clock deadline, returns its real exit status.
# Local copy of lib/unifi_api.sh's _unifi_run_with_timeout (macOS has no
# `timeout` binary) - kept separate so this module has no dependency on
# that one. See that function's comment for why it's a single background
# job polled with `kill -0` rather than two racing jobs.
_git_verify_run_with_timeout() {
  local secs="$1"; shift
  ( "$@" ) </dev/null >/dev/null 2>&1 &
  local pid=$! elapsed_ms=0 poll_ms=100 timeout_ms=$(( secs * 1000 ))
  local timed_out=0
  while kill -0 "$pid" 2>/dev/null; do
    if (( elapsed_ms >= timeout_ms )); then
      kill -TERM "$pid" 2>/dev/null || true
      timed_out=1
      break
    fi
    sleep 0.1
    elapsed_ms=$(( elapsed_ms + poll_ms ))
  done
  # "status" is a zsh read-only special (see lib/shell_compat.sh) - "rc"
  # instead. `|| rc=$?` guards against zsh's stricter errexit-in-$(...).
  local rc=0
  wait "$pid" || rc=$?
  (( timed_out == 1 )) && return 1
  return "$rc"
}

# check_git_integrity <project_root>
# See file header. Advisory only, same contract as check_permissions.
check_git_integrity() {
  [[ "${_GIT_VERIFY_CHECKED:-}" == "1" ]] && return 0
  export _GIT_VERIFY_CHECKED=1

  [[ "${GIT_VERIFY_SKIP:-0}" == "1" ]] && return 0

  local root="$1"
  command -v git >/dev/null 2>&1 || return 0
  _gv_git -C "$root" rev-parse --is-inside-work-tree >/dev/null 2>&1 || return 0

  # Must be the repo's own top level, not just inside one - see header.
  local toplevel root_phys
  toplevel=$(_gv_git -C "$root" rev-parse --show-toplevel 2>/dev/null) || return 0
  root_phys=$(cd "$root" 2>/dev/null && pwd -P) || return 0
  [[ "$toplevel" == "$root_phys" ]] || return 0

  local remote_url
  remote_url=$(_gv_git -C "$root" remote get-url origin 2>/dev/null) || return 0
  [[ -z "$remote_url" ]] && return 0

  # Unborn HEAD (no commits yet) - nothing to compare against.
  _gv_git -C "$root" rev-parse -q --verify HEAD >/dev/null 2>&1 || return 0

  # Check 1. Exit 1 = real diff; >1 = git itself failed (lock,
  # corruption) - not tampering, skip this run.
  local diff_rc=0
  _gv_git -C "$root" -c core.fileMode=false diff --quiet HEAD -- . "${_GIT_VERIFY_EXCLUDES[@]}" 2>/dev/null || diff_rc=$?
  if (( diff_rc == 1 )); then
    echo "[WARN] Local files modified (uncommitted changes)." >&2
    echo "[WARN] Check with: git -C \"$root\" diff HEAD" >&2
    return 0
  fi
  (( diff_rc != 0 )) && return 0

  # Check 2. --untracked-files=all: default collapses a fully-untracked
  # directory to one entry a .sh pathspec may not match.
  local status_lines line has_untracked=0
  status_lines=$(_gv_git -C "$root" status --porcelain --untracked-files=all -- '*.sh' "${_GIT_VERIFY_EXCLUDES[@]}" 2>/dev/null) || status_lines=""
  while IFS= read -r line; do
    [[ "$line" == '??'* ]] && { has_untracked=1; break; }
  done <<<"$status_lines"
  if (( has_untracked == 1 )); then
    echo "[WARN] Untracked .sh file(s) present (not part of the repository)." >&2
    echo "[WARN] Check with: git -C \"$root\" status --short -- '*.sh'" >&2
    return 0
  fi

  # Check 3 (see header for the scratch-repo rationale).
  local head_sha
  head_sha=$(_gv_git -C "$root" rev-parse HEAD 2>/dev/null) || return 0
  [[ -z "$head_sha" ]] && return 0

  local scratch_dir
  scratch_dir=$(mktemp -d) || return 0
  if ! _gv_git init -q --bare "$scratch_dir" >/dev/null 2>&1; then
    rm -rf "$scratch_dir"
    return 0
  fi

  if _git_verify_run_with_timeout "$_GIT_VERIFY_FETCH_TIMEOUT" \
       _gv_git_exec --git-dir="$scratch_dir" fetch --quiet --depth 1 --no-tags "$remote_url" "$head_sha"; then
    rm -rf "$scratch_dir"
    return 0
  fi

  # Fetch failed - probe whether the remote is just unreachable, or
  # reachable but genuinely doesn't have this commit.
  if _git_verify_run_with_timeout "$_GIT_VERIFY_FETCH_TIMEOUT" \
       _gv_git_exec --git-dir="$scratch_dir" ls-remote --exit-code "$remote_url"; then
    echo "[WARN] Local commit ${head_sha:0:12} not found on git remote - possible modification." >&2
    echo "[WARN] Check with: git -C \"$root\" log -1" >&2
  else
    echo "[WARN] Could not reach git remote to verify (network or remote unavailable)." >&2
  fi
  rm -rf "$scratch_dir"
  return 0
}
