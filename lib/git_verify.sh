#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Warns (does not block) if this checkout's .sh files look like they may
# have been modified after deployment. Two checks, cheapest and most
# common case first:
#
#   1. Local-only: does the working tree differ from the local HEAD
#      commit? No network involved - if this finds a difference, that is
#      already conclusive (an uncommitted edit), so the remote is never
#      consulted at all.
#   2. Only if (1) was clean: does HEAD's exact commit hash actually exist
#      on the "origin" remote? Git commits are content-addressed, so
#      fetching that one exact hash and having it succeed *is* the content
#      check - no separate diff of file contents is needed afterward. This
#      also needs no branch/tag bookkeeping: it works the same whether
#      HEAD is on a branch, sitting on a tag, or plain detached.
#
# Skipped entirely if git isn't installed, this isn't a git checkout, or
# no "origin" remote is configured - there is nothing to compare against
# in those cases. No GPG/SSH signature check is done here - this only
# tells you whether the local commit is one the remote actually has, not
# whether the remote itself is authentic.

_GIT_VERIFY_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$_GIT_VERIFY_LIB_DIR/shell_compat.sh"

_GIT_VERIFY_PATHS=('*.sh' 'lib/*.sh' 'tests/*.sh')
_GIT_VERIFY_FETCH_TIMEOUT=15

# _git_verify_run_with_timeout <seconds> <command...>
# Runs a command in the background with a wall-clock deadline, returning
# its real exit status (or a non-zero status if it had to be killed for
# running past <seconds>). Local copy of the same polling-based timeout
# used in lib/unifi_api.sh (stock macOS has no `timeout` binary) - kept
# separate here so this module has no dependency on unifi_api.sh. Uses a
# single background job polled with `kill -0` rather than a second
# "watcher" job racing a `wait` on the first - see the longer comment on
# _unifi_run_with_timeout in lib/unifi_api.sh for why that shape matters.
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
  # `|| rc=$?`: an expected non-zero (job was killed, or the command
  # itself just failed) must not itself abort the caller under zsh, which
  # (unlike bash) applies errexit inside the $(...) this function often
  # runs under - see the zsh errexit note in lib/permissions.sh's history.
  # "status" (not used here) is a zsh read-only special - see the note in
  # lib/shell_compat.sh's header for why this project avoids that name.
  local rc=0
  wait "$pid" || rc=$?
  (( timed_out == 1 )) && return 1
  return "$rc"
}

# check_git_integrity <project_root>
# See file header. Never exits/fails the calling script - this is
# advisory only, same contract as check_permissions in lib/permissions.sh.
check_git_integrity() {
  [[ "${_GIT_VERIFY_CHECKED:-}" == "1" ]] && return 0
  export _GIT_VERIFY_CHECKED=1

  local root="$1"
  command -v git >/dev/null 2>&1 || return 0
  git -C "$root" rev-parse --is-inside-work-tree >/dev/null 2>&1 || return 0

  local remote_url
  remote_url=$(git -C "$root" remote get-url origin 2>/dev/null) || return 0
  [[ -z "$remote_url" ]] && return 0

  # Step 1: local only, no network. Whatever HEAD turns out to be, an
  # uncommitted edit is already worth flagging on its own.
  if ! git -C "$root" -c core.fileMode=false diff --quiet HEAD -- "${_GIT_VERIFY_PATHS[@]}" 2>/dev/null; then
    echo "[WARN] Local .sh files modified (uncommitted changes)." >&2
    echo "[WARN] Check with: git -C \"$root\" diff HEAD -- '*.sh' 'lib/*.sh' 'tests/*.sh'" >&2
    return 0
  fi

  # Step 2: working tree matches HEAD exactly, so the only open question
  # is whether HEAD itself is a real, published commit. Asking the remote
  # for this exact hash answers that directly.
  local head_sha
  head_sha=$(git -C "$root" rev-parse HEAD 2>/dev/null) || return 0
  [[ -z "$head_sha" ]] && return 0

  if _git_verify_run_with_timeout "$_GIT_VERIFY_FETCH_TIMEOUT" \
       git -C "$root" fetch --quiet --depth 1 "$remote_url" "$head_sha"; then
    return 0
  fi

  # The exact-hash fetch failed - work out whether that is because the
  # remote does not have this commit, or because the remote just was not
  # reachable at all (a plain probe, unrelated to head_sha).
  if _git_verify_run_with_timeout "$_GIT_VERIFY_FETCH_TIMEOUT" \
       git -C "$root" ls-remote --exit-code "$remote_url"; then
    echo "[WARN] Local commit ${head_sha:0:12} not found on git remote - possible modification." >&2
    echo "[WARN] Check with: git -C \"$root\" log -1" >&2
  else
    echo "[WARN] Could not reach git remote to verify (network or remote unavailable)." >&2
  fi
  return 0
}
