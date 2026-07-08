#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Simple portable run-lock so two sync runs can't stomp on each other's
# site config writes (e.g. a manual run overlapping a cron run). Uses
# mkdir's atomicity rather than flock, which stock macOS doesn't ship.
#
# A pid file inside the lock directory lets a later run detect a lock left
# behind by a crashed/killed process and reclaim it. This is deliberately
# best-effort: a recycled pid can make a stale lock look live, in which
# case this run skips and the next scheduled run proceeds normally.

_LOCK_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$_LOCK_LIB_DIR/shell_compat.sh"

# acquire_lock <lock_dir>
# Returns 0 with the lock held, 1 if another live process holds it.
acquire_lock() {
  local lock_dir="$1" pid
  if mkdir "$lock_dir" 2>/dev/null; then
    echo $$ > "$lock_dir/pid"
    return 0
  fi
  pid=$(cat "$lock_dir/pid" 2>/dev/null || true)
  if [[ "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
    return 1
  fi
  # The previous holder is gone (crash/kill/reboot) - reclaim its lock.
  rm -rf "$lock_dir"
  mkdir "$lock_dir" 2>/dev/null || return 1
  echo $$ > "$lock_dir/pid"
  return 0
}

# release_lock <lock_dir>
release_lock() {
  rm -rf "$1"
}
