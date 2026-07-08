#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Unit tests for lib/lock.sh - the mkdir-based run lock used by
# sync_lists.sh to prevent overlapping runs.

source "$ROOT_DIR/lib/lock.sh"

setup() {
  TMP_DIR="$(mktemp -d)"
  LOCK_DIR="$TMP_DIR/run.lock"
}

teardown() {
  rm -rf "$TMP_DIR"
}

test_acquire_lock_succeeds_on_a_fresh_lock() {
  local rc=0
  acquire_lock "$LOCK_DIR" || rc=$?
  assert_status 0 "$rc"
  assert_file_exists "$LOCK_DIR/pid"
  assert_eq "$$" "$(cat "$LOCK_DIR/pid")" "pid file records the holder"
}

test_acquire_lock_fails_while_the_holder_is_alive() {
  # First acquisition records this test process's own pid, which is
  # certainly alive, so a second acquisition must be refused.
  acquire_lock "$LOCK_DIR"
  local rc=0
  acquire_lock "$LOCK_DIR" || rc=$?
  assert_status 1 "$rc"
}

test_acquire_lock_reclaims_a_stale_lock_from_a_dead_process() {
  mkdir "$LOCK_DIR"
  echo "99999999" > "$LOCK_DIR/pid"
  local rc=0
  acquire_lock "$LOCK_DIR" || rc=$?
  assert_status 0 "$rc"
  assert_eq "$$" "$(cat "$LOCK_DIR/pid")" "reclaimed lock records the new holder"
}

test_acquire_lock_reclaims_a_lock_with_a_garbage_pid_file() {
  mkdir "$LOCK_DIR"
  echo "not-a-pid" > "$LOCK_DIR/pid"
  local rc=0
  acquire_lock "$LOCK_DIR" || rc=$?
  assert_status 0 "$rc"
}

test_acquire_lock_reclaims_a_lock_missing_its_pid_file() {
  mkdir "$LOCK_DIR"
  local rc=0
  acquire_lock "$LOCK_DIR" || rc=$?
  assert_status 0 "$rc"
}

test_release_lock_allows_reacquisition() {
  acquire_lock "$LOCK_DIR"
  release_lock "$LOCK_DIR"
  local rc=0
  acquire_lock "$LOCK_DIR" || rc=$?
  assert_status 0 "$rc"
}
