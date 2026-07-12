#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Unit tests for lib/git_verify.sh - the check that warns when local .sh
# files may have been modified. Uses a local bare repo as the stand-in
# "remote" (git fetch/ls-remote work fine against a plain filesystem path,
# same as a real URL) so these tests never touch the network.

source "$ROOT_DIR/lib/git_verify.sh"

setup() {
  REMOTE_ROOT=$(mktemp -d)
  git init -q --bare "$REMOTE_ROOT/repo.git"
  # Pin HEAD explicitly rather than relying on the host's
  # init.defaultBranch: only "main" is ever pushed below, so if the
  # host's default happens to be anything else, the bare repo's HEAD
  # would point at a ref that never gets created, and `git clone` of it
  # would silently check out nothing at all.
  git -C "$REMOTE_ROOT/repo.git" symbolic-ref HEAD refs/heads/main

  # Seed the "remote" via a throwaway working checkout, then push.
  SEED_ROOT=$(mktemp -d)
  git init -q "$SEED_ROOT"
  git -C "$SEED_ROOT" checkout -q -b main
  mkdir -p "$SEED_ROOT/lib" "$SEED_ROOT/tests"
  printf '#!/bin/bash\necho original\n' > "$SEED_ROOT/sync_lists.sh"
  printf '#!/bin/bash\necho original\n' > "$SEED_ROOT/lib/helper.sh"
  git -C "$SEED_ROOT" -c user.email=t@t -c user.name=t add -A
  git -C "$SEED_ROOT" -c user.email=t@t -c user.name=t commit -q -m init
  git -C "$SEED_ROOT" push -q "$REMOTE_ROOT/repo.git" main

  # Local checkout under test, cloned from the "remote" like a real deploy.
  GIT_ROOT=$(mktemp -d)
  git clone -q "$REMOTE_ROOT/repo.git" "$GIT_ROOT"
  git -C "$GIT_ROOT" config user.email t@t
  git -C "$GIT_ROOT" config user.name t
}

teardown() {
  rm -rf "$GIT_ROOT" "$REMOTE_ROOT" "$SEED_ROOT"
}

test_skips_when_not_a_git_repo() {
  local plain output
  plain=$(mktemp -d)
  output=$(check_git_integrity "$plain" 2>&1)
  assert_empty "$output"
  rm -rf "$plain"
}

test_skips_when_no_remote_configured() {
  local norigin output
  norigin=$(mktemp -d)
  git init -q "$norigin"
  output=$(check_git_integrity "$norigin" 2>&1)
  assert_empty "$output"
  rm -rf "$norigin"
}

test_silent_when_clean_and_head_exists_on_remote() {
  local output
  output=$(check_git_integrity "$GIT_ROOT" 2>&1)
  assert_empty "$output"
}

test_silent_on_detached_head_at_a_published_commit() {
  # No branch/tag bookkeeping needed any more - a plain detached HEAD at
  # a commit the remote actually has must still verify silently.
  git -C "$GIT_ROOT" checkout -q --detach HEAD

  local output
  output=$(check_git_integrity "$GIT_ROOT" 2>&1)
  assert_empty "$output"
}

test_warns_on_uncommitted_local_change_without_touching_network() {
  echo 'echo tampered' >> "$GIT_ROOT/sync_lists.sh"
  # Break the remote path so any network step would be caught by a failure.
  git -C "$GIT_ROOT" remote set-url origin /nonexistent/path/repo.git

  local output
  output=$(check_git_integrity "$GIT_ROOT" 2>&1)
  assert_contains "$output" "[WARN]"
  assert_contains "$output" "uncommitted"
  assert_not_contains "$output" "remote"
}

test_warns_on_local_commit_never_pushed() {
  echo 'echo tampered' >> "$GIT_ROOT/lib/helper.sh"
  git -C "$GIT_ROOT" add -A
  git -C "$GIT_ROOT" commit -q -m "local only, never pushed"

  local output
  output=$(check_git_integrity "$GIT_ROOT" 2>&1)
  assert_contains "$output" "[WARN]"
  assert_contains "$output" "not found on git remote"
}

test_warns_when_remote_is_unreachable() {
  git -C "$GIT_ROOT" remote set-url origin /nonexistent/path/repo.git

  local output
  output=$(check_git_integrity "$GIT_ROOT" 2>&1)
  assert_contains "$output" "[WARN]"
  assert_contains "$output" "Could not reach git remote"
}

test_ignores_permission_only_difference() {
  chmod +x "$GIT_ROOT/sync_lists.sh"

  local output
  output=$(check_git_integrity "$GIT_ROOT" 2>&1)
  assert_empty "$output"
}

test_runs_only_once_per_process_tree() {
  echo 'echo tampered' >> "$GIT_ROOT/sync_lists.sh"

  local combined first second
  combined=$(
    check_git_integrity "$GIT_ROOT" 2>&1
    echo "===SPLIT==="
    check_git_integrity "$GIT_ROOT" 2>&1
  )
  first="${combined%%===SPLIT===*}"
  second="${combined#*===SPLIT===}"
  assert_contains "$first" "[WARN]"
  assert_empty "$second"
}
