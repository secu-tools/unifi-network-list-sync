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
  mkdir -p "$SEED_ROOT/lib" "$SEED_ROOT/tests" "$SEED_ROOT/docs"
  printf '#!/bin/bash\necho original\n' > "$SEED_ROOT/sync_lists.sh"
  printf '#!/bin/bash\necho original\n' > "$SEED_ROOT/lib/helper.sh"
  printf 'docs\n' > "$SEED_ROOT/README.md"
  printf '{}\n' > "$SEED_ROOT/docs/example.json"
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
  # Detached HEAD at a published commit must still verify silently.
  git -C "$GIT_ROOT" checkout -q --detach HEAD

  local output
  output=$(check_git_integrity "$GIT_ROOT" 2>&1)
  assert_empty "$output"
}

test_silent_when_remote_has_moved_on_since_the_last_pull() {
  # Being behind on a legitimate push must never warn - checks
  # publication, not recency.
  echo 'v2' >> "$SEED_ROOT/sync_lists.sh"
  git -C "$SEED_ROOT" -c user.email=t@t -c user.name=t commit -q -am "newer, never pulled by GIT_ROOT"
  git -C "$SEED_ROOT" push -q "$REMOTE_ROOT/repo.git" main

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

test_warns_on_modified_tracked_non_sh_file() {
  # Any tracked file counts, not just .sh.
  echo 'tampered' >> "$GIT_ROOT/README.md"

  local output
  output=$(check_git_integrity "$GIT_ROOT" 2>&1)
  assert_contains "$output" "[WARN]"
  assert_contains "$output" "modified"
}

test_warns_on_untracked_sh_file() {
  echo 'echo evil' > "$GIT_ROOT/evil.sh"
  mkdir -p "$GIT_ROOT/dropped"
  echo 'echo evil' > "$GIT_ROOT/dropped/nested.sh"

  local output
  output=$(check_git_integrity "$GIT_ROOT" 2>&1)
  assert_contains "$output" "[WARN]"
  assert_contains "$output" "Untracked"
}

test_silent_on_changes_under_config_and_docs() {
  # config/ holds the user's real data and docs/ holds examples they are
  # expected to edit or copy - nothing under either may ever warn, whether
  # a tracked file was modified or a .sh file was added.
  echo 'edited example' >> "$GIT_ROOT/docs/example.json"
  echo 'echo snippet' > "$GIT_ROOT/docs/snippet.sh"
  mkdir -p "$GIT_ROOT/config"
  echo 'echo local helper' > "$GIT_ROOT/config/local.sh"

  local output
  output=$(check_git_integrity "$GIT_ROOT" 2>&1)
  assert_empty "$output"
}

test_silent_on_untracked_non_sh_file() {
  echo 'my notes' > "$GIT_ROOT/notes.txt"

  local output
  output=$(check_git_integrity "$GIT_ROOT" 2>&1)
  assert_empty "$output"
}

test_skips_when_project_dir_is_inside_an_unrelated_repo() {
  # Project unpacked inside an unrelated repo - git answers would
  # describe the outer repo, not this one.
  local outer output
  outer=$(mktemp -d)
  git init -q "$outer"
  git -C "$outer" checkout -q -b main
  git -C "$outer" remote add origin "$REMOTE_ROOT/repo.git"
  echo 'outer file' > "$outer/outer.txt"
  git -C "$outer" -c user.email=t@t -c user.name=t add -A
  git -C "$outer" -c user.email=t@t -c user.name=t commit -q -m outer
  mkdir -p "$outer/project"
  echo 'echo hi' > "$outer/project/sync_lists.sh"

  output=$(check_git_integrity "$outer/project" 2>&1)
  assert_empty "$output"
  rm -rf "$outer"
}

test_ignores_a_git_dir_inherited_from_the_environment() {
  # A git hook exports GIT_DIR; a leak would run checks against SEED_ROOT
  # instead of $root. Dirty SEED_ROOT so a leak would visibly warn.
  echo 'dirty' >> "$SEED_ROOT/sync_lists.sh"

  local output
  output=$(GIT_DIR="$SEED_ROOT/.git" check_git_integrity "$GIT_ROOT" 2>&1)
  assert_empty "$output"
}

test_skip_env_var_disables_the_check() {
  echo 'echo tampered' >> "$GIT_ROOT/sync_lists.sh"

  local output
  output=$(GIT_VERIFY_SKIP=1 check_git_integrity "$GIT_ROOT" 2>&1)
  assert_empty "$output"
}

test_silent_when_the_repo_itself_is_broken() {
  # HEAD resolving to a nonexistent object - a broken repo, not tampering.
  echo "0123456789abcdef0123456789abcdef01234567" > "$GIT_ROOT/.git/refs/heads/main"

  local output
  output=$(check_git_integrity "$GIT_ROOT" 2>&1)
  assert_empty "$output"
}

test_skips_on_a_repo_with_no_commits_yet() {
  # No commits yet - nothing to compare against, not even the stray .sh.
  local fresh output
  fresh=$(mktemp -d)
  git init -q "$fresh"
  git -C "$fresh" remote add origin "$REMOTE_ROOT/repo.git"
  echo 'echo hi' > "$fresh/sync_lists.sh"

  output=$(check_git_integrity "$fresh" 2>&1)
  assert_empty "$output"
  rm -rf "$fresh"
}

test_gv_git_clears_config_injected_via_the_environment() {
  # GIT_CONFIG_COUNT/KEY_n/VALUE_n inject config (at the highest scope)
  # into every git command - e.g. re-allowing the ext:: transport or
  # defining a content filter. _gv_git must run git without them: asking
  # git for the injected key through _gv_git must come back empty.
  local output rc=0
  output=$(GIT_CONFIG_COUNT=1 \
    GIT_CONFIG_KEY_0="gitverify.injected" \
    GIT_CONFIG_VALUE_0="1" \
    _gv_git -C "$GIT_ROOT" config gitverify.injected 2>/dev/null) || rc=$?
  assert_empty "$output"
}

test_blocks_command_execution_via_a_doctored_origin_url() {
  # git's ext:: remote helper treats the URL as a command line; the
  # transport allowlist in _gv_git must keep it from ever executing.
  local marker output
  marker="$GIT_ROOT/marker.txt"
  git -C "$GIT_ROOT" remote set-url origin "ext::touch $marker"

  output=$(check_git_integrity "$GIT_ROOT" 2>&1)
  assert_file_not_exists "$marker"
  assert_contains "$output" "Could not reach git remote"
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

test_does_not_shallow_a_full_clone() {
  # A full clone must never become shallow as a side effect of the check.
  assert_eq "false" "$(git -C "$GIT_ROOT" rev-parse --is-shallow-repository)" "before check"

  check_git_integrity "$GIT_ROOT" >/dev/null 2>&1

  assert_eq "false" "$(git -C "$GIT_ROOT" rev-parse --is-shallow-repository)" "after check"
}

test_silent_and_stays_shallow_for_an_already_shallow_clone() {
  # A shallow clone (README's own --depth 1 guidance) must still verify
  # without being deepened.
  local shallow_root
  shallow_root=$(mktemp -d)
  # file://, not a plain path: git silently ignores --depth for a plain
  # local path clone.
  git clone -q --depth 1 "file://$REMOTE_ROOT/repo.git" "$shallow_root"
  git -C "$shallow_root" config user.email t@t
  git -C "$shallow_root" config user.name t
  assert_eq "true" "$(git -C "$shallow_root" rev-parse --is-shallow-repository)" "before check"

  local output
  output=$(check_git_integrity "$shallow_root" 2>&1)
  assert_empty "$output"
  assert_eq "true" "$(git -C "$shallow_root" rev-parse --is-shallow-repository)" "after check"

  rm -rf "$shallow_root"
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

test_git_never_prompts_on_the_terminal() {
  local seen
  seen=$(_gv_git -c alias.seen='!echo "$GIT_TERMINAL_PROMPT"' seen)
  assert_eq "0" "$seen"
}

test_a_timed_out_git_is_really_stopped() {
  local pid_file rc=0
  pid_file=$(mktemp)
  # exec, so that the recorded pid is the process git was replaced with.
  _slow() { exec bash -c 'echo $$ > "$1"; exec sleep 30' _ "$pid_file"; }
  _git_verify_run_with_timeout 1 _slow || rc=$?
  assert_status 1 "$rc"
  if kill -0 "$(cat "$pid_file")" 2>/dev/null; then rc=alive; fi
  rm -f "$pid_file"
  assert_eq "1" "$rc"
}
