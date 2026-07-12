#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Unit tests for lib/permissions.sh - the group/other permission warning.
# Uses a scratch directory tree rather than the real project so tests never
# touch this repo's own file modes.

source "$ROOT_DIR/lib/permissions.sh"

setup() {
  PERM_ROOT=$(mktemp -d)
  mkdir -p "$PERM_ROOT/config/sites" "$PERM_ROOT/lib" "$PERM_ROOT/tests" \
    "$PERM_ROOT/logs" "$PERM_ROOT/docs" "$PERM_ROOT/.github"
  echo '{}' > "$PERM_ROOT/config/sites/site.json"
  echo '#!/bin/bash' > "$PERM_ROOT/lib/helper.sh"
  echo '#!/bin/bash' > "$PERM_ROOT/tests/test_helper.sh"
  echo 'run log' > "$PERM_ROOT/logs/run.log"
  echo 'example' > "$PERM_ROOT/docs/example.json"
  echo 'workflow' > "$PERM_ROOT/.github/ci.yml"
  echo 'root script' > "$PERM_ROOT/script.sh"
}

teardown() {
  rm -rf "$PERM_ROOT"
}

# On a filesystem that doesn't honor chmod (our stand-in for NTFS), this
# would return non-zero for any mode - simulate that by skipping if the
# real fs under the OS temp dir turns out not to enforce perms either.
_skip_if_no_posix_perms() {
  _perm_fs_enforces_posix_perms "$PERM_ROOT"
}

# Locks down everything to what should be a fully clean baseline: config
# owner-only, lib/tests .sh files at 644 (no execute), the root entry
# script at 755 (execute needed). Individual tests loosen one thing at a
# time from here.
_lock_down_baseline() {
  chmod 700 "$PERM_ROOT" "$PERM_ROOT/config" "$PERM_ROOT/config/sites" \
    "$PERM_ROOT/lib" "$PERM_ROOT/tests"
  chmod 600 "$PERM_ROOT/config/sites/site.json"
  chmod 644 "$PERM_ROOT/lib/helper.sh" "$PERM_ROOT/tests/test_helper.sh"
  chmod 755 "$PERM_ROOT/script.sh"
}

test_flags_wide_open_config_file() {
  _skip_if_no_posix_perms || return 0
  _lock_down_baseline
  chmod 644 "$PERM_ROOT/config/sites/site.json"

  local output
  output=$(check_permissions "$PERM_ROOT" 2>&1)
  assert_contains "$output" "site.json"
  assert_contains "$output" "[WARN]"
}

test_flags_group_writable_root_script() {
  _skip_if_no_posix_perms || return 0
  _lock_down_baseline
  chmod 664 "$PERM_ROOT/script.sh"

  local output
  output=$(check_permissions "$PERM_ROOT" 2>&1)
  assert_contains "$output" "script.sh"
}

test_silent_on_clean_baseline() {
  _skip_if_no_posix_perms || return 0
  _lock_down_baseline

  local output
  output=$(check_permissions "$PERM_ROOT" 2>&1)
  assert_empty "$output"
}

test_silent_when_root_script_is_755() {
  _skip_if_no_posix_perms || return 0
  _lock_down_baseline
  chmod 755 "$PERM_ROOT/script.sh"

  local output
  output=$(check_permissions "$PERM_ROOT" 2>&1)
  assert_empty "$output"
}

test_flags_executable_lib_script() {
  _skip_if_no_posix_perms || return 0
  _lock_down_baseline
  chmod 744 "$PERM_ROOT/lib/helper.sh"

  local output
  output=$(check_permissions "$PERM_ROOT" 2>&1)
  assert_contains "$output" "helper.sh"
  assert_contains "$output" "[WARN]"
}

test_flags_executable_tests_script() {
  _skip_if_no_posix_perms || return 0
  _lock_down_baseline
  chmod 700 "$PERM_ROOT/tests/test_helper.sh"

  local output
  output=$(check_permissions "$PERM_ROOT" 2>&1)
  assert_contains "$output" "test_helper.sh"
  assert_contains "$output" "[WARN]"
}

test_silent_when_lib_script_is_644_or_less() {
  _skip_if_no_posix_perms || return 0
  _lock_down_baseline
  chmod 600 "$PERM_ROOT/lib/helper.sh" "$PERM_ROOT/tests/test_helper.sh"

  local output
  output=$(check_permissions "$PERM_ROOT" 2>&1)
  assert_empty "$output"
}

test_flags_wide_open_lib_directory_itself() {
  _skip_if_no_posix_perms || return 0
  _lock_down_baseline
  chmod 777 "$PERM_ROOT/lib"

  local output
  output=$(check_permissions "$PERM_ROOT" 2>&1)
  assert_contains "$output" "/lib"
  assert_contains "$output" "[WARN]"
}

test_flags_setuid_root_script() {
  _skip_if_no_posix_perms || return 0
  _lock_down_baseline
  chmod 4755 "$PERM_ROOT/script.sh"

  # Key tokens only, not the full formatted line - the setuid bit must be
  # flagged and the suggested mode must have it cleared.
  local output
  output=$(check_permissions "$PERM_ROOT" 2>&1)
  assert_contains "$output" "script.sh"
  assert_contains "$output" "4755"
  assert_contains "$output" "expected 755"
}

test_flags_setuid_lib_script() {
  _skip_if_no_posix_perms || return 0
  _lock_down_baseline
  chmod 4644 "$PERM_ROOT/lib/helper.sh"

  local output
  output=$(check_permissions "$PERM_ROOT" 2>&1)
  assert_contains "$output" "helper.sh"
  assert_contains "$output" "4644"
  assert_contains "$output" "expected 644"
}

test_symlink_in_config_is_judged_by_its_target() {
  _skip_if_no_posix_perms || return 0
  _lock_down_baseline
  # A symlink's own mode is 777 on Linux - only the 600 target matters.
  ln -s site.json "$PERM_ROOT/config/sites/link.json"

  local output
  output=$(check_permissions "$PERM_ROOT" 2>&1)
  assert_empty "$output"
}

test_flags_group_writable_git_metadata() {
  _skip_if_no_posix_perms || return 0
  _lock_down_baseline
  mkdir -p "$PERM_ROOT/.git/hooks"
  chmod 755 "$PERM_ROOT/.git"
  chmod 775 "$PERM_ROOT/.git/hooks"

  local output
  output=$(check_permissions "$PERM_ROOT" 2>&1)
  assert_contains "$output" ".git/hooks"
}

test_flags_group_writable_git_hook_file() {
  _skip_if_no_posix_perms || return 0
  _lock_down_baseline
  mkdir -p "$PERM_ROOT/.git/hooks"
  chmod 755 "$PERM_ROOT/.git" "$PERM_ROOT/.git/hooks"
  echo '#!/bin/sh' > "$PERM_ROOT/.git/hooks/pre-commit"
  chmod 775 "$PERM_ROOT/.git/hooks/pre-commit"

  local output
  output=$(check_permissions "$PERM_ROOT" 2>&1)
  assert_contains "$output" ".git/hooks/pre-commit"
}

test_flags_group_writable_project_root_itself() {
  _skip_if_no_posix_perms || return 0
  _lock_down_baseline
  chmod 775 "$PERM_ROOT"

  local output
  output=$(check_permissions "$PERM_ROOT" 2>&1)
  assert_contains "$output" "$PERM_ROOT"
  assert_contains "$output" "775"
}

test_ignores_logs_docs_and_github() {
  _skip_if_no_posix_perms || return 0
  _lock_down_baseline
  chmod 777 "$PERM_ROOT/logs/run.log" "$PERM_ROOT/docs/example.json" "$PERM_ROOT/.github/ci.yml"

  local output
  output=$(check_permissions "$PERM_ROOT" 2>&1)
  assert_empty "$output"
}

test_skips_entirely_on_filesystems_without_posix_perms() {
  _perm_fs_enforces_posix_perms() { return 1; }
  chmod 777 "$PERM_ROOT/config/sites/site.json" "$PERM_ROOT/script.sh" 2>/dev/null

  local output
  output=$(check_permissions "$PERM_ROOT" 2>&1)
  assert_empty "$output"
}

test_runs_only_once_per_process_tree() {
  _skip_if_no_posix_perms || return 0
  chmod 777 "$PERM_ROOT/script.sh"

  # The dedup guard works by exporting a var, which only propagates to
  # processes forked *after* it's set - each `$(...)` on its own forks a
  # fresh subshell, so two separate command substitutions would never see
  # each other's export. Run both calls inside one subshell (as a real
  # parent/child script pair would share the export) to exercise the guard
  # as intended.
  local combined first second
  combined=$(
    check_permissions "$PERM_ROOT" 2>&1
    echo "===SPLIT==="
    check_permissions "$PERM_ROOT" 2>&1
  )
  first="${combined%%===SPLIT===*}"
  second="${combined#*===SPLIT===}"
  assert_contains "$first" "script.sh"
  assert_empty "$second"
}
