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
  mkdir -p "$PERM_ROOT/config/sites" "$PERM_ROOT/lib" "$PERM_ROOT/logs" \
    "$PERM_ROOT/docs" "$PERM_ROOT/.github"
  echo '{}' > "$PERM_ROOT/config/sites/site.json"
  echo '#!/bin/bash' > "$PERM_ROOT/lib/helper.sh"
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

test_flags_wide_open_config_file() {
  _skip_if_no_posix_perms || return 0
  chmod 700 "$PERM_ROOT" "$PERM_ROOT/config" "$PERM_ROOT/config/sites"
  chmod 644 "$PERM_ROOT/config/sites/site.json"
  chmod 700 "$PERM_ROOT/lib" && chmod 600 "$PERM_ROOT/lib/helper.sh"
  chmod 700 "$PERM_ROOT" && chmod 600 "$PERM_ROOT/script.sh"

  local output
  output=$(check_permissions "$PERM_ROOT" 2>&1)
  assert_contains "$output" "site.json"
  assert_contains "$output" "[WARN]"
}

test_flags_group_writable_script() {
  _skip_if_no_posix_perms || return 0
  chmod 700 "$PERM_ROOT" "$PERM_ROOT/config" "$PERM_ROOT/config/sites" "$PERM_ROOT/lib"
  chmod 600 "$PERM_ROOT/config/sites/site.json" "$PERM_ROOT/lib/helper.sh"
  chmod 664 "$PERM_ROOT/script.sh"

  local output
  output=$(check_permissions "$PERM_ROOT" 2>&1)
  assert_contains "$output" "script.sh"
}

test_silent_when_everything_locked_down() {
  _skip_if_no_posix_perms || return 0
  chmod 700 "$PERM_ROOT" "$PERM_ROOT/config" "$PERM_ROOT/config/sites" "$PERM_ROOT/lib"
  chmod 600 "$PERM_ROOT/config/sites/site.json"
  chmod 744 "$PERM_ROOT/lib/helper.sh" "$PERM_ROOT/script.sh"

  local output
  output=$(check_permissions "$PERM_ROOT" 2>&1)
  assert_empty "$output"
}

test_ignores_logs_docs_and_github() {
  _skip_if_no_posix_perms || return 0
  chmod 700 "$PERM_ROOT" "$PERM_ROOT/config" "$PERM_ROOT/config/sites" "$PERM_ROOT/lib"
  chmod 600 "$PERM_ROOT/config/sites/site.json"
  chmod 744 "$PERM_ROOT/lib/helper.sh" "$PERM_ROOT/script.sh"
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
