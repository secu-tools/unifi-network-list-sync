#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Unit tests for lib/logging.sh - per-run timestamped log files.

source "$ROOT_DIR/lib/logging.sh"

setup() {
  TMP_DIR="$(mktemp -d)"
}

teardown() {
  rm -rf "$TMP_DIR"
}

test_logging_load_falls_back_to_defaults_when_config_missing() {
  logging_load "$TMP_DIR/nope.json"
  assert_eq "false" "$LOG_ENABLED"
  assert_eq "logs" "$LOG_DIR"
  assert_eq "update" "$LOG_FILE_PREFIX"
  assert_eq "30" "$LOG_KEEP_RUNS"
}

test_logging_load_reads_values_from_config_file() {
  cat > "$TMP_DIR/logging.json" <<'EOF'
{"enabled": true, "log_dir": "mylogs", "log_file_prefix": "run", "keep_runs": 5}
EOF
  logging_load "$TMP_DIR/logging.json"
  assert_eq "true" "$LOG_ENABLED"
  assert_eq "mylogs" "$LOG_DIR"
  assert_eq "run" "$LOG_FILE_PREFIX"
  assert_eq "5" "$LOG_KEEP_RUNS"
}

test_logging_load_defaults_enabled_to_false_when_omitted() {
  cat > "$TMP_DIR/logging.json" <<'EOF'
{"log_dir": "mylogs"}
EOF
  logging_load "$TMP_DIR/logging.json"
  assert_eq "false" "$LOG_ENABLED"
}

test_logging_load_falls_back_when_enabled_is_not_a_boolean() {
  cat > "$TMP_DIR/logging.json" <<'EOF'
{"enabled": "yes"}
EOF
  local warnings
  logging_load "$TMP_DIR/logging.json" 2>"$TMP_DIR/warnings.txt"
  warnings=$(cat "$TMP_DIR/warnings.txt")
  assert_eq "false" "$LOG_ENABLED"
  assert_contains "$warnings" "invalid enabled value"
}

test_logging_load_falls_back_when_prefix_could_glob_other_files() {
  # A prefix like "*" would make logging_prune's find pattern match (and
  # delete) unrelated log files; logging_load must never let one through,
  # even if the caller forgot to run validate_logging_json first.
  cat > "$TMP_DIR/logging.json" <<'EOF'
{"log_dir": "mylogs", "log_file_prefix": "*", "keep_runs": 5}
EOF
  local warnings
  logging_load "$TMP_DIR/logging.json" 2>"$TMP_DIR/warnings.txt"
  warnings=$(cat "$TMP_DIR/warnings.txt")
  assert_eq "update" "$LOG_FILE_PREFIX"
  assert_contains "$warnings" "invalid log_file_prefix"
}

test_logging_load_falls_back_when_keep_runs_is_not_a_number() {
  cat > "$TMP_DIR/logging.json" <<'EOF'
{"keep_runs": "lots"}
EOF
  local warnings
  logging_load "$TMP_DIR/logging.json" 2>"$TMP_DIR/warnings.txt"
  warnings=$(cat "$TMP_DIR/warnings.txt")
  assert_eq "30" "$LOG_KEEP_RUNS"
  assert_contains "$warnings" "invalid keep_runs"
}

test_logging_prune_does_nothing_when_under_the_limit() {
  touch "$TMP_DIR/update_20260101-000000.log"
  touch "$TMP_DIR/update_20260102-000000.log"
  logging_prune "$TMP_DIR" "update" 5
  assert_file_exists "$TMP_DIR/update_20260101-000000.log"
  assert_file_exists "$TMP_DIR/update_20260102-000000.log"
}

test_logging_prune_deletes_oldest_files_beyond_keep_minus_one() {
  touch "$TMP_DIR/update_20260101-000000.log"
  touch "$TMP_DIR/update_20260102-000000.log"
  touch "$TMP_DIR/update_20260103-000000.log"
  # keep=2 means: once this run's new file is added, at most 2 should
  # remain in total. That leaves room for only 1 of the 3 existing files,
  # so the oldest 2 of the 3 are pruned now, leaving the newest existing
  # one (103) - which plus the new file this run adds afterwards = 2 total.
  logging_prune "$TMP_DIR" "update" 2
  assert_file_not_exists "$TMP_DIR/update_20260101-000000.log"
  assert_file_not_exists "$TMP_DIR/update_20260102-000000.log"
  assert_file_exists "$TMP_DIR/update_20260103-000000.log"
}

test_logging_prune_only_touches_files_matching_the_prefix() {
  touch "$TMP_DIR/update_20260101-000000.log"
  touch "$TMP_DIR/otherprefix_20260101-000000.log"
  logging_prune "$TMP_DIR" "update" 0
  assert_file_not_exists "$TMP_DIR/update_20260101-000000.log"
  assert_file_exists "$TMP_DIR/otherprefix_20260101-000000.log"
}

test_logging_prune_with_keep_zero_removes_all_existing() {
  touch "$TMP_DIR/update_20260101-000000.log"
  touch "$TMP_DIR/update_20260102-000000.log"
  logging_prune "$TMP_DIR" "update" 0
  assert_file_not_exists "$TMP_DIR/update_20260101-000000.log"
  assert_file_not_exists "$TMP_DIR/update_20260102-000000.log"
}

test_logging_new_run_path_creates_dir_and_returns_timestamped_path() {
  cat > "$TMP_DIR/logging.json" <<EOF
{"log_dir": "$TMP_DIR/mylogs", "log_file_prefix": "run", "keep_runs": 10}
EOF
  local run_path
  run_path=$(logging_new_run_path "$TMP_DIR" "$TMP_DIR/logging.json")
  assert_contains "$run_path" "$TMP_DIR/mylogs/run_"
  assert_contains "$run_path" ".log"
  [[ -d "$TMP_DIR/mylogs" ]] || { echo "    expected $TMP_DIR/mylogs to exist" >&2; return 1; }
}

test_logging_new_run_path_treats_relative_log_dir_as_relative_to_root() {
  cat > "$TMP_DIR/logging.json" <<'EOF'
{"log_dir": "rellogs", "log_file_prefix": "run"}
EOF
  local run_path
  run_path=$(logging_new_run_path "$TMP_DIR" "$TMP_DIR/logging.json")
  assert_contains "$run_path" "$TMP_DIR/rellogs/run_"
}

test_logging_new_run_path_prunes_old_runs_before_creating_the_new_one() {
  cat > "$TMP_DIR/logging.json" <<EOF
{"log_dir": "$TMP_DIR/mylogs", "log_file_prefix": "run", "keep_runs": 2}
EOF
  mkdir -p "$TMP_DIR/mylogs"
  touch "$TMP_DIR/mylogs/run_20260101-000000.log"
  touch "$TMP_DIR/mylogs/run_20260102-000000.log"

  local run_path
  run_path=$(logging_new_run_path "$TMP_DIR" "$TMP_DIR/logging.json")
  touch "$run_path"

  assert_file_not_exists "$TMP_DIR/mylogs/run_20260101-000000.log"
  assert_file_exists "$TMP_DIR/mylogs/run_20260102-000000.log"
  assert_file_exists "$run_path"

  local count
  count=$(find "$TMP_DIR/mylogs" -maxdepth 1 -type f -name 'run_*.log' | wc -l | tr -d '[:space:]')
  assert_eq "2" "$count" "total run logs after pruning + new run"
}
