#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Tests for lib/shell_compat.sh - bash/zsh portability. These run under
# whichever shell the suite runs under (TEST_SHELL - see run_all.sh):
# under zsh they prove the compat layer makes bash-style constructs
# behave; under bash they prove the same constructs still behave with the
# compat layer loaded (i.e. it really is a no-op there).
#
# The *_under_real_zsh test additionally spawns a real zsh when one is
# installed, and skips silently when not - see the comment on it below.

source "$ROOT_DIR/lib/shell_compat.sh"

_have_zsh() {
  command -v zsh >/dev/null 2>&1
}

test_arrays_index_from_zero() {
  local -a arr
  arr=(alpha beta gamma)
  assert_eq "3" "${#arr[@]}"
  assert_eq "alpha" "${arr[0]}"
  assert_eq "gamma" "${arr[2]}"
}

test_mapfile_reads_lines_into_an_array() {
  local tmp
  tmp=$(mktemp)
  printf 'one\ntwo\nthree\n' > "$tmp"
  local -a lines
  mapfile -t lines < "$tmp"
  rm -f "$tmp"
  assert_eq "3" "${#lines[@]}"
  assert_eq "one" "${lines[0]}"
  assert_eq "three" "${lines[2]}"
}

test_unmatched_globs_stay_literal() {
  # bash default (and nonomatch under zsh): an unmatched glob is passed
  # through literally instead of aborting the whole script.
  local tmp result
  tmp=$(mktemp -d)
  result=$(echo "$tmp"/no_such_prefix_*)
  rm -rf "$tmp"
  assert_contains "$result" "no_such_prefix_"
}

test_empty_array_guard_expansion_is_safe_under_set_u() {
  # The ${arr[@]+"${arr[@]}"} spelling used for possibly-empty arrays
  # (bash 4.3 errors on a plain "${arr[@]}" of an empty array under
  # set -u) must expand to zero words, not one empty word.
  local -a empty=()
  local count
  count=$(set -u; printf '%s\n' "start" ${empty[@]+"${empty[@]}"} "end" | wc -l | tr -d '[:space:]')
  assert_eq "2" "$count"
}

test_validate_pipeline_splitting_works_in_this_shell() {
  # validate_preprocess_pipeline splits on "|" with a portable loop (not
  # `read -a`, which zsh spells differently) - prove segments are checked
  # individually in whatever shell this suite runs under.
  source "$ROOT_DIR/lib/validate.sh"
  local rc=0
  validate_preprocess_pipeline "grep -v x | cut -f1 | head -5" >/dev/null || rc=$?
  assert_status 0 "$rc"
  rc=0
  validate_preprocess_pipeline "cut -f1 | awk NF" >/dev/null || rc=$?
  assert_status 1 "$rc" "non-allowlisted command in a later segment must still be caught"
}

test_json_path_splitting_works_in_this_shell() {
  source "$ROOT_DIR/lib/list_sync.sh"
  local filter
  filter=$(_json_path_jq_filter "a.b.c")
  assert_contains "$filter" '.["a"]?'
  assert_contains "$filter" '.["b"]?'
  assert_contains "$filter" '.["c"]?'
}

# --- real-zsh spot check (skipped when zsh is not installed) ---
#
# One fast spot check only: full zsh coverage comes from running the
# entire suite with TEST_SHELL=zsh (which CI does, along with zsh -n
# syntax checks and running validate_config.sh under zsh directly - see
# .github/workflows/ci.yml). This exists so a plain local `bash
# tests/run_all.sh` still catches a gross zsh break without that.

test_key_pipeline_functions_work_under_real_zsh() {
  _have_zsh || return 0

  local out
  out=$(zsh -c "source '$ROOT_DIR/lib/ip_sort.sh'; printf '10.0.0.2\n10.0.0.1\n10.0.0.1\n' | ip_sort")
  assert_eq "10.0.0.1
10.0.0.2" "$out" "ip_sort under zsh"

  out=$(zsh -c "source '$ROOT_DIR/lib/cidr_merge.sh'; printf '10.0.0.0/25\n10.0.0.128/25\n' | cidr_aggregate")
  assert_eq "10.0.0.0/24" "$out" "cidr_aggregate under zsh"

  local rc=0
  zsh -c "source '$ROOT_DIR/lib/validate.sh'; validate_preprocess_pipeline 'cut -f1' >/dev/null" || rc=$?
  assert_status 0 "$rc" "preprocess allowlist under zsh"

  rc=0
  zsh -c "source '$ROOT_DIR/lib/validate.sh'; validate_preprocess_pipeline 'cut -f1; rm x' >/dev/null" && rc=1 || true
  assert_status 0 "$rc" "dangerous pipeline must still be rejected under zsh"

  out=$(zsh -c "source '$ROOT_DIR/lib/list_sync.sh'; _json_path_jq_filter 'prefixes.ip_prefix'")
  assert_contains "$out" '.["prefixes"]?' "json_path filter under zsh"
}
