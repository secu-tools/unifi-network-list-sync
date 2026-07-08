#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Minimal assertion helpers for this project's plain-bash test suite (see
# tests/run_all.sh). No external test framework/dependency is used - every
# assertion is just a bash function that prints a message and returns
# non-zero on failure. Test functions run under `set -e` (see run_all.sh),
# so a failing assertion aborts the rest of that one test function
# immediately, the same way a failing `[ ]` would in most test frameworks.
#
# Tests run under bash or zsh (TEST_SHELL - see run_all.sh); sourcing
# lib/shell_compat.sh first makes zsh evaluate the bash-style test code
# the way bash does (0-based arrays, a mapfile builtin, etc).

source "$ROOT_DIR/lib/shell_compat.sh"

assert_eq() {
  local expected="$1" actual="$2" label="${3:-}"
  if [[ "$expected" != "$actual" ]]; then
    echo "    assert_eq failed${label:+ ($label)}: expected [$expected], got [$actual]" >&2
    return 1
  fi
}

assert_status() {
  local expected="$1" actual="$2" label="${3:-}"
  if [[ "$expected" != "$actual" ]]; then
    echo "    assert_status failed${label:+ ($label)}: expected exit status $expected, got $actual" >&2
    return 1
  fi
}

assert_contains() {
  local haystack="$1" needle="$2" label="${3:-}"
  if [[ "$haystack" != *"$needle"* ]]; then
    echo "    assert_contains failed${label:+ ($label)}: expected to find [$needle]" >&2
    echo "    --- actual ---" >&2
    echo "$haystack" >&2
    return 1
  fi
}

assert_not_contains() {
  local haystack="$1" needle="$2" label="${3:-}"
  if [[ "$haystack" == *"$needle"* ]]; then
    echo "    assert_not_contains failed${label:+ ($label)}: did not expect to find [$needle]" >&2
    return 1
  fi
}

assert_empty() {
  local actual="$1" label="${2:-}"
  if [[ -n "$actual" ]]; then
    echo "    assert_empty failed${label:+ ($label)}: expected empty, got [$actual]" >&2
    return 1
  fi
}

assert_file_exists() {
  local file="$1"
  if [[ ! -f "$file" ]]; then
    echo "    assert_file_exists failed: $file does not exist" >&2
    return 1
  fi
}

assert_file_not_exists() {
  local file="$1"
  if [[ -f "$file" ]]; then
    echo "    assert_file_not_exists failed: $file unexpectedly exists" >&2
    return 1
  fi
}
