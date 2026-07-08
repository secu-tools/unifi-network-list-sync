#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Unit tests for lib/deps.sh - required-tool availability checks.

source "$ROOT_DIR/lib/deps.sh"

test_check_dependencies_passes_when_all_tools_present() {
  local rc=0
  check_dependencies || rc=$?
  assert_status 0 "$rc"
}

test_check_dependencies_fails_naming_the_missing_tool() {
  _DEPS_REQUIRED_COMMANDS+=(definitely_not_a_real_command_xyz)
  local output rc=0
  output=$(check_dependencies 2>&1) || rc=$?
  assert_status 1 "$rc"
  assert_contains "$output" "definitely_not_a_real_command_xyz"
}
