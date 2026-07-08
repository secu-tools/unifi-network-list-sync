#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Plain-bash test runner - no external test framework required. Discovers
# every tests/test_*.sh file (or just the one given as an argument),
# sources it, and runs every function named test_* defined in it. Each
# test runs in its own subshell (via `$TEST_SHELL -c`) under `set -e`, so a
# failing assertion stops that test immediately without affecting any
# other test, and per-test state/cwd changes can never leak between tests.
# If a test file defines setup()/teardown(), they run before/after every
# test in that file.
#
# TEST_SHELL selects which shell every test actually executes under -
# "bash" (the default) or "zsh". CI runs the whole suite under both on
# macOS (zsh is macOS's default shell); see .github/workflows/ci.yml.
#
# Usage: [TEST_SHELL=zsh] ./tests/run_all.sh [test_some_file.sh]
set -uo pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
ROOT_DIR="$(cd "$TESTS_DIR/.." && pwd)"
export ROOT_DIR TESTS_DIR

TEST_SHELL="${TEST_SHELL:-bash}"
case "$TEST_SHELL" in
  bash|zsh) ;;
  *)
    echo "[ERROR] TEST_SHELL must be 'bash' or 'zsh', got: $TEST_SHELL" >&2
    exit 1
    ;;
esac
if ! command -v "$TEST_SHELL" >/dev/null 2>&1; then
  echo "[ERROR] TEST_SHELL is '$TEST_SHELL' but no such shell is installed." >&2
  exit 1
fi

# Prints the names of the test_* functions defined in a test file, one per
# line. This is a plain text scan of the file for top-level `test_foo() {`
# definitions rather than sourcing the file and asking the shell what got
# defined - every test in this suite is declared exactly that way, and a
# static scan sidesteps needing a bash-vs-zsh way to list functions (zsh
# has no `declare -F`; listing via its $functions array requires actually
# sourcing everything first, which is unnecessary work here).
_list_test_names() {
  grep -oE '^test_[A-Za-z0-9_]+\(\)' "$1" | sed -E 's/\(\)$//'
}

only_file="${1:-}"

total=0
failed=0
failed_names=()

for test_file in "$TESTS_DIR"/test_*.sh; do
  [[ -f "$test_file" ]] || continue
  if [[ -n "$only_file" && "$(basename "$test_file")" != "$only_file" ]]; then
    continue
  fi

  file_label="$(basename "$test_file")"

  test_names=$(_list_test_names "$test_file")

  if [[ -z "$test_names" ]]; then
    continue
  fi

  while IFS= read -r name; do
    [[ -z "$name" ]] && continue
    total=$((total + 1))

    output=$("$TEST_SHELL" -c "
      set -euo pipefail
      source '$TESTS_DIR/test_helper.sh'
      source '$test_file'
      if typeset -f setup >/dev/null 2>&1; then setup; fi
      $name
      if typeset -f teardown >/dev/null 2>&1; then teardown; fi
    " </dev/null 2>&1)
    run_rc=$?

    if [[ $run_rc -eq 0 ]]; then
      echo "ok - $file_label: $name"
    else
      failed=$((failed + 1))
      failed_names+=("$file_label: $name")
      echo "FAIL - $file_label: $name"
      echo "$output" | sed 's/^/    /'
    fi
  done <<<"$test_names"
done

echo
echo "Ran $total test(s) under $TEST_SHELL, $failed failed."
if (( failed > 0 )); then
  echo "Failed tests:"
  for n in "${failed_names[@]}"; do
    echo "  - $n"
  done
  exit 1
fi
exit 0
