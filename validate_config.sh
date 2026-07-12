#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Validates every JSON config file in this project: the docs/examples/
# templates (always present and tracked), each real site under
# config/sites/*.json, config/lists.json if present, and
# config/logging.json if present. Prints a pass/fail line per file and
# exits non-zero if anything failed. Useful to run by hand after editing
# config, and is what CI runs (config/ itself is git-ignored, so the
# docs/examples/ files are the only ones a fresh checkout actually has).
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$SCRIPT_DIR/lib/shell_compat.sh"
source "$SCRIPT_DIR/lib/deps.sh"
source "$SCRIPT_DIR/lib/permissions.sh"
source "$SCRIPT_DIR/lib/git_verify.sh"
source "$SCRIPT_DIR/lib/validate.sh"

check_dependencies
check_permissions "$SCRIPT_DIR"
check_git_integrity "$SCRIPT_DIR"

SITES_DIR="$SCRIPT_DIR/config/sites"
LOGGING_FILE="$SCRIPT_DIR/config/logging.json"
LISTS_FILE="$SCRIPT_DIR/config/lists.json"
SITE_EXAMPLE="$SCRIPT_DIR/docs/examples/site.example.json"
LISTS_OUTGOING_EXAMPLE="$SCRIPT_DIR/docs/examples/lists.outgoing.example.json"
LISTS_INCOMING_EXAMPLE="$SCRIPT_DIR/docs/examples/lists.incoming.example.json"
LOGGING_EXAMPLE="$SCRIPT_DIR/docs/examples/logging.example.json"

fail=0

# The docs/examples/ files are always tracked (unlike config/, which is
# entirely git-ignored real data), so these checks are what actually give
# CI something to validate on a fresh checkout.
if validate_site_json "$SITE_EXAMPLE"; then
  echo "[OK]   $SITE_EXAMPLE"
else
  fail=1
fi

if validate_lists_json "$LISTS_OUTGOING_EXAMPLE"; then
  echo "[OK]   $LISTS_OUTGOING_EXAMPLE"
else
  fail=1
fi

if validate_lists_json "$LISTS_INCOMING_EXAMPLE"; then
  echo "[OK]   $LISTS_INCOMING_EXAMPLE"
else
  fail=1
fi

if validate_logging_json "$LOGGING_EXAMPLE"; then
  echo "[OK]   $LOGGING_EXAMPLE"
else
  fail=1
fi

# find rather than a nullglob glob: bash's shopt does not exist in zsh,
# and a while-read loop needs no special empty-match handling in either
# shell (an empty "${arr[@]}" expansion is also an unbound-variable error
# under set -u on bash 4.3, this project's minimum).
found_site_file=0
while IFS= read -r f; do
  [[ -z "$f" ]] && continue
  found_site_file=1
  if validate_site_json "$f"; then
    echo "[OK]   $f"
  else
    fail=1
  fi
done < <(find "$SITES_DIR" -maxdepth 1 -type f -name '*.json' 2>/dev/null | sort)

if (( ! found_site_file )); then
  echo "[WARN] No real site config files found in $SITES_DIR (copy docs/examples/site.example.json to get started)"
fi

if [[ -f "$LISTS_FILE" ]]; then
  if validate_lists_json "$LISTS_FILE"; then
    echo "[OK]   $LISTS_FILE"
  else
    fail=1
  fi
else
  echo "[WARN] No lists config found at $LISTS_FILE (copy docs/examples/lists.outgoing.example.json or lists.incoming.example.json to get started)"
fi

if [[ -f "$LOGGING_FILE" ]]; then
  if validate_logging_json "$LOGGING_FILE"; then
    echo "[OK]   $LOGGING_FILE"
  else
    fail=1
  fi
fi

if (( fail )); then
  echo "[ERROR] One or more config files failed validation." >&2
  exit 1
fi

echo "All config files are valid."
