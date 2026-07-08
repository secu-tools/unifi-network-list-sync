#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Verifies the external tools this project relies on are present on PATH
# before doing any real work, so a missing dependency fails fast with a
# clear message instead of a confusing error mid-run. See the Requirements
# section in README.md for per-distro install commands.

_DEPS_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$_DEPS_LIB_DIR/shell_compat.sh"

_DEPS_REQUIRED_COMMANDS=(bash curl jq awk sort cut mktemp date wc find cksum)

check_dependencies() {
  local missing=() cmd
  for cmd in "${_DEPS_REQUIRED_COMMANDS[@]}"; do
    command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
  done
  if (( ${#missing[@]} > 0 )); then
    echo "[ERROR] Missing required command(s): ${missing[*]}" >&2
    echo "        See the Requirements section in README.md for install instructions." >&2
    exit 1
  fi
}
