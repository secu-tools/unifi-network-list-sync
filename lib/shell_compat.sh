#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Lets this project's bash-first scripts also run under zsh (macOS's
# default shell). Sourced first by every lib/ module and entry script;
# a no-op under bash 4+. Under zsh it enables the handful of options that
# make zsh evaluate bash-style code the way bash does:
#
#   ksharrays   - arrays index from 0 (zsh's default is 1), so the
#                 "${arr[0]}"-style access used throughout behaves.
#   shwordsplit - unquoted $var expansion word-splits like bash/sh.
#   nonomatch   - an unmatched glob stays literal instead of aborting
#                 the script (bash's default behavior).
#
# It also provides a minimal "mapfile -t name" replacement where there is
# no mapfile builtin (zsh, and the bash 3.2 that macOS ships), reading
# stdin one line per array element - the only form this project uses.
#
# Beyond what can be fixed by options, zsh reserves some common variable
# names as read-only or tied specials ("status" is read-only, "path" is
# tied to PATH, so writing either breaks the script in ways bash never
# would) - project code simply avoids those names instead (rc / *_path).

[[ -n "${_SHELL_COMPAT_APPLIED:-}" ]] && return 0
_SHELL_COMPAT_APPLIED=1

if [ -n "${ZSH_VERSION:-}" ]; then
  setopt ksharrays shwordsplit nonomatch 2>/dev/null || true
fi

if ! command -v mapfile >/dev/null 2>&1; then
  mapfile() {
    if [ "$1" = "-t" ]; then shift; fi
    local __name="$1" __line
    # The array name reaches eval; insist it IS a plain identifier so
    # nothing else can ever ride along (defense in depth - callers are
    # all project-internal and pass literal names).
    if ! [[ "$__name" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
      echo "mapfile shim: invalid array name '$__name'" >&2
      return 1
    fi
    eval "$__name=()"
    while IFS= read -r __line || [ -n "$__line" ]; do
      eval "$__name+=(\"\$__line\")"
    done
  }
fi
