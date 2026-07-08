#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Warns (does not block) when project files are readable/writable/
# executable by users other than the owner - this project handles live API
# keys (config/) and runs commands, so an over-permissive checkout on a
# shared machine can leak credentials to other local users. Skipped
# entirely on filesystems that don't enforce POSIX permission bits (e.g.
# NTFS/FAT mounts, where chmod is a no-op and every file reports as
# wide-open no matter what you set) - there is nothing meaningful to warn
# about there.

_PERMISSIONS_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$_PERMISSIONS_LIB_DIR/shell_compat.sh"

# Prints a path's permission bits as an octal string (e.g. "600"), using
# whichever stat dialect is available (GNU on Linux, BSD on macOS).
_perm_mode() {
  stat -c '%a' "$1" 2>/dev/null || stat -f '%Lp' "$1" 2>/dev/null
}

# Prints what <mode> would be with every bit in <mask> (both octal)
# cleared - i.e. the mode a passing chmod would produce.
_perm_expected_mode() {
  local mode="$1" mask="$2"
  printf '%03o' "$(( 8#$mode & ~(8#$mask) & 8#777 ))"
}

# Returns 0 if chmod actually changes what stat reports for a fresh file
# under <dir>, 1 otherwise (permission bits aren't enforced here).
_perm_fs_enforces_posix_perms() {
  local dir="$1" testfile mode
  testfile=$(mktemp "$dir/.permtest.XXXXXX" 2>/dev/null) || return 1
  chmod 700 "$testfile" 2>/dev/null
  mode=$(_perm_mode "$testfile")
  rm -f "$testfile"
  [[ "$mode" == "700" ]]
}

# check_permissions <project_root>
# Prints a single [WARN] block to stderr listing every path under
# <project_root> that is wider open than it should be:
#   - config/**: no group/other access at all (holds live API keys)
#   - everything else (scripts, lib/, tests/, ...) except logs/, docs/,
#     and .github/: no group/other write or execute access
# Never exits/fails the calling script - this is advisory only.
check_permissions() {
  [[ "${_PERMISSIONS_CHECKED:-}" == "1" ]] && return 0
  export _PERMISSIONS_CHECKED=1

  local root="$1"
  _perm_fs_enforces_posix_perms "$root" || return 0

  # "fs_path" rather than "path": "path" is a tied special in zsh -
  # assigning it would clobber PATH for the rest of the function.
  local -a issues=()
  local fs_path mode

  if [[ -e "$root/config" ]]; then
    while IFS= read -r fs_path; do
      mode=$(_perm_mode "$fs_path") || continue
      [[ -n "$mode" ]] || continue
      if (( 8#$mode & 8#077 )); then
        issues+=("$fs_path (mode $mode, expected $(_perm_expected_mode "$mode" 077))")
      fi
    done < <(find "$root/config" 2>/dev/null)
  fi

  while IFS= read -r fs_path; do
    [[ "$fs_path" == "$root" ]] && continue
    mode=$(_perm_mode "$fs_path") || continue
    [[ -n "$mode" ]] || continue
    if (( 8#$mode & 8#033 )); then
      issues+=("$fs_path (mode $mode, expected $(_perm_expected_mode "$mode" 033))")
    fi
  done < <(find "$root" \
             \( -path "$root/config" -o -path "$root/logs" -o -path "$root/docs" \
                -o -path "$root/.github" -o -path "$root/.git" \
                -o -name '.sync_lists.lock' \) -prune -o -print 2>/dev/null)

  (( ${#issues[@]} == 0 )) && return 0

  echo "[WARN] File permissions too open (config/scripts readable by other local users):" >&2
  local i
  for i in "${issues[@]}"; do
    echo "[WARN]   $i" >&2
  done
  echo "[WARN] Fix: chmod -R go-rwx config; chmod -R go-wx lib tests *.sh" >&2
}
