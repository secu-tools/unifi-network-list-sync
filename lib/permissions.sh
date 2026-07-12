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
#   - lib/**.sh, tests/**.sh: these are only ever sourced or run via an
#     explicit "bash file.sh"/"zsh file.sh", never executed directly, so
#     they need no execute bit at all - 644 or less (any execute bit, or
#     any group/other write, is flagged)
#   - everything else (the root-level entry scripts meant to be run as
#     "./script.sh", ...) except logs/, docs/, and .github/: no group/
#     other write access (755 or less is fine - group/other read+execute
#     is tolerated, only write is flagged)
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

  # -type f only: lib/ and tests/ themselves still need their directory
  # execute bit to be traversable at all - that is not the same thing as
  # one of the .sh files inside them being (unnecessarily) executable.
  local sourced_dir
  for sourced_dir in "$root/lib" "$root/tests"; do
    [[ -d "$sourced_dir" ]] || continue
    while IFS= read -r fs_path; do
      mode=$(_perm_mode "$fs_path") || continue
      [[ -n "$mode" ]] || continue
      if (( 8#$mode & 8#133 )); then
        issues+=("$fs_path (mode $mode, expected $(_perm_expected_mode "$mode" 133))")
      fi
    done < <(find "$sourced_dir" -type f 2>/dev/null)
  done

  while IFS= read -r fs_path; do
    [[ "$fs_path" == "$root" ]] && continue
    # The .sh files under lib/ and tests/ were just checked above under
    # the stricter no-execute mask - skip just those here (the lib/ and
    # tests/ directory entries themselves still fall through to this
    # loop's own check, same as any other directory).
    case "$fs_path" in
      "$root/lib"/*.sh|"$root/tests"/*.sh) continue ;;
    esac
    mode=$(_perm_mode "$fs_path") || continue
    [[ -n "$mode" ]] || continue
    if (( 8#$mode & 8#022 )); then
      issues+=("$fs_path (mode $mode, expected $(_perm_expected_mode "$mode" 022))")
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
  echo "[WARN] Fix: chmod -R go-rwx config" >&2
  echo "[WARN]      chmod 644 lib/*.sh tests/*.sh && chmod go-w lib tests" >&2
  echo "[WARN]      chmod 755 *.sh" >&2
}
