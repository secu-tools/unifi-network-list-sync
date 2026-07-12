#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Warns (does not block) when project files are readable/writable/
# executable by users other than the owner - this project handles live
# API keys (config/) and runs commands, so an over-permissive checkout on
# a shared machine can leak credentials. Symlinks are judged by their
# target, not their own mode (Linux reports 777 for every symlink).
# Skipped on filesystems that don't enforce POSIX permission bits (chmod
# is a no-op there, nothing meaningful to warn about) - including
# read-only checkouts, which are already locked down harder than this
# check asks.

_PERMISSIONS_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$_PERMISSIONS_LIB_DIR/shell_compat.sh"

# Prints a path's permission bits as an octal string (e.g. "600", "4755"
# for setuid), following symlinks. BSD's stat needs %Mp%Lp - %Lp alone
# drops the setuid/setgid/sticky digit - normalized via printf so GNU,
# busybox, and BSD all agree on the same string for the same mode.
_perm_mode() {
  local m
  m=$(stat -L -c '%a' "$1" 2>/dev/null) || m=$(stat -L -f '%Mp%Lp' "$1" 2>/dev/null) || return 1
  [[ -n "$m" ]] || return 1
  printf '%o\n' "$(( 8#$m ))"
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
# Prints one [WARN] block listing every path under <project_root> that
# is wider open than it should be:
#   - config/**: no group/other access at all (live API keys)
#   - lib/**.sh, tests/**.sh: only ever sourced or bash/zsh-invoked, never
#     executed directly - 644 or less (no execute, no setuid/gid)
#   - everything else except logs/, docs/, .github/: 755 or less (no
#     group/other write, no setuid/gid on regular files)
#   - key .git metadata (config, HEAD, index, hooks, refs, objects): no
#     group/other write - a writable .git lets another local user plant
#     a hook or rewrite history
# Never exits/fails the calling script - advisory only.
check_permissions() {
  [[ "${_PERMISSIONS_CHECKED:-}" == "1" ]] && return 0
  export _PERMISSIONS_CHECKED=1

  local root="$1"
  _perm_fs_enforces_posix_perms "$root" || return 0

  # "fs_path" rather than "path": "path" is a tied special in zsh -
  # assigning it would clobber PATH for the rest of the function.
  local -a issues=()
  local fs_path mode mask

  # find -L: descend through symlinked dirs, judge symlinked files by
  # their target (matches _perm_mode's own dereferencing).
  if [[ -e "$root/config" ]]; then
    while IFS= read -r fs_path; do
      mode=$(_perm_mode "$fs_path") || continue
      [[ -n "$mode" ]] || continue
      if (( 8#$mode & 8#077 )); then
        issues+=("$fs_path (mode $mode, expected $(_perm_expected_mode "$mode" 077))")
      fi
    done < <(find -L "$root/config" 2>/dev/null)
  fi

  # -type f: lib/ and tests/ dirs still need their own execute bit for
  # traversal - unrelated to whether a file inside is executable.
  local sourced_dir
  for sourced_dir in "$root/lib" "$root/tests"; do
    [[ -d "$sourced_dir" ]] || continue
    while IFS= read -r fs_path; do
      mode=$(_perm_mode "$fs_path") || continue
      [[ -n "$mode" ]] || continue
      if (( 8#$mode & 8#6133 )); then
        issues+=("$fs_path (mode $mode, expected $(_perm_expected_mode "$mode" 6133))")
      fi
    done < <(find -L "$sourced_dir" -type f 2>/dev/null)
  done

  # "$root" itself is included: a group/other-writable project directory
  # lets another local user replace the scripts wholesale.
  while IFS= read -r fs_path; do
    # lib/tests .sh already checked above under the stricter mask - skip
    # here, but their directory entries still fall through below.
    case "$fs_path" in
      "$root/lib"/*.sh|"$root/tests"/*.sh) continue ;;
    esac
    mode=$(_perm_mode "$fs_path") || continue
    [[ -n "$mode" ]] || continue
    # Setuid/setgid only checked on files - a setgid dir just means
    # inherited group ownership, harmless and often already set
    # (e.g. /usr/local on some distros).
    mask=022
    [[ -f "$fs_path" ]] && mask=6022
    if (( 8#$mode & 8#$mask )); then
      issues+=("$fs_path (mode $mode, expected $(_perm_expected_mode "$mode" "$mask"))")
    fi
  done < <(find -L "$root" \
             \( -path "$root/config" -o -path "$root/logs" -o -path "$root/docs" \
                -o -path "$root/.github" -o -path "$root/.git" \
                -o -name '.sync_lists.lock' \) -prune -o -print 2>/dev/null)

  # .git is pruned above (too many objects to stat) - spot check just the
  # metadata paths whose writability actually matters (see doc comment).
  # hooks/ and refs/ are walked in full (both are small): a group-writable
  # existing hook file, or a branch ref file, is the same plant/rewrite
  # risk as the directories themselves.
  local git_meta
  while IFS= read -r git_meta; do
    [[ -e "$git_meta" ]] || continue
    mode=$(_perm_mode "$git_meta") || continue
    [[ -n "$mode" ]] || continue
    if (( 8#$mode & 8#022 )); then
      issues+=("$git_meta (mode $mode, expected $(_perm_expected_mode "$mode" 022))")
    fi
  done < <(
    printf '%s\n' "$root/.git" "$root/.git/config" "$root/.git/HEAD" \
      "$root/.git/index" "$root/.git/packed-refs" "$root/.git/objects"
    find "$root/.git/hooks" "$root/.git/refs" -print 2>/dev/null
  )

  (( ${#issues[@]} == 0 )) && return 0

  echo "[WARN] File permissions too open:" >&2
  local i
  for i in "${issues[@]}"; do
    echo "[WARN]   $i" >&2
  done
  echo "[WARN] Fix: chmod -R go-rwx config" >&2
  echo "[WARN]      chmod 644 lib/*.sh tests/*.sh && chmod go-w lib tests" >&2
  echo "[WARN]      chmod 755 *.sh" >&2
}
