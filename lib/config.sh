#!/bin/bash
# Copyright (c) 2026 Jack L. (Cpt-JackL) (https://jack-l.com)
# SPDX-License-Identifier: MIT
#
# Shared helpers for reading/updating per-site config files.
#
# Each site lives in its own file under config/sites/*.json (files ending in
# ".example.json" are templates and are never treated as real sites). A site
# JSON object carries an internal "_file" field once loaded through this
# module, recording which file it came from so append_group/set_site_field
# can write straight back to it without an extra lookup.

_CONFIG_LIB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
source "$_CONFIG_LIB_DIR/shell_compat.sh"
source "$_CONFIG_LIB_DIR/validate.sh"
# resolve_site below calls unifi_resolve_site_segment and
# _unifi_warn_if_cert_unverified, both defined there.
source "$_CONFIG_LIB_DIR/unifi_api.sh"

_SITES_GLOB_EXCLUDE='*.example.json'

config_require_sites_dir() {
  local sites_dir="$1"
  local count
  count=$(_config_site_files "$sites_dir" | wc -l)
  if [[ ! -d "$sites_dir" ]] || (( count == 0 )); then
    echo "[ERROR] No site config files found in: $sites_dir" >&2
    echo "        Copy docs/examples/site.example.json to config/sites/<yoursite>.json and fill in your details." >&2
    exit 1
  fi
}

# config_require_lists_file <file>
# Exits with a clear message if config/lists.json is missing or invalid.
config_require_lists_file() {
  local file="$1"
  if [[ ! -f "$file" ]]; then
    echo "[ERROR] No lists config file found at: $file" >&2
    echo "        Copy docs/examples/lists.outgoing.example.json (home use) or" >&2
    echo "        docs/examples/lists.incoming.example.json (server use) to config/lists.json to get started." >&2
    exit 1
  fi
  validate_lists_json "$file" || exit 1
}

# Prints the path of every real (non-example) site file, one per line,
# sorted by filename for stable ordering.
_config_site_files() {
  local sites_dir="$1"
  [[ -d "$sites_dir" ]] || return 0
  find "$sites_dir" -maxdepth 1 -type f -name '*.json' ! -name "$_SITES_GLOB_EXCLUDE" | sort
}

# Reads one site file, validates it, and prints its compact JSON with an
# added "_file" field. Prints nothing (and warns on stderr) if the file
# fails validation.
_config_load_site_file() {
  local file="$1"
  if ! validate_site_json "$file"; then
    return 1
  fi
  jq -c --arg f "$file" '. + {_file: $f}' "$file"
}

# Emits one compact JSON object per line, one per valid configured site.
# Invalid site files are skipped with a warning on stderr rather than
# aborting the whole run.
#
# Deliberately reads the file list via command substitution (fully
# resolved before the loop starts) rather than `< <(process substitution)`:
# a loop fed by process substitution that exits early (as get_site below
# does) can leave the substitution's subshell alive holding stdout open,
# which hangs the caller. Command substitution has no such subshell to leak.
list_sites() {
  local sites_dir="$1"
  local files file
  files=$(_config_site_files "$sites_dir")
  [[ -z "$files" ]] && return 0
  while IFS= read -r file; do
    [[ -z "$file" ]] && continue
    _config_load_site_file "$file" || true
  done <<<"$files"
}

# Looks up a site by its "name" field. With no site_name, returns the first
# configured site (by filename order). Prints nothing if no site matches.
#
# Fully resolves list_sites into a variable first, then picks from that
# in-memory - rather than looping over sites one file at a time with an
# early `return` part-way through, or piping into an external `head`.
# list_sites' own loop always reads to completion (see its comment), which
# is the safer pattern; both an early `return` from a loop fed by a live
# redirection, and piping a jq process into `head`, are known sources of
# shell/fd oddities on some platforms. Using jq's own first(...) keeps the
# whole selection inside a single jq invocation.
get_site() {
  local sites_dir="$1" site_name="$2"
  local all_sites

  all_sites=$(list_sites "$sites_dir")
  [[ -z "$all_sites" ]] && return 0

  if [[ -z "$site_name" ]]; then
    jq -cn 'first(inputs)' <<<"$all_sites"
    return 0
  fi

  jq -cn --arg name "$site_name" 'first(inputs | select(.name == $name))' <<<"$all_sites"
}

# Returns the registered firewall groups for a category as a compact JSON
# array. Purely local: the group registry lives inside the site JSON itself.
get_category_groups() {
  local site_json="$1" category="$2"
  jq -c --arg cat "$category" '.groups[$cat] // []' <<<"$site_json"
}

# Returns this site's configured max members per firewall group (defaults to
# 5000 - see README.md's Configuration section for why raising it is not
# recommended).
site_group_max_members() {
  local site_json="$1"
  jq -r '.group_max_members // 5000' <<<"$site_json"
}

# Returns this site's policy (true/false) for letting a category grow past
# the firewall groups it already has (defaults to false - "not allowed" -
# when absent). A category only ever actually expands when this AND its own
# "auto_expand_groups" in config/lists.json are both true (see
# effective_auto_expand_groups in lib/list_sync.sh) - a deliberate double
# opt-in, chosen for predictability over either side overriding the other.
# Never affects the initial set of groups a brand new category is
# provisioned with - see sync_list_category.
site_auto_expand_groups() {
  local site_json="$1"
  # Not ".auto_expand_groups // false": jq's "//" falls through to the
  # right-hand side for a JSON `false` too, same as null/missing - though
  # with a "false" default that happens to still print "false" either way,
  # has() is used anyway so this keeps working if the default ever changes.
  jq -r 'if has("auto_expand_groups") then .auto_expand_groups else false end' <<<"$site_json"
}

# Runs a jq filter (remaining args) against the site's own file and
# atomically writes the result back. Cleans up the temp file on failure
# (e.g. a bad filter) instead of leaving it behind.
_site_file_atomic_write() {
  local file="$1"; shift
  local tmp
  tmp=$(mktemp "${file}.XXXXXX")
  if jq "$@" "$file" > "$tmp"; then
    mv "$tmp" "$file"
  else
    rm -f "$tmp"
    return 1
  fi
}

# Appends a newly created group's registration to a site's category list.
append_group() {
  local site_json="$1" category="$2" group_id="$3" group_name="$4" group_type="$5"
  local file
  file=$(jq -r '._file' <<<"$site_json")
  _site_file_atomic_write "$file" \
    --arg cat "$category" \
    --arg gid "$group_id" --arg gname "$group_name" --arg gtype "$group_type" \
    '.groups[$cat] |= ((. // []) + [{group_id: $gid, group_name: $gname, group_type: $gtype}])'
}

# Overwrites a category's entire group registry with groups_json (a
# compact JSON array of {group_id, group_name, group_type} objects),
# replacing whatever was there, if anything. Used by sync_groups.sh to
# register a whole batch of already-existing firewall groups at once, as
# opposed to append_group's one-at-a-time addition when sync_lists.sh
# creates a brand new group itself.
set_category_groups() {
  local site_json="$1" category="$2" groups_json="$3"
  local file
  file=$(jq -r '._file' <<<"$site_json")
  _site_file_atomic_write "$file" \
    --arg cat "$category" --argjson groups "$groups_json" \
    '.groups[$cat] = $groups'
}

# Sets (or overwrites) a single scalar field on a site's config file.
set_site_field() {
  local site_json="$1" field="$2" value="$3"
  local file
  file=$(jq -r '._file' <<<"$site_json")
  _site_file_atomic_write "$file" \
    --arg field "$field" --arg val "$value" \
    '.[$field] = $val'
}

# Ensures site_json has a usable "unifi_site" segment (the short internal
# site name used in every /api/s/<this>/... URL). If the site JSON already
# has one, it's used as-is (no API call). Otherwise it's resolved live from
# the controller (matching the site's display "name" against the site
# list's desc/name) and persisted back into the site's own file so future
# runs don't need to look it up again. Prints the augmented site JSON, or
# nothing on failure.
resolve_site() {
  local site_json="$1"
  local existing site_name host api_key verify_cert segment

  host=$(jq -r '.host' <<<"$site_json")
  # Not ".verify_cert // true": jq's "//" falls through to the right-hand
  # side for a JSON `false` too, same as null/missing (see
  # site_auto_expand_groups below for the same gotcha) - that would
  # silently turn an explicit "verify_cert": false back into "true" here.
  verify_cert=$(jq -r 'if has("verify_cert") then .verify_cert else true end' <<<"$site_json")
  _unifi_warn_if_cert_unverified "$verify_cert" "$host"
  if [[ "$verify_cert" == sha256//* ]]; then
    _unifi_check_pin_cert_validity "$host" || return 1
  fi

  existing=$(jq -r '.unifi_site // empty' <<<"$site_json")
  if [[ -n "$existing" ]]; then
    echo "$site_json"
    return 0
  fi

  site_name=$(jq -r '.name' <<<"$site_json")
  api_key=$(jq -r '.api_key' <<<"$site_json")

  segment=$(unifi_resolve_site_segment "$host" "$api_key" "$verify_cert" "$site_name") || return 1

  set_site_field "$site_json" "unifi_site" "$segment"
  jq --arg seg "$segment" '. + {unifi_site: $seg}' <<<"$site_json"
}
